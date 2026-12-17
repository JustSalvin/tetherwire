using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace Tetherwire
{
    // Pairing credentials and certificates for one iPhone.
    sealed class PairingRecord
    {
        // Only administrators and SYSTEM can access machine-wide records.
        static readonly string Folder = Path.Combine(Setup.DataFolder, "pairing");
        // Records of earlier versions stay readable where they are, without moving or deleting credentials:
        // the folder from before the rename, and the older Italian one.
        const string LegacyDirectory = "autorizzazioni";
        DataProtectionScope scope = DataProtectionScope.LocalMachine;
        static readonly SecurityIdentifier Administrators =
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        // Standard users can create folders in %ProgramData%: use a record there only if an administrator or
        // SYSTEM owns it. Save sets the owner, whatever the Windows default owner policy.
        internal static bool WrittenByAdmin(string path)
        {
            try
            {
                if (!File.Exists(path))
                    return false;
                var owner = File.GetAccessControl(path, AccessControlSections.Owner)
                                .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return owner != null && (owner == Administrators || owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
            }
            catch (Exception)
            {
                return false; // Unreadable: pair again rather than fail every attempt
            }
        }

        static readonly X500DistinguishedName Empty = new X500DistinguishedName(new byte[] { 0x30, 0 });
        public string Udid, HostId, Buid;
        public byte[] Root, Host, Device, Escrow;
        byte[] identity; // Host PFX protected with machine-scoped DPAPI.

        public static bool ValidId(string s)
        {
            if (String.IsNullOrEmpty(s) || s.Length > 64)
                return false;
            foreach (char c in s)
                if (!(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-'))
                    return false;
            return true;
        }

        static string PathOf(string udid)
        {
            return Path.Combine(Folder, udid + ".plist");
        }

        public static PairingRecord Load(string udid)
        {
            string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                   file = udid + ".plist";
            var r = new PairingRecord { Udid = udid };
            string path = Array.Find(new[] { PathOf(udid), Path.Combine(common, App.OldName, "pairing", file),
                                             Path.Combine(common, App.OldName, LegacyDirectory, file) },
                                     WrittenByAdmin);
            if (path == null)
            {
                path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                    App.OldName, LegacyDirectory, file);
                if (!File.Exists(path))
                    return null;
                r.scope = DataProtectionScope.CurrentUser;
            }
            try
            {
                var d = Plist.Read(File.ReadAllBytes(path));
                r.HostId = (string)d["HostID"];
                r.Buid = (string)d["SystemBUID"];
                r.Root = (byte[])d["RootCertificate"];
                r.Host = (byte[])d["HostCertificate"];
                r.Device = (byte[])d["DeviceCertificate"];
                r.identity = (byte[])d["HostIdentity"];
                object bag;
                if (d.TryGetValue("EscrowBag", out bag))
                    r.Escrow = bag as byte[];
                // A host key this PC or user can no longer decrypt makes the record useless: pair again.
                byte[] key = ProtectedData.Unprotect(r.identity, null, r.scope);
                Array.Clear(key, 0, key.Length);
                return r;
            }
            catch (Exception e)
            {
                Log.Write("Could not read the saved record. Pairing again. " + e.Message);
                return null;
            }
        }

        // Lockdown uses a locally issued certificate. Match its key to the one
        // recorded when the user trusted this computer.
        internal static bool MatchesDevice(X509Certificate expected, X509Certificate peer)
        {
            return peer != null && peer.GetKeyAlgorithm() == expected.GetKeyAlgorithm() &&
                   peer.GetPublicKeyString() == expected.GetPublicKeyString();
        }

        public void Save()
        {
            var d = new Dictionary<string, object>();
            d["UDID"] = Udid;
            d["HostID"] = HostId;
            d["SystemBUID"] = Buid;
            d["RootCertificate"] = Root;
            d["HostCertificate"] = Host;
            d["DeviceCertificate"] = Device;
            d["HostIdentity"] = identity;
            if (Escrow != null)
                d["EscrowBag"] = Escrow;
            Setup.PrepareDataFolder("pairing", false);
            string path = PathOf(Udid), tmp = Path.Combine(Folder, Path.GetRandomFileName());
            try
            {
                File.WriteAllBytes(tmp, Plist.Write(d));
                var owner = new FileSecurity();
                owner.SetOwner(Administrators);
                File.SetAccessControl(tmp, owner);
                // Replacing keeps the old file's owner: drop a file someone else left in the folder first.
                if (File.Exists(path) && !WrittenByAdmin(path))
                    File.Delete(path);
                if (File.Exists(path))
                    File.Replace(tmp, path, null);
                else
                    File.Move(tmp, path);
            }
            finally
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
        }

        public X509Certificate2 Identity()
        {
            byte[] pfx = ProtectedData.Unprotect(identity, null, scope);
            try
            {
                return new X509Certificate2(pfx, (string)null, X509KeyStorageFlags.MachineKeySet);
            }
            finally
            {
                Array.Clear(pfx, 0, pfx.Length);
            }
        }

        public static PairingRecord Create(string udid, byte[] devicePem)
        {
            RSAParameters devicePublic = PublicKey(devicePem);
            var r = new PairingRecord { Udid = udid, HostId = Guid.NewGuid().ToString().ToUpperInvariant(),
                                        Buid = Guid.NewGuid().ToString().ToUpperInvariant() };
            using (var rootKey = new RSACng(2048))
            using (var hostKey = new RSACng(2048))
            using (var deviceKey = new RSACng())
            {
                deviceKey.ImportParameters(devicePublic);
                DateTimeOffset from = DateTimeOffset.UtcNow.AddDays(-1), to = from.AddYears(10);
                using (var root = Certificate(rootKey, rootKey, true, false, from, to, 1))
                using (var host = Certificate(hostKey, rootKey, false, false, from, to, 2))
                using (var device = Certificate(deviceKey, rootKey, false, true, from, to, 3))
                using (var withKey = host.CopyWithPrivateKey(hostKey))
                {
                    r.Root = Pem(root.RawData);
                    r.Host = Pem(host.RawData);
                    r.Device = Pem(device.RawData);
                    byte[] pfx = withKey.Export(X509ContentType.Pkcs12, (string)null);
                    try
                    {
                        r.identity = ProtectedData.Protect(pfx, null, DataProtectionScope.LocalMachine);
                    }
                    finally
                    {
                        Array.Clear(pfx, 0, pfx.Length);
                    }
                }
            }
            return r;
        }

        // Empty subject names, RSA-2048 and SHA-256 match the pairing protocol.
        static X509Certificate2 Certificate(RSA subject, RSA issuer, bool ca, bool keyId, DateTimeOffset from,
                                            DateTimeOffset to, byte serial)
        {
            var req =
                new CertificateRequest(Empty, subject, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
            if (!ca)
                req.CertificateExtensions.Add(new X509KeyUsageExtension(
                    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            if (keyId)
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            return req.Create(Empty, X509SignatureGenerator.CreateForRSA(issuer, RSASignaturePadding.Pkcs1),
                              from, to, new byte[] { serial });
        }

        static byte[] Pem(byte[] der)
        {
            string b = Convert.ToBase64String(der);
            var sb = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
            for (int i = 0; i < b.Length; i += 64)
                sb.Append(b, i, Math.Min(64, b.Length - i)).Append('\n');
            sb.Append("-----END CERTIFICATE-----\n");
            return Encoding.ASCII.GetBytes(sb.ToString());
        }

        // Accept both PKCS#1 and SubjectPublicKeyInfo public keys.
        static RSAParameters PublicKey(byte[] pem)
        {
            var b64 = new StringBuilder();
            foreach (string line in Encoding.ASCII.GetString(pem).Split('\n'))
            {
                string l = line.Trim();
                if (l.Length > 0 && !l.StartsWith("-----"))
                    b64.Append(l);
            }
            byte[] d = Convert.FromBase64String(b64.ToString());
            int p = 0;
            Expect(d, ref p, 0x30);
            Len(d, ref p);
            if (p < d.Length && d[p] == 0x30)
            { // SubjectPublicKeyInfo
                p++;
                int algorithmLength = Len(d, ref p);
                p += algorithmLength;
                Expect(d, ref p, 0x03);
                Len(d, ref p);
                p++;
                Expect(d, ref p, 0x30);
                Len(d, ref p);
            }
            var k = new RSAParameters();
            k.Modulus = Integer(d, ref p);
            k.Exponent = Integer(d, ref p);
            if (k.Modulus.Length < 128)
                throw new IOException("Invalid iPhone public key.");
            return k;
        }

        static void Expect(byte[] d, ref int p, byte tag)
        {
            if (p >= d.Length || d[p++] != tag)
                throw new IOException("Could not read the iPhone public key.");
        }

        static int Len(byte[] d, ref int p)
        {
            if (p >= d.Length)
                throw new IOException("Missing key length.");
            int l = d[p++];
            if (l < 0x80)
                return l;
            int k = l & 0x7f;
            if (k == 0 || k > 3 || k > d.Length - p)
                throw new IOException("Could not read the iPhone public key.");
            l = 0;
            while (k-- > 0)
                l = l << 8 | d[p++];
            return l;
        }

        static byte[] Integer(byte[] d, ref int p)
        {
            Expect(d, ref p, 0x02);
            int l = Len(d, ref p);
            int s = p;
            p += l;
            if (p > d.Length)
                throw new IOException("Could not read the iPhone public key.");
            while (l > 1 && d[s] == 0)
            {
                s++;
                l--;
            }
            var r = new byte[l];
            Array.Copy(d, s, r, 0, l);
            return r;
        }
    }
}
