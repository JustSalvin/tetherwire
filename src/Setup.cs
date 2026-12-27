using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Tetherwire
{
    // Embedded files, the data folders, the driver and its certificate, the network preference and start at sign-in.
    static class Setup
    {
        public static readonly string Folder =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), App.Title);

        // SHA-256 of the official Wintun 0.14.1 x64 binary.
        const string WintunPin = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
        // Zadig catalog signing certificate for this device interface.
        const string DriverCertificate = "57CED231E8C7D9A893B3C46B8FD2FA390F227ED9";
        const string Inf = "appleusbethernet_(interface_2).inf";
        static readonly string[] DriverFiles = { Inf,
                                                 "AppleUSBEthernet_(Interface_2).cat",
                                                 "amd64/libusb0.dll",
                                                 "amd64/libusb0_x86.dll",
                                                 "amd64/libusbK.dll",
                                                 "amd64/libusbK.sys",
                                                 "amd64/libusbK_x86.dll" };

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr owner, string hardwareId, string infPath,
                                                              uint flags, out bool reboot);

        static FileStream wintunLock;

        static byte[] Resource(string name)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null)
                    throw new FileNotFoundException("Missing embedded resource: " + name);
                using (var reader = new BinaryReader(s))
                    return reader.ReadBytes(checked((int)s.Length));
            }
        }

        static string Sha256(Stream data)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
        }

        internal static void WriteIfDifferent(string path, byte[] data)
        {
            if (File.Exists(path))
            {
                var attr = File.GetAttributes(path);
                if ((attr & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Unsafe path: " + path);
                byte[] current = File.ReadAllBytes(path);
                if (current.Length == data.Length && Bytes.Same(current, 0, data))
                    return;
            }
            // Whole or not at all: the sign-in task must not start a truncated copy after a power loss.
            string tmp = path + ".tmp";
            try
            {
                using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    f.Write(data, 0, data.Length);
                    f.Flush(true);
                }
                if (File.Exists(path))
                    File.Replace(tmp, path, null);
                else
                    File.Move(tmp, path);
            }
            finally
            {
                try
                {
                    File.Delete(tmp); // Already gone after a success
                }
                catch (Exception e) // Not to hide the error of the write
                {
                    Log.Write("Could not delete " + tmp + ": " + Log.Describe(e));
                }
            }
        }

        // Pairing records and logs live in %ProgramFiles%\Tetherwire with the native components. Only
        // administrators can create anything there, so nothing a standard user prepared in advance is used. Users
        // can read the logs; the pairing folder is limited to Administrators and SYSTEM.
        public static void PrepareDataFolder(string name, bool usersRead)
        {
            PrepareFolder(Folder);
            string dir = Path.Combine(Folder, name);
            PrepareFolder(dir);
            if (usersRead)
                return;
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                                                           InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                                                           PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dir, acl);
        }

        internal static void PrepareFolder(string dir)
        {
            Directory.CreateDirectory(dir);
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unsafe directory: " + dir);
        }

        // Load Wintun once, on the first successful lease.
        public static void PrepareWintun()
        {
            if (wintunLock != null)
                return;
            PrepareFolder(Folder);
            string path = Path.Combine(Folder, "wintun.dll");
            if (File.Exists(path))
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Unsafe path: " + path);
                if (LoadVerifiedWintun(path))
                    return;
            }
            byte[] data = Resource("wintun.dll");
            using (var embedded = new MemoryStream(data, false))
            {
                if (Sha256(embedded) != WintunPin)
                    throw new IOException("The embedded Wintun library failed verification.");
            }
            WriteIfDifferent(path, data);
            if (!LoadVerifiedWintun(path))
                throw new IOException("Wintun verification failed.");
        }

        static bool LoadVerifiedWintun(string path)
        {
            var file = File.OpenRead(path);
            try
            {
                if (Sha256(file) != WintunPin)
                    return false;
                if (LoadLibraryExW(path, IntPtr.Zero, 0) == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Loading wintun.dll");
                wintunLock = file;
                return true;
            }
            finally
            {
                if (wintunLock == null)
                    file.Dispose();
            }
        }

        // Bind libusbK to the network interface only.
        public static bool InstallDriver()
        {
            string dir = Path.Combine(Folder, "driver");
            PrepareFolder(Folder); // Each level, so no junction redirects the files
            PrepareFolder(dir);
            PrepareFolder(Path.Combine(dir, "amd64"));
            foreach (string f in DriverFiles)
                WriteIfDifferent(Path.Combine(dir, f.Replace('/', '\\')), Resource("driver/" + f));
            var added = new List<StoreName>();
            bool reboot;
            try
            {
                TrustCertificate(Path.Combine(dir, "AppleUSBEthernet_(Interface_2).cat"), added);
                Log.Write("Installing libusbK for " + Target.HardwareId);
                if (!UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, Target.HardwareId, Path.Combine(dir, Inf),
                                                        1 /* INSTALLFLAG_FORCE */, out reboot))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Driver installation failed");
            }
            catch
            {
                var rollback = new StringBuilder();
                RemoveOwnedCertificates(added, rollback);
                if (rollback.Length > 0)
                    Log.Write("Undoing the certificate: " + rollback.ToString().Replace(Environment.NewLine, " "));
                throw;
            }
            Log.Write("Driver installed" + (reboot ? ". Restart required" : ""));
            return reboot;
        }

        // Remove the network driver (Disable has already restored Apple's USB settings).
        public static string RemoveDriver()
        {
            // This app's packages in the driver store: published INFs identical to the embedded one, whether or not
            // a device still uses them.
            var infs = new List<string>();
            string expectedHash;
            using (var embedded = new MemoryStream(Resource("driver/" + Inf), false))
                expectedHash = Sha256(embedded);
            var report = new StringBuilder();
            bool removed = true, reboot = false; // removed: the certificates are no longer needed
            foreach (string path in Directory.GetFiles(
                         Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF"), "oem*.inf"))
            {
                try
                {
                    using (var installed = File.OpenRead(path))
                        if (Sha256(installed) == expectedHash)
                            infs.Add(Path.GetFileName(path));
                }
                catch (FileNotFoundException)
                {
                }
                catch (Exception e) // It may be this app's: keep the certificates the driver needs
                {
                    removed = false;
                    report.AppendLine("Could not read " + Path.GetFileName(path) + ": " + Log.Describe(e));
                }
            }
            foreach (string inf in infs)
            {
                var info = new ProcessStartInfo(
                    Path.Combine(Environment.SystemDirectory, "pnputil.exe"),
                    "/delete-driver " + inf + " /uninstall")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true
                };
                try
                {
                    Uninstall(info, inf, report, ref removed, ref reboot);
                }
                catch (Exception e)
                {
                    removed = false;
                    report.AppendLine("Driver " + inf + ": " + Log.Describe(e));
                }
            }
            if (infs.Count == 0 && removed)
                report.AppendLine("No " + App.Title + " driver found.");
            if (reboot)
                report.AppendLine("Restart Windows to finish removing the driver.");
            if (removed) // The certificates and the files the driver was installed from are no longer needed
            {
                RemoveOwnedCertificates(new[] { StoreName.Root, StoreName.TrustedPublisher }, report);
                DeleteDriverFiles(report);
            }
            Log.Write("Driver removal: " + report.ToString().Replace(Environment.NewLine, " "));
            return report.ToString();
        }

        // Run pnputil for one package, with a bound on the wait.
        static void Uninstall(ProcessStartInfo info, string inf, StringBuilder report, ref bool removed,
                              ref bool reboot)
        {
            using (var p = Process.Start(info))
            {
                var read = p.StandardOutput.ReadToEndAsync();
                if (!p.WaitForExit(120000))
                {
                    removed = false;
                    report.AppendLine("Driver " + inf + ": PnPUtil did not finish.");
                    return;
                }
                if (p.ExitCode != 0 && p.ExitCode != 3010)
                    removed = false;
                reboot |= p.ExitCode == 3010;
                Log.Write("pnputil " + inf + " -> " + p.ExitCode + " | " + (read.Wait(5000) ? read.Result : "").Replace(Environment.NewLine, " "));
                report.AppendLine(p.ExitCode == 0 || p.ExitCode == 3010
                                      ? "Driver " + inf + " removed."
                                      : "Driver " + inf + ". PnPUtil returned code " + p.ExitCode + ".");
            }
        }

        // Only the extracted package: a marker of a certificate that could not be removed stays for a later removal.
        static void DeleteDriverFiles(StringBuilder report)
        {
            string dir = Path.Combine(Folder, "driver");
            if (!Directory.Exists(dir)) // Never installed from this PC
                return;
            foreach (string f in DriverFiles)
            {
                string path = Path.Combine(dir, f.Replace('/', '\\'));
                try
                {
                    File.Delete(path);
                }
                catch (Exception e) // Try the others
                {
                    report.AppendLine("Could not delete " + path + ": " + Log.Describe(e));
                }
            }
        }

        static string TrustMarker(StoreName name)
        {
            return Path.Combine(Folder, "driver", DriverCertificate + "." + name + ".installed");
        }

        static void RemoveOwnedCertificates(IEnumerable<StoreName> stores, StringBuilder report)
        {
            foreach (var name in stores)
            {
                string marker = TrustMarker(name);
                if (!File.Exists(marker))
                    continue;
                var store = new X509Store(name, StoreLocation.LocalMachine);
                try
                {
                    store.Open(OpenFlags.ReadWrite);
                    foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint,
                                                              DriverCertificate, false))
                    {
                        store.Remove(c);
                        report.AppendLine("Removed certificate from " + name + ".");
                    }
                    File.Delete(marker);
                }
                catch (Exception e)
                {
                    // The marker stays for the next removal; try the other store.
                    report.AppendLine("Could not remove the certificate from " + name + ": " + Log.Describe(e));
                }
                finally
                {
                    store.Close();
                }
            }
        }

        static void TrustCertificate(string catalog, List<StoreName> added)
        {
            var cms = new SignedCms();
            cms.Decode(File.ReadAllBytes(catalog));
            cms.CheckSignature(true); // Verify the signature before checking the pinned certificate.
            if (cms.SignerInfos.Count != 1)
                throw new IOException("Unexpected driver signature.");
            var cert = cms.SignerInfos[0].Certificate;
            if (cert == null ||
                !String.Equals(cert.Thumbprint, DriverCertificate, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Unexpected driver certificate.");
            foreach (var name in new[] { StoreName.Root, StoreName.TrustedPublisher })
            {
                var store = new X509Store(name, StoreLocation.LocalMachine);
                try
                {
                    store.Open(OpenFlags.ReadWrite);
                    if (store.Certificates.Find(X509FindType.FindByThumbprint, DriverCertificate, false)
                            .Count == 0)
                    {
                        // The mark first: removal needs it even if the app ends right after the certificate is added.
                        File.WriteAllText(TrustMarker(name), DriverCertificate);
                        try
                        {
                            store.Add(cert);
                            added.Add(name);
                        }
                        catch
                        {
                            File.Delete(TrustMarker(name));
                            throw;
                        }
                        Log.Write("Added driver certificate to " + name);
                    }
                }
                finally
                {
                    store.Close();
                }
            }
        }

        // Whether the iPhone takes over from the other networks (the default) or only stands in for them. Kept
        // machine-wide, like the routes it affects.
        const string PreferenceKey = @"SOFTWARE\Tetherwire", PreferenceValue = "PreferPhone";
        static volatile bool preferPhone = true;
        public static bool PreferPhone { get { return preferPhone; } }

        internal static void LoadPreference()
        {
            try
            {
                preferPhone = ReadPreference(Registry.LocalMachine, PreferenceKey);
            }
            catch (Exception e)
            {
                Log.Write("Could not read the network preference: " + Log.Describe(e));
            }
        }

        // An open session applies the change within a second.
        public static void SetPreferPhone(bool on)
        {
            WritePreference(Registry.LocalMachine, PreferenceKey, on);
            preferPhone = on;
        }

        internal static bool ReadPreference(RegistryKey hive, string path)
        {
            using (var k = hive.OpenSubKey(path))
            {
                object v = k == null ? null : k.GetValue(PreferenceValue);
                return !(v is int) || (int)v != 0;
            }
        }

        internal static void WritePreference(RegistryKey hive, string path, bool on)
        {
            using (var k = hive.CreateSubKey(path))
                k.SetValue(PreferenceValue, on ? 1 : 0, RegistryValueKind.DWord);
        }

        // An optional per-user task runs the protected copy at sign-in. Its name includes the user's SID, so
        // that administrators sharing the PC each have their own.
        static string UserSid()
        {
            using (var me = WindowsIdentity.GetCurrent())
                return me.User.Value;
        }

        static string TaskName(string sid)
        {
            return App.Title + " " + sid;
        }
        static dynamic Scheduler()
        {
            dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
            s.Connect();
            return s;
        }

        public static bool AutostartEnabled()
        {
            try
            {
                dynamic task = Scheduler().GetFolder(@"\").GetTask(TaskName(UserSid()));
                return task != null && task.Enabled;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // The running executable, open from the start so that nobody can rename or replace it before Start at
        // sign-in copies it to run elevated.
        static FileStream image;

        internal static void HoldImage()
        {
            image = new FileStream(Application.ExecutablePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        }

        static string AutostartCopy { get { return Path.Combine(Folder, App.Title + ".exe"); } }

        // The protected copy that runs at sign-in becomes the running version.
        static void CopyImage()
        {
            PrepareFolder(Folder);
            if (String.Equals(image.Name, Path.GetFullPath(AutostartCopy), StringComparison.OrdinalIgnoreCase))
                return;
            using (var copy = new MemoryStream())
            {
                image.Position = 0;
                image.CopyTo(copy);
                WriteIfDifferent(AutostartCopy, copy.ToArray());
            }
        }

        // With start at sign-in on, a newer or older executable started by hand replaces the copy.
        internal static void UpdateAutostartCopy()
        {
            try
            {
                if (AutostartEnabled())
                    CopyImage();
            }
            catch (Exception e)
            {
                Log.Write("Could not update the copy that starts at sign-in: " + Log.Describe(e));
            }
        }

        public static void EnableAutostart()
        {
            CopyImage();
            string target = AutostartCopy;
            string sid = UserSid();
            dynamic scheduler = Scheduler();
            dynamic root = scheduler.GetFolder(@"\");
            dynamic def = scheduler.NewTask(0);
            def.RegistrationInfo.Description = App.Title + ": iPhone USB tethering at sign-in";
            def.Principal.UserId = sid;
            def.Principal.LogonType = 3;
            def.Principal.RunLevel = 1;
            def.Settings.Enabled = true;
            def.Settings.ExecutionTimeLimit = "PT0S";
            def.Settings.DisallowStartIfOnBatteries = false;
            def.Settings.StopIfGoingOnBatteries = false;
            def.Settings.MultipleInstances = 2;
            def.Settings.StartWhenAvailable = true;
            def.Settings.Priority = 4; // Normal: the default, 7, runs the packet threads below normal priority
            dynamic trigger = def.Triggers.Create(9);
            trigger.UserId = sid;
            trigger.Delay = "PT10S";
            trigger.Enabled = true;
            dynamic action = def.Actions.Create(0);
            action.Path = target;
            action.Arguments = "/login";
            action.WorkingDirectory = Folder;
            root.RegisterTaskDefinition(TaskName(sid), def, 6, sid, null, 3, null);
            Log.Write("Start at sign-in enabled");
        }

        public static void DisableAutostart()
        {
            Scheduler().GetFolder(@"\").DeleteTask(TaskName(UserSid()), 0);
            Log.Write("Start at sign-in disabled");
        }
    }
}
