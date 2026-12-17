using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using Microsoft.Win32;

namespace Tetherwire
{
    // Open a short lockdown session to activate tethering on an already trusted device.
    static class Pairing
    {
        const string MuxPrefix = @"USB\VID_05AC&PID_12A8&MI_01\";
        const ushort LockdownPort = 62078;

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_List_SizeW(out int count, ref Guid g, string id,
                                                             uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_ListW(ref Guid g, string id, [Out] char[] list, int n,
                                                        uint flags);

        // Named as before the rename, so filters saved by an earlier version stay restorable.
        const string SavedFilters = App.OldName + "UpperFilters";

        // Preserve unrelated filters and save the original order before restarting WinUSB.
        static bool RemoveAppleFilters(string id)
        {
            using (var dev = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + id, true))
            {
                if (dev == null)
                    return false;
                var filters = dev.GetValue("UpperFilters") as string[];
                if (filters == null ||
                    !Array.Exists(filters, f => String.Equals(f, "AppleKmdfFilter",
                                                              StringComparison.OrdinalIgnoreCase)))
                    return false;
                var rest = Array.FindAll(
                    filters, f => !String.Equals(f, "AppleKmdfFilter", StringComparison.OrdinalIgnoreCase) &&
                                  !String.Equals(f, "WUDFRd", StringComparison.OrdinalIgnoreCase));
                using (var p = dev.CreateSubKey("Device Parameters"))
                {
                    p.SetValue(SavedFilters, filters, RegistryValueKind.MultiString);
                    try
                    {
                        if (rest.Length == 0)
                            dev.DeleteValue("UpperFilters");
                        else
                            dev.SetValue("UpperFilters", rest, RegistryValueKind.MultiString);
                    }
                    catch
                    {
                        // The filters are unchanged: a backup left behind would mark them as suspended.
                        p.DeleteValue(SavedFilters, false);
                        throw;
                    }
                }
                Log.Write("Suspended Apple filters on the pairing interface");
            }
            Log.Write(UsbMode.Restart(id)
                          ? "Restarted pairing interface"
                          : "Could not restart pairing interface (" + Marshal.GetLastWin32Error() + ")");
            return true;
        }

        internal const string InterfaceKey = @"SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_12A8&MI_01";

        // After this app suspended Apple's filters, the service cannot see the iPhone until they are restored
        // and the device restarts.
        static bool FiltersSuspended()
        {
            using (var root = Registry.LocalMachine.OpenSubKey(InterfaceKey))
            {
                if (root == null)
                    return false;
                foreach (string inst in root.GetSubKeyNames())
                    using (var k = root.OpenSubKey(inst + @"\Device Parameters"))
                        if (k != null && k.GetValue(SavedFilters) != null)
                            return true;
            }
            return false;
        }

        // Restore filters this application saved for one pairing interface.
        internal static int RestoreFilters(RegistryKey dev, RegistryKey parameters)
        {
            var saved = parameters.GetValue(SavedFilters) as string[];
            if (saved == null)
                return 0;
            UsbMode.RestoreFilters(dev, "UpperFilters", saved);
            parameters.DeleteValue(SavedFilters);
            return 1;
        }

        static string InterfacePath(string id)
        {
            var guids = new List<Guid>();
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + id +
                                                              @"\Device Parameters"))
            {
                if (key != null)
                    foreach (string prop in new[] { "DeviceInterfaceGUIDs", "DeviceInterfaceGUID" })
                    {
                        object x = key.GetValue(prop);
                        foreach (string s in x as string[] ?? new string[] { x as string })
                        {
                            Guid g;
                            if (Guid.TryParse(s, out g))
                                guids.Add(g);
                        }
                    }
            }
            foreach (Guid cls in guids)
            {
                Guid g = cls;
                int n;
                if (CM_Get_Device_Interface_List_SizeW(out n, ref g, id, 0) != 0 || n < 2)
                    continue;
                var list = new char[n];
                if (CM_Get_Device_Interface_ListW(ref g, id, list, n, 0) != 0)
                    continue;
                string path = new string(list).Split(new[] { '\0' })[0];
                if (path.Length > 0)
                    return path;
            }
            return null;
        }

        // Locate the WinUSB path for the pairing interface.
        static string MuxPath(out string why, out bool missing)
        {
            why = "iPhone interface 1 is missing";
            missing = false;
            foreach (string id in Target.Present())
            {
                if (!id.StartsWith(MuxPrefix, StringComparison.OrdinalIgnoreCase))
                    continue;
                string service;
                using (var node = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + id))
                {
                    if (node == null)
                        continue;
                    service = node.GetValue("Service", "") as string ?? "";
                }
                if (!String.Equals(service, "WINUSB", StringComparison.OrdinalIgnoreCase))
                {
                    why = "iPhone interface 1 uses " + (service.Length == 0 ? "no driver" : service) +
                          " instead of WinUSB";
                    missing = true;
                    continue;
                }
                bool restarted = RemoveAppleFilters(id);
                for (int i = 0; i < (restarted ? 20 : 10); i++)
                {
                    if ((i > 0 || restarted) && SessionStop.WaitForStop(500))
                        throw new OperationCanceledException();
                    string path = InterfacePath(id);
                    if (path != null)
                        return path;
                }
                why = "no WinUSB path for interface 1";
            }
            return null;
        }

        static Dictionary<string, object> Req(string name)
        {
            var d = new Dictionary<string, object>();
            d["Label"] = App.Title;
            d["Request"] = name;
            return d;
        }

        static string Str(Dictionary<string, object> d, string key)
        {
            object v;
            return d.TryGetValue(key, out v) ? v as string : null;
        }

        // Prefer Apple Mobile Device Service, which owns interface 1 while it runs: this leaves Apple's
        // drivers and the registry untouched. Otherwise use WinUSB on interface 1.
        // A missing Apple driver is reported only if DHCP also fails.
        public static string Unlock(Target phone, Action<string, string> show)
        {
            if (!FiltersSuspended())
            {
                using (Stream service = AppleService.Connect(UsbMode.SerialOf(phone.Id), LockdownPort, 10000))
                {
                    if (service != null)
                    {
                        Log.Write("Pairing through Apple Mobile Device Service");
                        Activate(service, show);
                        return null;
                    }
                }
            }
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            string why;
            bool missing;
            string path = MuxPath(out why, out missing);
            if (path == null)
            {
                Log.Write("Skipped pairing: " + why);
                return missing ? why : null;
            }
            Mux mux;
            try
            {
                mux = new Mux(path);
            }
            catch (Win32Exception e)
            {
                Log.Write("Skipped pairing: " + DeviceMonitor.Describe(e));
                return null;
            }
            using (mux)
            {
                var c = mux.Connect(LockdownPort);
                try
                {
                    Activate(c, show);
                    return null;
                }
                finally
                {
                    c.Close();
                }
            }
        }

        // Start a session with the saved record, pairing again if the iPhone no longer knows this PC.
        static void Activate(Stream c, Action<string, string> show)
        {
            var ld = new Lockdown(c);
            var r = ld.Call(Req("QueryType"));
            if (Str(r, "Type") != "com.apple.mobile.lockdown")
                throw new IOException("iPhone lockdown service unavailable (" + Str(r, "Type") + ").");
            var q = Req("GetValue");
            q["Key"] = "UniqueDeviceID";
            string udid = Str(ld.Call(q), "Value");
            if (!PairingRecord.ValidId(udid))
                throw new IOException("Invalid iPhone identifier.");
            var rec = PairingRecord.Load(udid);
            if (rec != null)
            {
                string err = StartSession(ld, c, rec);
                if (err == null)
                    return;
                if (err != "InvalidHostID")
                    throw new IOException("The iPhone rejected the session: " + err);
                Log.Write("The iPhone no longer recognizes this PC. Pairing again.");
            }
            rec = Pair(ld, udid, show);
            string err2 = StartSession(ld, c, rec);
            if (err2 != null)
                throw new IOException("The iPhone rejected the session: " + err2);
        }

        static PairingRecord Pair(Lockdown ld, string udid, Action<string, string> show)
        {
            var q = Req("GetValue");
            q["Key"] = "DevicePublicKey";
            var r = ld.Call(q);
            object key;
            r.TryGetValue("Value", out key);
            if (!(key is byte[]))
                throw new IOException("iPhone public key unavailable (" + Str(r, "Error") + ").");
            var rec = PairingRecord.Create(udid, (byte[])key);
            var u = Req("SetValue");
            u["Key"] = "UntrustedHostBUID";
            u["Value"] = rec.Buid;
            string e0 = Str(ld.Call(u), "Error");
            if (e0 != null)
                Log.Write("UntrustedHostBUID: " + e0);
            var record = new Dictionary<string, object>();
            record["DeviceCertificate"] = rec.Device;
            record["HostCertificate"] = rec.Host;
            record["RootCertificate"] = rec.Root;
            record["HostID"] = rec.HostId;
            record["SystemBUID"] = rec.Buid;
            var options = new Dictionary<string, object>();
            options["ExtendedPairingErrors"] = true;
            DateTime start = DateTime.UtcNow;
            string last = null;
            while (true)
            {
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                var p = Req("Pair");
                p["PairRecord"] = record;
                p["ProtocolVersion"] = "2";
                p["PairingOptions"] = options;
                r = ld.Call(p);
                string err = Str(r, "Error");
                if (err == null)
                {
                    object bag;
                    if (r.TryGetValue("EscrowBag", out bag))
                        rec.Escrow = bag as byte[];
                    rec.Save();
                    Log.Write("This iPhone now trusts this PC.");
                    return rec;
                }
                if (err != last)
                {
                    Log.Write("Pairing: " + err);
                    last = err;
                }
                if (err == "PairingDialogResponsePending")
                    show("Trust this computer", "Tap Trust on your iPhone and enter your passcode.");
                else if (err == "PasswordProtected")
                    show("Unlock your iPhone", "Unlock your iPhone to see the trust request.");
                else if (err == "UserDeniedPairing")
                    throw new PairingDenied();
                else
                    throw new IOException("The iPhone rejected pairing: " + err);
                if ((DateTime.UtcNow - start).TotalMinutes > 3)
                    throw new TimeoutException("No response from the iPhone. Reconnect it to try again.");
                if (SessionStop.WaitForStop(2000))
                    throw new OperationCanceledException();
            }
        }

        // Return the lockdown error code or null on success.
        static string StartSession(Lockdown ld, Stream plain, PairingRecord rec)
        {
            var q = Req("StartSession");
            q["HostID"] = rec.HostId;
            q["SystemBUID"] = rec.Buid;
            var r = ld.Call(q);
            string err = Str(r, "Error");
            if (err != null)
                return err;
            string session = Str(r, "SessionID");
            object ssl;
            r.TryGetValue("EnableSessionSSL", out ssl);
            if (ssl is bool && (bool)ssl)
            {
                using (var cert = rec.Identity())
                using (var device = new X509Certificate2(rec.Device))
                using (var tls = new SslStream(plain, true,
                    (sender, peer, chain, errors) => PairingRecord.MatchesDevice(device, peer),
                    (sender, host, list, remote, issuers) => cert))
                {
                    tls.AuthenticateAsClient("iPhone", new X509CertificateCollection { cert },
                                             SslProtocols.Tls12, false);
                    Log.Write("Opened iPhone session (" + tls.SslProtocol + ")");
                    Stop(new Lockdown(tls), session);
                }
            }
            else
            {
                Log.Write("Opened unencrypted iPhone session");
                Stop(ld, session);
            }
            return null;
        }

        static void Stop(Lockdown ld, string session)
        {
            if (session == null)
                return;
            var q = Req("StopSession");
            q["SessionID"] = session;
            try
            {
                string e = Str(ld.Call(q), "Error");
                if (e != null)
                    Log.Write("StopSession: " + e);
            }
            catch (Exception e)
            {
                Log.Write("StopSession: " + DeviceMonitor.Describe(e));
            }
        }
    }

    sealed class PairingDenied : IOException
    {
        public PairingDenied() : base("Disconnect and reconnect your iPhone to try again.") {}
    }

    // Lockdown frames carry a four-byte big-endian length followed by a property list.
    sealed class Lockdown
    {
        readonly Stream s;
        public Lockdown(Stream s)
        {
            this.s = s;
        }

        public Dictionary<string, object> Call(Dictionary<string, object> request)
        {
            byte[] x = Plist.Write(request);
            var b = new byte[4 + x.Length];
            Mux.Put32(b, 0, x.Length);
            Buffer.BlockCopy(x, 0, b, 4, x.Length);
            s.Write(b, 0, b.Length);
            s.Flush();
            byte[] head = Exactly(s, 4);
            int len = Mux.Get32(head, 0);
            if (len <= 0 || len > 1 << 20)
                throw new IOException("Invalid lockdown response.");
            return Plist.Read(Exactly(s, len));
        }

        internal static byte[] Exactly(Stream s, int n)
        {
            var b = new byte[n];
            for (int got = 0; got < n;)
            {
                int r = s.Read(b, got, n - got);
                if (r <= 0)
                    throw new IOException("The iPhone closed the connection.");
                got += r;
            }
            return b;
        }
    }

    // XML property list types used by lockdown.
    static class Plist
    {
        public static byte[] Write(Dictionary<string, object> d)
        {
            var sb = new StringBuilder(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST " +
                "1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n");
            Value(sb, d);
            sb.Append("</plist>\n");
            return new UTF8Encoding(false).GetBytes(sb.ToString());
        }

        static void Value(StringBuilder sb, object v)
        {
            if (v is string)
                sb.Append("<string>").Append(Text((string)v)).Append("</string>\n");
            else if (v is byte[])
                sb.Append("<data>").Append(Convert.ToBase64String((byte[])v)).Append("</data>\n");
            else if (v is bool)
                sb.Append((bool)v ? "<true/>\n" : "<false/>\n");
            else if (v is int || v is long)
                sb.Append("<integer>").Append(Convert.ToInt64(v)).Append("</integer>\n");
            else if (v is Dictionary<string, object>)
            {
                sb.Append("<dict>\n");
                foreach (var kv in (Dictionary<string, object>)v)
                {
                    sb.Append("<key>").Append(Text(kv.Key)).Append("</key>\n");
                    Value(sb, kv.Value);
                }
                sb.Append("</dict>\n");
            }
            else if (v is List<object>)
            {
                sb.Append("<array>\n");
                foreach (object x in (List<object>)v)
                    Value(sb, x);
                sb.Append("</array>\n");
            }
            else
                throw new ArgumentException("Unsupported property list type: " +
                                            (v == null ? "null" : v.GetType().Name));
        }

        // XML parsers turn a raw carriage return into a line feed, so write it as a character reference.
        static string Text(string s)
        {
            return SecurityElement.Escape(s).Replace("\r", "&#xD;");
        }

        public static Dictionary<string, object> Read(byte[] data)
        {
            if (data.Length >= 6 && Encoding.ASCII.GetString(data, 0, 6) == "bplist")
                throw new IOException("Binary property lists are unsupported.");
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
            // Keep strings that contain only whitespace.
            var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
            using (var r = XmlReader.Create(new MemoryStream(data), settings))
                doc.Load(r);
            XmlElement root = doc.DocumentElement;
            XmlElement first = root == null ? null : Next(root.FirstChild);
            var d = first == null ? null : Parse(first, 0) as Dictionary<string, object>;
            if (d == null)
                throw new IOException("Invalid iPhone response.");
            return d;
        }

        static XmlElement Next(XmlNode n)
        {
            while (n != null && !(n is XmlElement))
                n = n.NextSibling;
            return (XmlElement)n;
        }

        // Lockdown replies nest a few levels. A deeper reply from a device posing as an iPhone would otherwise
        // overflow the stack, which ends the process without cleanup.
        const int MaxDepth = 32;

        static object Parse(XmlElement e, int depth)
        {
            if (depth > MaxDepth)
                throw new IOException("Property list nested too deeply.");
            switch (e.Name)
            {
            case "string":
                return e.InnerText;
            case "data":
                return Convert.FromBase64String(e.InnerText);
            case "integer":
                return Int64.Parse(e.InnerText.Trim(), System.Globalization.CultureInfo.InvariantCulture);
            case "real":
                return Double.Parse(e.InnerText.Trim(), System.Globalization.CultureInfo.InvariantCulture);
            case "true":
                return true;
            case "false":
                return false;
            case "date":
                return e.InnerText;
            case "array": {
                var l = new List<object>();
                for (var c = Next(e.FirstChild); c != null; c = Next(c.NextSibling))
                    l.Add(Parse(c, depth + 1));
                return l;
            }
            case "dict": {
                var d = new Dictionary<string, object>();
                for (var k = Next(e.FirstChild); k != null;)
                {
                    var v = Next(k.NextSibling);
                    if (k.Name != "key" || v == null)
                        throw new IOException("Invalid property list.");
                    d[k.InnerText] = Parse(v, depth + 1);
                    k = Next(v.NextSibling);
                }
                return d;
            }
            default:
                throw new IOException("Unknown property list element: " + e.Name);
            }
        }
    }
}
