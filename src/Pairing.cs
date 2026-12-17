using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net.Security;
using System.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace Tetherwire
{
    // Pair with the iPhone if needed and turn on tethering through a short lockdown session.
    static class Pairing
    {
        const string MuxPrefix = Devices.PairingId + @"\";
        const ushort LockdownPort = 62078;

        // The pairing interface of the iPhone whose USB device is parent, or null.
        static string PairingInterface(string parent)
        {
            foreach (string id in Devices.Present())
                if (id.StartsWith(MuxPrefix, StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(Devices.Parent(id), parent, StringComparison.OrdinalIgnoreCase))
                    return id;
            return null;
        }

        // Locate the WinUSB path for the pairing interface.
        static string MuxPath(string id, out string why, out bool missing)
        {
            why = "iPhone interface 1 is missing";
            missing = false;
            if (id == null)
                return null;
            string service = Devices.Service(id);
            if (service == null)
                return null;
            if (!String.Equals(service, "WINUSB", StringComparison.OrdinalIgnoreCase))
            {
                why = "iPhone interface 1 uses " + (service.Length == 0 ? "no driver" : service) + " instead of WinUSB";
                missing = true;
                return null;
            }
            bool restarted = UsbMode.SuspendPairingFilters(id);
            for (int i = 0; i < (restarted ? 20 : 10); i++)
            {
                if ((i > 0 || restarted) && SessionStop.WaitForStop(500))
                    throw new OperationCanceledException();
                foreach (Guid cls in Devices.Classes(id))
                {
                    try
                    {
                        string[] paths = Devices.Interfaces(cls, id);
                        if (paths.Length > 0)
                            return paths[0];
                    }
                    catch (IOException)
                    {
                        // The interface may be restarting; another class may still have a path.
                    }
                }
            }
            why = "no WinUSB path for interface 1";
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
            // The pairing interface and the serial number of the iPhone that offers the network interface.
            string parent = Devices.Parent(phone.Id);
            if (parent == null || !parent.StartsWith(Devices.PhonePrefix, StringComparison.OrdinalIgnoreCase) ||
                parent.Length == Devices.PhonePrefix.Length)
                throw new IOException("The iPhone's USB device is missing. Reconnect your iPhone.");
            string pairing = PairingInterface(parent);
            if (pairing == null || !UsbMode.PairingFiltersSuspended(pairing))
            {
                using (Stream service = AppleService.Connect(parent.Substring(Devices.PhonePrefix.Length), LockdownPort,
                                                             10000))
                {
                    if (service != null)
                    {
                        Log.Write("Pairing through Apple Mobile Device Service");
                        using (SessionStop.Interrupt(service.Close)) // Stop does not wait for a read to time out
                            Activate(service, show);
                        return null;
                    }
                }
            }
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            string why;
            bool missing;
            string path = MuxPath(pairing, out why, out missing);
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
            catch (Win32Exception e) // The interface did not open; handshake errors are IOExceptions
            {
                Log.Write("Skipped pairing: " + Log.Describe(e));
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
                throw new IOException("iPhone lockdown service unavailable (" + (Str(r, "Type") ?? Str(r, "Error")) +
                                      ").");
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
            var patience = new Deadline(180000);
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
                string err = r.ContainsKey("Error") ? Str(r, "Error") ?? "unknown error" : null;
                if (err == null)
                {
                    rec.Save(); // The escrow bag in the reply is not kept: nothing here uses it
                    Log.Write("This iPhone now trusts this PC.");
                    return rec;
                }
                if (err != last)
                {
                    Log.Write("Pairing: " + err);
                    last = err;
                }
                if (err == "PairingDialogResponsePending")
                    show(DeviceMonitor.TrustComputer, "Tap Trust on your iPhone and enter your passcode.");
                else if (err == "PasswordProtected")
                    show(DeviceMonitor.UnlockPhone, "Unlock your iPhone to see the trust request.");
                else if (err == "UserDeniedPairing")
                    throw new ReconnectRequired(ReconnectRequired.Declined);
                else
                    throw new IOException("The iPhone rejected pairing: " + err);
                if (patience.Passed) // Asking again would show a new request to a user who is not there
                    throw new ReconnectRequired(ReconnectRequired.NoAnswer);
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
            // Only a session authenticated with the key the iPhone gave when it trusted this PC.
            if (String.IsNullOrEmpty(session) || !(ssl is bool && (bool)ssl))
                throw new IOException("The iPhone did not offer an encrypted session.");
            bool mismatch = false;
            using (var cert = rec.Identity())
            using (var device = new X509Certificate2(rec.Device))
            using (var tls = new SslStream(new Bounded(plain, 30), true,
                (sender, peer, chain, errors) =>
                {
                    bool ok = PairingRecord.MatchesDevice(device, peer);
                    mismatch = !ok;
                    return ok;
                },
                (sender, host, list, remote, issuers) => cert))
            {
                try
                {
                    tls.AuthenticateAsClient("iPhone", new X509CertificateCollection { cert }, SslProtocols.Tls12,
                                             false);
                }
                catch (Exception e) // SslStream wraps what Bounded throws
                {
                    // The key stays pinned: trusting a new one takes the user deleting the record.
                    if (mismatch)
                        throw new IOException("The iPhone's key does not match the one saved when it trusted this " +
                                              "PC. To trust it again, delete " + rec.Location + ".", e);
                    if (SessionStop.Stop || e.InnerException is OperationCanceledException)
                        throw new OperationCanceledException();
                    if (e.InnerException is TimeoutException)
                        throw new TimeoutException(e.InnerException.Message, e);
                    throw;
                }
                Log.Write("Opened iPhone session (" + tls.SslProtocol + ")");
                StopSession(new Lockdown(tls), session);
            }
            return null;
        }

        static void StopSession(Lockdown ld, string session)
        {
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
                Log.Write("StopSession: " + Log.Describe(e));
            }
        }
    }

    // A new attempt waits until the iPhone is reconnected: the trust request was declined or not answered, or
    // Windows deferred a restart of the pairing interface.
    sealed class ReconnectRequired : IOException
    {
        internal const string Declined = "Trust request declined", NoAnswer = "No answer to the trust request",
                              Reconnect = "Reconnect your iPhone",
                              Replug = "Disconnect and reconnect your iPhone to try again.";
        public readonly string Status;
        public ReconnectRequired(string status) : base(Replug)
        {
            Status = status;
        }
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
            Bytes.Put32(b, 0, x.Length);
            Buffer.BlockCopy(x, 0, b, 4, x.Length);
            s.Write(b, 0, b.Length);
            s.Flush();
            var deadline = new Deadline(30000); // A device that trickles bytes cannot hold the worker
            byte[] head = Exactly(s, 4, deadline);
            int len = Bytes.U32(head, 0);
            if (len <= 0 || len > 1 << 20)
                throw new IOException("Invalid lockdown response.");
            return Plist.Read(Exactly(s, len, deadline));
        }

        internal static byte[] Exactly(Stream s, int n, Deadline deadline)
        {
            var b = new byte[n];
            int timeout = s.CanTimeout ? s.ReadTimeout : 0;
            for (int got = 0; got < n;)
            {
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                if (deadline.Passed)
                    throw new TimeoutException("The iPhone answered too slowly.");
                if (timeout > 0)
                    s.ReadTimeout = Math.Min(timeout, deadline.Left); // No read past the deadline
                int r = s.Read(b, got, n - got);
                if (r <= 0)
                    throw new IOException("The connection to the iPhone closed.");
                got += r;
            }
            if (timeout > 0) // Only on success: after a failure the stream may be closed, and is not used again
                s.ReadTimeout = timeout;
            return b;
        }
    }

    // One deadline for all the reads and writes of the TLS negotiation, which reads many times.
    sealed class Bounded : Stream
    {
        readonly Stream s;
        readonly Deadline deadline;
        readonly int timeout; // Of each read of s, 0 if it has none

        public Bounded(Stream s, int seconds)
        {
            this.s = s;
            deadline = new Deadline(seconds * 1000);
            timeout = s.CanTimeout ? s.ReadTimeout : 0;
        }

        void Check()
        {
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            if (deadline.Passed)
                throw new TimeoutException("The iPhone answered too slowly.");
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Check();
            if (timeout > 0)
                s.ReadTimeout = Math.Min(timeout, deadline.Left);
            return s.Read(buffer, offset, count);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            Check();
            s.Write(buffer, offset, count);
        }

        public override void Flush()
        {
            s.Flush();
        }

        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        public override long Seek(long offset, SeekOrigin origin)
        {
            throw new NotSupportedException();
        }
        public override void SetLength(long value)
        {
            throw new NotSupportedException();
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
            // Lockdown replies nest a few levels. Refuse deeper documents before building the tree, whose text
            // properties recurse: a device posing as an iPhone could otherwise overflow the stack, which ends the
            // process without cleanup. The reader itself does not recurse.
            using (var r = XmlReader.Create(new MemoryStream(data), settings))
                while (r.Read())
                    if (r.Depth > MaxDepth)
                        throw new IOException("Property list nested too deeply.");
            var doc = new XmlDocument { XmlResolver = null, PreserveWhitespace = true }; // Keep whitespace strings
            using (var r = XmlReader.Create(new MemoryStream(data), settings))
                doc.Load(r);
            XmlElement root = doc.DocumentElement;
            XmlElement first = root == null ? null : Next(root.FirstChild);
            var d = first == null ? null : Parse(first) as Dictionary<string, object>;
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

        const int MaxDepth = 32;

        static object Parse(XmlElement e)
        {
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
                    l.Add(Parse(c));
                return l;
            }
            case "dict": {
                var d = new Dictionary<string, object>();
                for (var k = Next(e.FirstChild); k != null;)
                {
                    var v = Next(k.NextSibling);
                    if (k.Name != "key" || v == null)
                        throw new IOException("Invalid property list.");
                    d[k.InnerText] = Parse(v);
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
