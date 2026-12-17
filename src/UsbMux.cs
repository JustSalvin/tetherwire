using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace IPhoneUsb
{
    // WinUSB transport for the usbmux interface (255/254/2).
    sealed class WinUsb : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        struct PipeInfo
        {
            public int Type;
            public byte Id;
            public ushort MaxPacket;
            public byte Interval;
        }

        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_Initialize(SafeFileHandle f, out IntPtr h);
        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_Free(IntPtr h);
        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_QueryPipe(IntPtr h, byte alt, byte index, out PipeInfo p);
        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_SetPipePolicy(IntPtr h, byte pipe, uint policy, uint len, ref uint value);
        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_WritePipe(IntPtr h, byte pipe, byte[] b, uint len, out uint n, IntPtr ov);
        [DllImport("winusb.dll", SetLastError = true)]
        static extern bool WinUsb_ReadPipe(IntPtr h, byte pipe, byte[] b, uint len, out uint n, IntPtr ov);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sec, uint mode,
                                                 uint flags, IntPtr template);
        readonly SafeFileHandle file;
        readonly IntPtr handle;
        readonly byte inPipe, outPipe;

        public WinUsb(string path)
        {
            file = CreateFileW(path, 0xC0000000, 3, IntPtr.Zero, 3, 0x40000080 /* OVERLAPPED|NORMAL */,
                               IntPtr.Zero);
            if (file.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Opening pairing interface");
            if (!WinUsb_Initialize(file, out handle))
            {
                int e = Marshal.GetLastWin32Error();
                file.Dispose();
                throw new Win32Exception(e, "Initializing WinUSB for pairing");
            }
            for (byte i = 0; i < 8; i++)
            {
                PipeInfo p;
                if (!WinUsb_QueryPipe(handle, 0, i, out p))
                    break;
                if (p.Type == 2)
                {
                    if ((p.Id & 0x80) != 0)
                        inPipe = p.Id;
                    else
                        outPipe = p.Id;
                }
            }
            if (inPipe == 0 || outPipe == 0)
            {
                Dispose();
                throw new IOException("No data endpoints on the pairing interface.");
            }
            uint on = 1;
            WinUsb_SetPipePolicy(handle, outPipe, 1 /* SHORT_PACKET_TERMINATE */, 1, ref on);
            uint t = 3000;
            WinUsb_SetPipePolicy(handle, outPipe, 3 /* PIPE_TRANSFER_TIMEOUT */, 4, ref t);
            t = 1000;
            WinUsb_SetPipePolicy(handle, inPipe, 3, 4, ref t);
        }

        public void Write(byte[] b)
        {
            uint n;
            if (!WinUsb_WritePipe(handle, outPipe, b, (uint)b.Length, out n, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Sending to iPhone (usbmux)");
        }

        // Return the byte count or -1 on timeout.
        public int Read(byte[] b)
        {
            uint n;
            if (WinUsb_ReadPipe(handle, inPipe, b, (uint)b.Length, out n, IntPtr.Zero))
                return (int)n;
            int e = Marshal.GetLastWin32Error();
            if (e == 121)
                return -1;
            throw new Win32Exception(e, "Receiving from iPhone (usbmux)");
        }

        public void Dispose()
        {
            if (handle != IntPtr.Zero)
                WinUsb_Free(handle);
            file.Dispose();
        }
    }

    // USB multiplexing with a minimal TCP stream for lockdown.
    sealed class Mux : IDisposable
    {
        const int ProtoVersion = 0, ProtoSetup = 2, ProtoTcp = 6;
        const byte Syn = 0x02, Rst = 0x04, Ack = 0x10, Fin = 0x01;
        readonly WinUsb usb;
        readonly byte[] chunk = new byte[65536];
        byte[] pending = new byte[0];
        int version;
        ushort txSeq, rxSeq, nextPort = 1;
        MuxConnection active;

        public static void Put32(byte[] b, int o, int v)
        {
            b[o] = (byte)(v >> 24);
            b[o + 1] = (byte)(v >> 16);
            b[o + 2] = (byte)(v >> 8);
            b[o + 3] = (byte)v;
        }

        public static int Get32(byte[] b, int o)
        {
            return b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3];
        }

        static void Put16(byte[] b, int o, int v)
        {
            b[o] = (byte)(v >> 8);
            b[o + 1] = (byte)v;
        }

        static ushort Get16(byte[] b, int o)
        {
            return (ushort)(b[o] << 8 | b[o + 1]);
        }

        public Mux(string path)
        {
            usb = new WinUsb(path);
            try
            {
                var vh = new byte[12];
                Put32(vh, 0, 2);
                Send(ProtoVersion, vh, null, 0, 0);
                DateTime deadline = DateTime.UtcNow.AddSeconds(5);
                while (version == 0)
                {
                    byte[] f = Receive(deadline);
                    if (Get32(f, 0) != ProtoVersion)
                        continue;
                    if (f.Length < 20)
                        throw new IOException("Invalid usbmux response.");
                    int major = Get32(f, 8);
                    if (major != 1 && major != 2)
                        throw new IOException("usbmux version " + major + " is unsupported.");
                    version = major;
                }
                if (version >= 2)
                    Send(ProtoSetup, new byte[0], new byte[] { 7 }, 0, 1);
            }
            catch
            {
                usb.Dispose();
                throw;
            }
        }

        int HeaderSize
        {
            get { return version < 2 ? 8 : 16; }
        }

        void Send(int proto, byte[] header, byte[] data, int off, int len)
        {
            int hs = HeaderSize, total = hs + header.Length + len;
            var b = new byte[total];
            Put32(b, 0, proto);
            Put32(b, 4, total);
            if (version >= 2)
            {
                Put32(b, 8, unchecked((int)0xFEEDFACE));
                if (proto == ProtoSetup)
                {
                    txSeq = 0;
                    rxSeq = 0xFFFF;
                }
                Put16(b, 12, txSeq);
                Put16(b, 14, rxSeq);
                txSeq++;
            }
            Buffer.BlockCopy(header, 0, b, hs, header.Length);
            if (len > 0)
                Buffer.BlockCopy(data, off, b, hs + header.Length, len);
            usb.Write(b);
        }

        // Read a complete packet including its header.
        byte[] Receive(DateTime deadline)
        {
            while (true)
            {
                if (pending.Length >= 8)
                {
                    int len = Get32(pending, 4);
                    if (len < HeaderSize || len > 1 << 20)
                    {
                        pending = new byte[0];
                        throw new IOException("Invalid usbmux packet.");
                    }
                    if (pending.Length >= len)
                    {
                        var f = new byte[len];
                        Buffer.BlockCopy(pending, 0, f, 0, len);
                        var rest = new byte[pending.Length - len];
                        Buffer.BlockCopy(pending, len, rest, 0, rest.Length);
                        pending = rest;
                        if (version >= 2 && len >= 16)
                            rxSeq = Get16(f, 14);
                        return f;
                    }
                }
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                if (DateTime.UtcNow > deadline)
                    throw new TimeoutException("No response on the pairing interface.");
                int n = usb.Read(chunk);
                if (n > 0)
                {
                    var p = new byte[pending.Length + n];
                    Buffer.BlockCopy(pending, 0, p, 0, pending.Length);
                    Buffer.BlockCopy(chunk, 0, p, pending.Length, n);
                    pending = p;
                }
            }
        }

        internal void SendTcp(MuxConnection c, byte flags, byte[] data, int off, int len)
        {
            var h = new byte[20];
            Put16(h, 0, c.Local);
            Put16(h, 2, c.Remote);
            Put32(h, 4, (int)c.Seq);
            Put32(h, 8, (int)c.AckNo);
            h[12] = 0x50;
            h[13] = flags;
            Put16(h, 14, 131072 >> 8);
            Send(ProtoTcp, h, data, off, len);
        }

        // Dispatch one packet to the active connection.
        internal void Pump(DateTime deadline)
        {
            byte[] f = Receive(deadline);
            if (Get32(f, 0) != ProtoTcp)
                return;
            int o = HeaderSize;
            if (f.Length < o + 20)
                return;
            var c = active;
            if (c == null || Get16(f, o) != c.Remote || Get16(f, o + 2) != c.Local)
                return;
            byte flags = f[o + 13];
            int data = o + (f[o + 12] >> 4) * 4;
            if (c.State == 0)
            {
                if (flags == (Syn | Ack))
                {
                    c.Seq++;
                    c.AckNo++;
                    SendTcp(c, Ack, null, 0, 0);
                    c.State = 1;
                }
                else
                    c.State = 2;
                return;
            }
            if ((flags & (Rst | Fin)) != 0 || (flags & Ack) == 0)
            {
                c.State = 2;
                return;
            }
            int n = f.Length - data;
            if (n > 0)
            {
                c.Deliver(f, data, n);
                c.AckNo += (uint)n;
                SendTcp(c, Ack, null, 0, 0);
            }
        }

        public MuxConnection Connect(ushort port)
        {
            var c = new MuxConnection(this, nextPort++, port);
            active = c;
            SendTcp(c, Syn, null, 0, 0);
            DateTime deadline = DateTime.UtcNow.AddSeconds(10);
            while (c.State == 0)
                Pump(deadline);
            if (c.State != 1)
                throw new IOException("The iPhone refused a connection to service " + port + ".");
            return c;
        }

        internal void Reset(MuxConnection c)
        {
            if (c.State == 1)
            {
                try
                {
                    SendTcp(c, Rst, null, 0, 0);
                }
                catch (Exception)
                {
                }
            }
            c.State = 2;
            if (active == c)
                active = null;
        }

        public void Dispose()
        {
            usb.Dispose();
        }
    }

    sealed class MuxConnection : Stream
    {
        readonly Mux mux;
        public readonly ushort Local, Remote;
        public uint Seq, AckNo;
        public int State; // 0 opening, 1 open, 2 closed
        byte[] rx = new byte[0];
        int rxStart;

        public MuxConnection(Mux mux, ushort local, ushort remote)
        {
            this.mux = mux;
            Local = local;
            Remote = remote;
        }

        internal void Deliver(byte[] d, int off, int len)
        {
            int avail = rx.Length - rxStart;
            var n = new byte[avail + len];
            Buffer.BlockCopy(rx, rxStart, n, 0, avail);
            Buffer.BlockCopy(d, off, n, avail, len);
            rx = n;
            rxStart = 0;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(20);
            while (rx.Length - rxStart == 0)
            {
                if (State != 1)
                    return 0;
                mux.Pump(deadline);
            }
            int n = Math.Min(count, rx.Length - rxStart);
            Buffer.BlockCopy(rx, rxStart, buffer, offset, n);
            rxStart += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            while (count > 0)
            {
                if (State != 1)
                    throw new IOException("The iPhone closed the connection.");
                int n = Math.Min(count, 16384);
                mux.SendTcp(this, 0x10, buffer, offset, n);
                Seq += (uint)n;
                offset += n;
                count -= n;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                mux.Reset(this);
            base.Dispose(disposing);
        }

        public override void Flush() {}
        public override bool CanRead { get { return true; } }

        public override bool CanWrite { get { return true; } }

        public override bool CanSeek { get { return false; } }

        public override long Length
        {
            get {
                throw new NotSupportedException();
            }
        }

        public override long Position
        {
            get {
                throw new NotSupportedException();
            }
            set {
                throw new NotSupportedException();
            }
        }

        public override long Seek(long o, SeekOrigin s)
        {
            throw new NotSupportedException();
        }

        public override void SetLength(long v)
        {
            throw new NotSupportedException();
        }
    }

    // Apple Mobile Device Service speaks the usbmuxd protocol on 127.0.0.1:27015.
    static class AppleService
    {
        const int Port = 27015;

        // A stream to a port on the first USB iPhone the service lists, or null if the service is not
        // running, lists no USB iPhone within waitMs, or refuses the connection.
        public static Stream Connect(ushort port, int waitMs)
        {
            NetworkStream c = null;
            try
            {
                long device;
                for (int waited = 0;; waited += 500)
                {
                    using (var s = Open())
                    {
                        if (s == null)
                            return null;
                        device = FirstUsbDevice(Call(s, Request("ListDevices")));
                    }
                    if (device >= 0)
                        break;
                    if (waited >= waitMs)
                        return null;
                    if (SessionStop.WaitForStop(500))
                        throw new OperationCanceledException();
                }
                c = Open();
                if (c == null)
                    return null;
                var q = Request("Connect");
                q["DeviceID"] = device;
                q["PortNumber"] = (long)(ushort)IPAddress.HostToNetworkOrder(unchecked((short)port));
                object result;
                Call(c, q).TryGetValue("Number", out result);
                if (result is long && (long)result == 0)
                {
                    var open = c;
                    c = null;
                    return open;
                }
                Log.Write("Apple Mobile Device Service refused the connection (" + result + ")");
                return null;
            }
            catch (IOException e)
            {
                Log.Write("Apple Mobile Device Service: " + e.Message);
                return null;
            }
            finally
            {
                if (c != null)
                    c.Dispose();
            }
        }

        static NetworkStream Open()
        {
            var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                IAsyncResult pending = sock.BeginConnect(IPAddress.Loopback, Port, null, null);
                if (pending.AsyncWaitHandle.WaitOne(500))
                {
                    sock.EndConnect(pending);
                    return new NetworkStream(sock, true) { ReadTimeout = 15000, WriteTimeout = 15000 };
                }
            }
            catch (SocketException)
            {
            }
            sock.Close();
            return null;
        }

        static Dictionary<string, object> Request(string type)
        {
            var q = new Dictionary<string, object>();
            q["MessageType"] = type;
            q["ProgName"] = "iPhoneUSB";
            q["ClientVersionString"] = "iPhoneUSB";
            return q;
        }

        static Dictionary<string, object> Call(Stream s, Dictionary<string, object> q)
        {
            byte[] f = Frame(q);
            s.Write(f, 0, f.Length);
            return Read(s);
        }

        // Header: total length, version 1, message 8 (plist), tag; little-endian. Then an XML plist.
        internal static byte[] Frame(Dictionary<string, object> q)
        {
            byte[] body = Plist.Write(q);
            var b = new byte[16 + body.Length];
            int[] head = { b.Length, 1, 8, 1 };
            for (int i = 0; i < 4; i++)
                Buffer.BlockCopy(BitConverter.GetBytes(head[i]), 0, b, 4 * i, 4);
            Buffer.BlockCopy(body, 0, b, 16, body.Length);
            return b;
        }

        internal static Dictionary<string, object> Read(Stream s)
        {
            byte[] h = Lockdown.Exactly(s, 16);
            int len = BitConverter.ToInt32(h, 0);
            if (len < 16 || len > 1 << 20 || BitConverter.ToInt32(h, 8) != 8)
                throw new IOException("Invalid reply.");
            return Plist.Read(Lockdown.Exactly(s, len - 16));
        }

        internal static long FirstUsbDevice(Dictionary<string, object> reply)
        {
            object list;
            reply.TryGetValue("DeviceList", out list);
            foreach (object item in list as List<object> ?? new List<object>())
            {
                var d = item as Dictionary<string, object>;
                object props, type, id;
                if (d != null && d.TryGetValue("Properties", out props) && props is Dictionary<string, object> &&
                    ((Dictionary<string, object>)props).TryGetValue("ConnectionType", out type) &&
                    type as string == "USB" && d.TryGetValue("DeviceID", out id) && id is long)
                    return (long)id;
            }
            return -1;
        }
    }
}
