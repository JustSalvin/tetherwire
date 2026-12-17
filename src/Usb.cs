using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Tetherwire
{
    // iPhone USB Ethernet is interface 2 of device 05AC:12A8.
    sealed class Target
    {
        internal const string HardwareId = @"USB\VID_05AC&PID_12A8&MI_02";
        const string Prefix = HardwareId + @"\";
        const string ParentPrefix = @"USB\VID_05AC&PID_12A8\";
        public string Id, Service;
        public readonly List<Guid> Guids = new List<Guid>();
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_List_SizeW(out int count, string filter, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_ListW(string filter, [Out] char[] list, int count, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_List_SizeW(out int count, ref Guid g, string id,
                                                             uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_ListW(ref Guid g, string id, [Out] char[] list, int n,
                                                        uint flags);
        static void Validate(int cr, int count)
        {
            if (cr != 0 || count < 1 || count > 4194304)
                throw new IOException("USB device list unavailable (" + cr + ").");
        }

        // Enumerate present USB devices.
        internal static string[] Present()
        {
            int n;
            Validate(CM_Get_Device_ID_List_SizeW(out n, "USB", 0x101), n);
            char[] names = new char[n];
            Validate(CM_Get_Device_ID_ListW("USB", names, n, 0x101), n);
            return new string(names).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        }

        // A single snapshot distinguishes a missing phone from a missing network interface.
        public static Target Find(out bool phonePresent)
        {
            phonePresent = false;
            Target found = null;
            foreach (string id in Present())
            {
                if (id.StartsWith(ParentPrefix, StringComparison.OrdinalIgnoreCase))
                    phonePresent = true;
                if (!id.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                    continue;
                phonePresent = true;
                if (found != null)
                    throw new IOException("Connect one iPhone at a time.");
                found = new Target();
                found.Id = id;
                using (var node = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + id))
                {
                    if (node == null)
                        throw new IOException("Device not present.");
                    found.Service = node.GetValue("Service", "") as string ?? "";
                    if (found.IsLibusbK)
                        using (var key = node.OpenSubKey("Device Parameters"))
                        {
                            if (key != null)
                                foreach (string prop in new[] { "DeviceInterfaceGUIDs",
                                                                "DeviceInterfaceGUID" })
                                {
                                    object x = key.GetValue(prop);
                                    foreach (string s in x as string[] ?? new string[] { x as string })
                                    {
                                        Guid g;
                                        if (Guid.TryParse(s, out g) && !found.Guids.Contains(g))
                                            found.Guids.Add(g);
                                    }
                                }
                        }
                }
            }
            return found;
        }

        public bool IsLibusbK { get { return String.Equals(Service, "libusbK", StringComparison.OrdinalIgnoreCase); } }

        public string DriverName { get { return Service.Length == 0 ? "no driver" : Service; } }

        public string DevicePath()
        {
            if (!IsLibusbK)
                throw new InvalidOperationException("Interface 2 uses " + DriverName +
                                                    " instead of libusbK.");
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Guid cls in Guids)
            {
                Guid g = cls;
                int n;
                Validate(CM_Get_Device_Interface_List_SizeW(out n, ref g, Id, 0), n);
                var list = new char[n];
                Validate(CM_Get_Device_Interface_ListW(ref g, Id, list, n, 0), n);
                foreach (string s in new string(list).Split(new[] { '\0' }))
                    if (s.StartsWith(@"\\?\USB#VID_05AC&PID_12A8&MI_02#", StringComparison.OrdinalIgnoreCase))
                        paths.Add(s);
            }
            if (paths.Count != 1)
                throw new IOException("No libusbK path. Reconnect your iPhone.");
            foreach (var p in paths)
                return p;
            throw new IOException();
        }
    }

    interface IAsyncPipe
    {
        void Submit(Transfer s, bool input);
        bool Wait(Transfer s, int milliseconds);
        int Finish(Transfer s, out int size, bool wait);
        void Abort(bool input);
    }

    sealed class Usb : IAsyncPipe, IDisposable
    {
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct Ctrl
        {
            public byte Type, Command;
            public ushort Value, Index, Size;
        }
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct Iface
        {
            public byte Len, Type, Number, Alt, Endpoints, Class, Sub, Proto, Text;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Pipe
        {
            public int Kind;
            public byte Id;
            public ushort Max;
            public byte Interval;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
                                                 uint mode, uint flags, IntPtr template);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_Initialize(SafeFileHandle f, out IntPtr h);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_Free(IntPtr h);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_QueryInterfaceSettings(IntPtr h, byte a, out Iface i);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_QueryPipe(IntPtr h, byte a, byte index, out Pipe p);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_SetCurrentAlternateSetting(IntPtr h, byte a);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_GetCurrentAlternateSetting(IntPtr h, out byte a);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_SetPipePolicy(IntPtr h, byte p, uint policy, uint bytes, ref uint val);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_GetPipePolicy(IntPtr h, byte p, uint policy, ref uint bytes, out byte val);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_ControlTransfer(IntPtr h, Ctrl c, [Out] byte[] data, uint len, out uint n,
                                                IntPtr ov);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_ReadPipe(IntPtr h, byte p, [Out] byte[] b, uint len, out uint n, IntPtr ov);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_WritePipe(IntPtr h, byte p, byte[] b, uint len, out uint n, IntPtr ov);
        [DllImport("libusbK.dll", EntryPoint = "UsbK_WritePipe", ExactSpelling = true, SetLastError = true)]
        static extern bool BeginOut(IntPtr handle, byte ep, IntPtr data, uint size, IntPtr transferred,
                                    IntPtr overlapped);
        [DllImport("libusbK.dll", EntryPoint = "UsbK_ReadPipe", ExactSpelling = true, SetLastError = true)]
        static extern bool BeginIn(IntPtr handle, byte ep, IntPtr data, uint size, IntPtr transferred,
                                   IntPtr overlapped);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_GetOverlappedResult(IntPtr handle, IntPtr ov, out uint n, bool wait);
        [DllImport("libusbK.dll", SetLastError = true)]
        static extern bool UsbK_AbortPipe(IntPtr handle, byte ep);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CancelIoEx(SafeFileHandle file, IntPtr overlapped);

        SafeFileHandle file;
        IntPtr h;
        byte input, output, prev;
        public int OutputPacketSize { get; private set; }
        bool switched;
        const uint RawIo = 0x07;
        bool restoreWritePolicy;
        static void Check(bool success, string op)
        {
            if (!success)
                throw new Win32Exception(Marshal.GetLastWin32Error(), op + " failed");
        }

        public Usb(Target t)
        {
            string path = t.DevicePath();
            if (!File.Exists(Path.Combine(Environment.SystemDirectory, "libusbK.dll")))
                throw new IOException(
                    "libusbK.dll is missing from System32. Reinstall the driver from the tray menu.");
            try
            {
                file = CreateFileW(path, 0xc0000000, 3, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero);
                Check(!file.IsInvalid, "Opening iPhone");
                Check(UsbK_Initialize(file, out h), "Initializing libusbK");
                Iface d;
                Check(UsbK_QueryInterfaceSettings(h, 1, out d), "Checking USB interface");
                if (d.Number != 2 || d.Alt != 1 || d.Class != 255 || d.Sub != 253 || d.Proto != 1)
                    throw new InvalidDataException("Unexpected iPhone USB interface.");
                for (byte i = 0; i < d.Endpoints; i++)
                {
                    Pipe p;
                    Check(UsbK_QueryPipe(h, 1, i, out p), "Checking endpoints");
                    if (p.Kind != 2)
                        continue;
                    if ((p.Id & 128) != 0)
                    {
                        if (input != 0)
                            throw new InvalidDataException("Multiple input endpoints");
                        input = p.Id;
                    }
                    else
                    {
                        if (output != 0)
                            throw new InvalidDataException("Multiple output endpoints");
                        output = p.Id;
                        OutputPacketSize = p.Max;
                    }
                }
                if (input == 0 || output == 0 || OutputPacketSize < 8)
                    throw new InvalidDataException("Missing bulk endpoints");
                Check(UsbK_GetCurrentAlternateSetting(h, out prev), "Reading USB configuration");
                Timeout(0, 2000);
            }
            catch
            {
                Dispose();
                throw;
            }
        }
        void Timeout(byte pipe, uint ms)
        {
            Check(UsbK_SetPipePolicy(h, pipe, 3, 4, ref ms), "Setting timeout");
        }

        // Synchronous reads during DHCP need the pipe timeout. Queued reads must not have one: it cancels a
        // read that is receiving an NCM block, and the rest of the block then arrives as a broken one.
        public void DisableReadTimeout()
        {
            Timeout(input, 0);
        }

        // Parallel writes prevent the USB transmit queue from limiting the rate of TCP acknowledgements.
        public void EnableParallelWrites()
        {
            uint size = 1;
            byte current;
            if (UsbK_GetPipePolicy(h, output, RawIo, ref size, out current) && size == 1)
            {
                if (current != 0)
                    return;
                uint enabled = 1;
                if (UsbK_SetPipePolicy(h, output, RawIo, 1, ref enabled))
                {
                    restoreWritePolicy = true;
                    size = 1;
                    if (UsbK_GetPipePolicy(h, output, RawIo, ref size, out current) && current != 0)
                    {
                        Log.Write("Parallel USB writes enabled");
                        return;
                    }
                    RestoreWritePolicy();
                }
            }
            Log.Write("Using standard USB writes");
        }
        void RestoreWritePolicy()
        {
            if (!restoreWritePolicy)
                return;
            uint disabled = 0;
            if (UsbK_SetPipePolicy(h, output, RawIo, 1, ref disabled))
                restoreWritePolicy = false;
            else
                Log.Write("Restoring USB write policy: " + Marshal.GetLastWin32Error());
        }

        public byte[] GetMac()
        {
            byte[] data = new byte[64];
            uint n;
            Check(UsbK_ControlTransfer(h, new Ctrl { Type = 0xc0, Command = 0, Index = 2, Size = 64 }, data,
                                       64, out n, IntPtr.Zero),
                  "Reading MAC address");
            if (n < 6)
                throw new InvalidDataException("Incomplete MAC address");
            Array.Resize(ref data, 6);
            return data;
        }

        // Apple control request enabling inbound NCM frames.
        public void Enable()
        {
            uint n;
            Check(UsbK_ControlTransfer(h, new Ctrl { Type = 0x41, Command = 4, Index = 2 }, null, 0, out n,
                                       IntPtr.Zero),
                  "Enabling NCM");
        }

        public void Start()
        {
            if (prev != 1)
            {
                Check(UsbK_SetCurrentAlternateSetting(h, 1), "Selecting configuration");
                switched = true;
            }
            Timeout(input, 650);
            Timeout(output, 1500);
        }

        public void Send(byte[] packet)
        {
            uint n;
            Check(UsbK_WritePipe(h, output, packet, (uint)packet.Length, out n, IntPtr.Zero), "USB send");
            if (n != packet.Length)
                throw new IOException("Incomplete USB write.");
        }

        public int Read(byte[] data)
        {
            uint n;
            if (!UsbK_ReadPipe(h, input, data, (uint)data.Length, out n, IntPtr.Zero))
            {
                int e = Marshal.GetLastWin32Error();
                if (e == 121 || e == 1460)
                    return 0;
                throw new Win32Exception(e, "USB read failed");
            }
            return checked((int)n);
        }

        public void Submit(Transfer s, bool read)
        {
            bool ok = read ? BeginIn(h, input, s.Buffer, (uint)s.Count, IntPtr.Zero, s.Over)
                           : BeginOut(h, output, s.Buffer, (uint)s.Count, IntPtr.Zero, s.Over);
            if (!ok)
            {
                int code = Marshal.GetLastWin32Error();
                if (code != 997)
                    throw new Win32Exception(code, "Starting USB transfer " + (read ? "RX" : "TX"));
            }
        }

        public bool Wait(Transfer s, int milliseconds)
        {
            return s.Wait(milliseconds);
        }

        public int Finish(Transfer s, out int size, bool wait)
        {
            uint n;
            for (;;)
            {
                if (UsbK_GetOverlappedResult(h, s.Over, out n, wait))
                {
                    size = (int)n;
                    return 0;
                }
                int err = Marshal.GetLastWin32Error();
                if (wait && err == 996)
                    continue;
                size = 0;
                return err;
            }
        }

        // Cancel queued requests as well as the current transfer to avoid waiting for every timeout.
        public void Abort(bool read)
        {
            if (!UsbK_AbortPipe(h, read ? input : output))
                Log.Write("AbortPipe " + Marshal.GetLastWin32Error() + ". Waiting for completion.");
            if (!CancelIoEx(file, IntPtr.Zero))
            {
                int e = Marshal.GetLastWin32Error();
                if (e != 1168)
                    Log.Write("CancelIoEx " + e);
            }
        }

        public void Dispose()
        {
            if (h != IntPtr.Zero)
            {
                RestoreWritePolicy();
                if (switched && !UsbK_SetCurrentAlternateSetting(h, prev))
                    Log.Write("Could not restore alternate USB setting.");
                UsbK_Free(h);
                h = IntPtr.Zero;
            }
            if (file != null)
                file.Dispose();
        }
    }

    // Each transfer owns its pinned buffer, x64 OVERLAPPED structure and manual-reset event.
    sealed class Transfer : IDisposable
    {
        public readonly byte[] Data;
        readonly long[] ov = new long[4];
        readonly ManualResetEvent signal;
        GCHandle dataPin, ovPin;
        public readonly IntPtr Buffer, Over;
        public int Count;
        public bool Active;
        public Transfer(int size)
        {
            if (IntPtr.Size != 8)
                throw new PlatformNotSupportedException("64-bit Windows required.");
            Data = new byte[size];
            signal = new ManualResetEvent(false);
            try
            {
                dataPin = GCHandle.Alloc(Data, GCHandleType.Pinned);
                ovPin = GCHandle.Alloc(ov, GCHandleType.Pinned);
                Buffer = dataPin.AddrOfPinnedObject();
                Over = ovPin.AddrOfPinnedObject();
                ov[3] = signal.SafeWaitHandle.DangerousGetHandle().ToInt64();
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        // The OVERLAPPED event is set when the transfer completes.
        public bool Wait(int milliseconds)
        {
            return signal.WaitOne(milliseconds);
        }

        public void Prepare(int n)
        {
            if (Active || n < 0 || n > Data.Length)
                throw new InvalidOperationException("Invalid USB buffer state.");
            Count = n;
            ov[0] = ov[1] = ov[2] = 0;
            signal.Reset();
        }

        public void Dispose()
        {
            if (Active)
                throw new InvalidOperationException("USB operation still active.");
            if (dataPin.IsAllocated)
                dataPin.Free();
            if (ovPin.IsAllocated)
                ovPin.Free();
            signal.Dispose();
        }
    }

    // One producer per direction. Session serializes writes from multiple threads.
    sealed class Transfers : IDisposable
    {
        readonly IAsyncPipe pipe;
        readonly Transfer[] slots;
        readonly bool input;
        readonly int packet;
        int first, count;
        Transfer spare;
        bool closed;
        public int Depth { get { return slots.Length; } }

        // packetSize is the OUT endpoint's maximum packet size. Use 0 for reads.
        public Transfers(IAsyncPipe io, bool read, int depth, int packetSize)
        {
            if (depth < 1 || depth > 32)
                throw new ArgumentOutOfRangeException("depth");
            if (!read && packetSize < 8)
                throw new ArgumentOutOfRangeException("packetSize");
            pipe = io;
            input = read;
            packet = packetSize;
            slots = new Transfer[depth];
            try
            {
                for (int i = 0; i < depth; i++)
                    slots[i] = new Transfer(read ? Ncm.Limit : 1514);
                if (read)
                {
                    spare = new Transfer(Ncm.Limit);
                    for (int i = 0; i < depth; i++)
                        Start(null, Ncm.Limit);
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }
        void Start(byte[] data, int len)
        {
            Transfer s = slots[(first + count) % Depth];
            s.Prepare(len);
            if (!input)
                System.Buffer.BlockCopy(data, 0, s.Data, 0, len);
            pipe.Submit(s, input);
            s.Active = true;
            count++;
        }
        int End(Transfer s)
        {
            int n;
            int err = pipe.Finish(s, out n, true);
            s.Active = false;
            count--;
            first = (first + 1) % Depth;
            if (input && (err == 121 || err == 1460))
                return 0; // No incoming data
            if (err != 0)
                throw new Win32Exception(err, "USB transfer " + (input ? "RX" : "TX"));
            if (n < 0 || n > s.Count || (!input && n != s.Count))
                throw new IOException("Invalid USB transfer length.");
            return n;
        }

        // The iPhone ends a frame at a short USB packet. A frame that fills whole packets needs a
        // zero-length write after it, or the iPhone joins it to the next frame and drops both.
        // libusbK ignores SHORT_PACKET_TERMINATE when RAW_IO is on, so send it explicitly.
        public void Write(byte[] data, int len)
        {
            if (closed || input || len < 14 || len > 1514)
                throw new InvalidOperationException("Invalid USB write.");
            Queue(data, len);
            if (len % packet == 0)
                Queue(data, 0);
        }

        void Queue(byte[] data, int len)
        {
            while (count >= Depth)
                End(slots[first]);
            Start(data, len);
        }

        public void Flush()
        {
            if (closed || input)
                throw new InvalidOperationException();
            while (count > 0)
                End(slots[first]);
        }

        // Wait up to waitMs for the oldest read, so the caller can check for stop. A read still pending
        // stays queued.
        public void Receive(Action<byte[], int> consume, int waitMs)
        {
            if (!input || closed || count != Depth)
                throw new InvalidOperationException();
            Transfer s = slots[first];
            if (!pipe.Wait(s, waitMs))
                return;
            int n = End(s);
            // Submit the spare buffer before processing the completed block.
            slots[(first + count) % Depth] = spare;
            spare = s;
            Start(null, Ncm.Limit);
            if (n > 0)
                consume(s.Data, n);
        }

        public void Dispose()
        {
            if (closed)
                return;
            closed = true;
            if (count > 0)
                pipe.Abort(input);
            // Drain all pending operations before releasing pinned memory. Reads have no driver timeout:
            // if one survives the cancel, leave every buffer pinned to the driver, which completes the
            // requests when the device handle closes.
            while (count > 0)
            {
                Transfer s = slots[first];
                if (!pipe.Wait(s, 5000))
                {
                    Log.Write("USB transfers did not stop; leaving " + count + " buffers to the driver");
                    return;
                }
                int ignored;
                pipe.Finish(s, out ignored, true);
                s.Active = false;
                first = (first + 1) % Depth;
                count--;
            }
            if (spare != null)
                spare.Dispose();
            foreach (Transfer s in slots)
                if (s != null)
                    s.Dispose();
        }
    }
}
