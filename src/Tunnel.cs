using System;
using System.ComponentModel;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Tetherwire
{
    // IPv4 tunnel backed by the verified Wintun library.
    sealed class Tunnel : IDisposable
    {
        const string Dll = "wintun.dll";
        // Reuse the network profile across connections.
        static readonly Guid Identity = new Guid("6f2b7c1e-4a53-4d1b-9c55-1b0e5a3d9a21");
        [DllImport(Dll, EntryPoint = "WintunCreateAdapter", CharSet = CharSet.Unicode, ExactSpelling = true,
                   SetLastError = true)]
        static extern IntPtr CreateWithGuid(string name, string kind, ref Guid guid);
        [DllImport(Dll, EntryPoint = "WintunCreateAdapter", CharSet = CharSet.Unicode, ExactSpelling = true,
                   SetLastError = true)]
        static extern IntPtr CreateRandom(string name, string kind, IntPtr guid);
        [DllImport(Dll)]
        static extern void WintunCloseAdapter(IntPtr a);
        [DllImport(Dll)]
        static extern void WintunGetAdapterLUID(IntPtr a, out ulong luid);
        [DllImport(Dll, SetLastError = true)]
        static extern IntPtr WintunStartSession(IntPtr a, uint capacity);
        [DllImport(Dll)]
        static extern void WintunEndSession(IntPtr s);
        [DllImport(Dll, SetLastError = true)]
        static extern IntPtr WintunGetReadWaitEvent(IntPtr s);
        [DllImport(Dll, SetLastError = true)]
        static extern IntPtr WintunReceivePacket(IntPtr s, out uint size);
        [DllImport(Dll)]
        static extern void WintunReleaseReceivePacket(IntPtr s, IntPtr packet);
        [DllImport(Dll, SetLastError = true)]
        static extern IntPtr WintunAllocateSendPacket(IntPtr s, uint size);
        [DllImport(Dll)]
        static extern void WintunSendPacket(IntPtr s, IntPtr packet);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForMultipleObjects(int count, IntPtr[] handles, bool all, uint ms);
        [DllImport("cfgmgr32.dll")]
        static extern uint CMP_WaitNoPendingInstallEvents(uint ms);
        [StructLayout(LayoutKind.Explicit, Size = 80)]
        struct Row
        {
            [FieldOffset(0)]
            public ushort Family;
            [FieldOffset(4)]
            public uint Ip;
            [FieldOffset(32)]
            public ulong Luid;
            [FieldOffset(52)]
            public uint Valid;
            [FieldOffset(56)]
            public uint Preferred;
            [FieldOffset(60)]
            public byte Prefix;
            [FieldOffset(64)]
            public int Dad;
        }

        [DllImport("iphlpapi.dll")]
        static extern void InitializeUnicastIpAddressEntry(out Row row);
        [DllImport("iphlpapi.dll")]
        static extern uint CreateUnicastIpAddressEntry(ref Row row);
        [DllImport("iphlpapi.dll")]
        static extern uint GetUnicastIpAddressEntry(ref Row row);
        [DllImport("iphlpapi.dll")]
        static extern uint SetUnicastIpAddressEntry(ref Row row);
        [DllImport("iphlpapi.dll")]
        static extern uint DeleteUnicastIpAddressEntry(ref Row row);
        [DllImport("iphlpapi.dll")]
        static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint idx);
        [DllImport("iphlpapi.dll")]
        static extern uint GetBestInterface(uint dst, out uint idx);

        IntPtr adapter, session;
        IntPtr[] waits; // The adapter's read event, then the session stop
        Row row;
        bool assigned, preferred; // preferred: the choice last applied to the adapter
        public uint Index { get; private set; }
        public ulong Luid { get { return Index != 0 ? row.Luid : 0; } }

        public static void CheckWindows()
        {
            Row initial;
            InitializeUnicastIpAddressEntry(out initial);
            // Version 2004 (build 19041) added SetInterfaceDnsSettings. OSVersion reports the real build because
            // Tetherwire.manifest declares Windows 10 support.
            if (IntPtr.Size != 8 || Environment.OSVersion.Version.Build < 19041 || initial.Prefix != 255 ||
                initial.Valid != uint.MaxValue || initial.Preferred != uint.MaxValue)
                throw new IOException("Windows 10 (version 2004 or later) or 11, x64, is required.");
        }

        // Reject local networks that overlap the hotspot subnet.
        public static void CheckNetwork()
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                foreach (var u in nic.GetIPProperties().UnicastAddresses)
                {
                    // A wider network that includes it (a 172.16.0.0/12 virtual switch or VPN) is fine: the
                    // tunnel's /28 route is more specific.
                    var ip = u.Address.GetAddressBytes();
                    if (ip.Length == 4 && Lease.Local(ip))
                        throw new IOException("This PC is already connected to the hotspot through \"" +
                                              nic.Name + "\". Disconnect it and try again.");
                }
            }
        }

        static IntPtr Handle(IntPtr h, string op)
        {
            if (h == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), op);
            return h;
        }

        // Wait for Windows to finish installing the device after a USB configuration change.
        static IntPtr CreateAdapter()
        {
            int err = 0;
            for (int attempt = 0; attempt < 3 && !SessionStop.Stop; attempt++)
            {
                // Up to 20 s for pending installations, in short waits so that Disable and Exit are not delayed.
                for (int i = 0; i < 40 && CMP_WaitNoPendingInstallEvents(500) != 0 && !SessionStop.Stop; i++)
                {
                }
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                Guid id = Identity;
                IntPtr a = CreateWithGuid(App.Title, App.Title, ref id);
                if (a != IntPtr.Zero)
                {
                    if (attempt > 0)
                        Log.Write("Created network adapter on attempt " + (attempt + 1));
                    return a;
                }
                err = Marshal.GetLastWin32Error();
                Log.Error("Creating network adapter, attempt " + (attempt + 1), err);
                if (SessionStop.WaitForStop(2000))
                    throw new OperationCanceledException();
            }
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            Log.Write("Using a temporary adapter GUID.");
            return Handle(CreateRandom(App.Title, App.Title, IntPtr.Zero), "Creating network adapter");
        }

        // The interface settings (metric, MTU, address detection) are set once the adapter exists, before it gets
        // the leased address.
        public void Open(Lease lease)
        {
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            Setup.PrepareWintun();
            adapter = CreateAdapter();
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            const uint ringCapacity = 2 * 1024 * 1024;
            session = Handle(WintunStartSession(adapter, ringCapacity), "Starting Wintun session");
            waits = new[] { Handle(WintunGetReadWaitEvent(session), "Wintun event"), SessionStop.Handle };
            InitializeUnicastIpAddressEntry(out row);
            WintunGetAdapterLUID(adapter, out row.Luid);
            uint idx;
            Routes.Check(ConvertInterfaceLuidToIndex(ref row.Luid, out idx), "Interface index");
            Index = idx;
            preferred = Setup.PreferPhone;
            Routes.Configure(this, preferred);
            row.Family = 2;
            row.Ip = BitConverter.ToUInt32(lease.Ip, 0);
            row.Prefix = 28;
            // The address lives as long as the lease, which may have aged while Windows installed the adapter.
            int left = lease.Left;
            if (left < 15)
                throw new IOException("The DHCP lease expired while the adapter was prepared. Reconnecting.");
            row.Valid = row.Preferred = (uint)left;
            Routes.Check(CreateUnicastIpAddressEntry(ref row), "Assigning IPv4 address");
            assigned = true;
            for (int i = 0; i <= 40; i++)
            {
                Row r = row;
                uint best;
                if (GetUnicastIpAddressEntry(ref r) == 0 && r.Dad == 4 &&
                    GetBestInterface(BitConverter.ToUInt32(Lease.Phone, 0), out best) == 0 && best == idx)
                    return;
                if (i == 40 || SessionStop.WaitForStop(125))
                    break;
            }
            if (SessionStop.Stop)
                throw new OperationCanceledException();
            throw new IOException("Windows did not activate the address on Tetherwire.");
        }

        // Apply a preference changed during the session. Open connections stay on the network they started on.
        public void UpdatePreference()
        {
            bool wanted = Setup.PreferPhone;
            if (wanted == preferred)
                return;
            Routes.Configure(this, wanted);
            preferred = wanted;
            Log.Write(wanted ? "The iPhone now has priority over other networks"
                             : "Other networks now have priority over the iPhone");
        }

        public void RenewAddress(int seconds)
        {
            if (!assigned || seconds < 10)
                throw new InvalidOperationException();
            Row current = row;
            Routes.Check(GetUnicastIpAddressEntry(ref current), "Checking address before renewal");
            if (current.Luid != row.Luid || current.Ip != row.Ip || current.Dad != 4 || current.Prefix != 28)
                throw new IOException("USB address changed.");
            current.Valid = current.Preferred = (uint)seconds;
            Routes.Check(SetUnicastIpAddressEntry(ref current), "Renewing IPv4 address");
        }

        // Return false if the Wintun ring is full.
        public bool Inject(byte[] b, int index, int len)
        {
            IntPtr dest = WintunAllocateSendPacket(session, (uint)len);
            if (dest == IntPtr.Zero)
            {
                int e = Marshal.GetLastWin32Error();
                if (e == 111)
                    return false;
                throw new Win32Exception(e, "Delivering packet to Windows");
            }
            Marshal.Copy(b, index, dest, len);
            WintunSendPacket(session, dest);
            return true;
        }

        // Copy the IP packet after the Ethernet header. Return -1 to retry (also after dropping an oversized
        // packet or on a stop) or zero after waiting 500 ms with nothing to send.
        public int Take(byte[] b, Action beforeWait)
        {
            uint size;
            IntPtr p = WintunReceivePacket(session, out size);
            if (p == IntPtr.Zero)
            {
                int e = Marshal.GetLastWin32Error();
                if (e != 259)
                    throw new Win32Exception(e, "Reading network adapter");
                beforeWait();
                uint result = WaitForMultipleObjects(2, waits, false, 500);
                if (result == uint.MaxValue)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return result == 258 ? 0 : -1; // WAIT_TIMEOUT
            }
            try
            {
                if (size > Frames.Mtu)
                    return -1;
                Marshal.Copy(p, b, 14, (int)size);
                return (int)size;
            }
            finally
            {
                WintunReleaseReceivePacket(session, p);
            }
        }

        public void Dispose()
        {
            if (assigned)
            {
                uint err = DeleteUnicastIpAddressEntry(ref row);
                assigned = false;
                if (err != 0 && err != 1168 && err != 2) // Not found: the lifetime ended with the lease
                    Log.Error("Removing IPv4 address", (int)err);
            }
            if (session != IntPtr.Zero)
            {
                WintunEndSession(session);
                session = IntPtr.Zero;
            }
            if (adapter != IntPtr.Zero)
            {
                WintunCloseAdapter(adapter);
                adapter = IntPtr.Zero;
            }
        }
    }
}
