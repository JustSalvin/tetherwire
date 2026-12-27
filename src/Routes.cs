using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace Tetherwire
{
    // Configure the virtual interface through Windows IP Helper. Session routes expire if the app stops.
    static class Routes
    {
        [StructLayout(LayoutKind.Explicit, Size = 104)]
        struct Route
        {
            [FieldOffset(0)]
            public ulong Luid;
            [FieldOffset(8)]
            public uint Index;
            [FieldOffset(12)]
            public ushort Family;
            [FieldOffset(16)]
            public uint Destination;
            [FieldOffset(40)]
            public byte Prefix;
            [FieldOffset(44)]
            public ushort NextFamily;
            [FieldOffset(48)]
            public uint Gateway;
            [FieldOffset(72)]
            public byte Site;
            [FieldOffset(76)]
            public uint Valid;
            [FieldOffset(80)]
            public uint Preferred;
            [FieldOffset(84)]
            public uint Metric;
            [FieldOffset(88)]
            public uint Protocol;
            [FieldOffset(93)]
            public byte Auto;
            [FieldOffset(94)]
            public byte Publish;
            [FieldOffset(95)]
            public byte Immortal;
        }
        [StructLayout(LayoutKind.Explicit, Size = 168)]
        struct IpIf
        {
            [FieldOffset(0)]
            public ushort Family;
            [FieldOffset(8)]
            public ulong Luid;
            [FieldOffset(16)]
            public uint Index;
            [FieldOffset(41)]
            public byte Forward;
            [FieldOffset(44)]
            public byte Automatic;
            [FieldOffset(56)]
            public uint DadTransmits;
            [FieldOffset(144)]
            public uint Site;
            [FieldOffset(148)]
            public uint Metric;
            [FieldOffset(152)]
            public uint Mtu;
            [FieldOffset(166)]
            public byte DisableDefault;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DnsSettings
        {
            public uint Version;
            public ulong Flags;
            public string Domain, NameServer, SearchList;
            public uint Registration, RegisterAdapter, Llmnr, Query;
            public string ProfileServer;
        }

        [DllImport("iphlpapi.dll")]
        static extern void InitializeIpForwardEntry(out Route r);
        [DllImport("iphlpapi.dll")]
        static extern uint CreateIpForwardEntry2(ref Route r);
        [DllImport("iphlpapi.dll")]
        static extern uint SetIpForwardEntry2(ref Route r);
        [DllImport("iphlpapi.dll")]
        static extern uint DeleteIpForwardEntry2(ref Route r);
        [DllImport("iphlpapi.dll")]
        static extern uint GetIpInterfaceEntry(ref IpIf row);
        [DllImport("iphlpapi.dll")]
        static extern uint SetIpInterfaceEntry(ref IpIf row);
        [DllImport("iphlpapi.dll")]
        static extern uint ConvertInterfaceLuidToGuid(ref ulong luid, out Guid guid);
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        static extern uint SetInterfaceDnsSettings(Guid guid, ref DnsSettings settings);

        // The packet filter allows public destinations only.
        const string Dns = "1.1.1.1,1.0.0.1";

        // Shared with Tunnel: IP Helper calls return their error code.
        internal static void Check(uint code, string op)
        {
            if (code != 0)
                throw new Win32Exception((int)code, op);
        }

        static IpIf Get(uint index)
        {
            var row = new IpIf { Family = 2, Index = index };
            Check(GetIpInterfaceEntry(ref row), "Reading IPv4 interface");
            if (row.Index != index || row.Family != 2 || row.Luid == 0 || row.Mtu < 576 ||
                row.Metric > 999999)
                throw new IOException("Inconsistent network interface data.");
            return row;
        }

        // Windows sends traffic through the default route with the lowest total metric. First wins over the other
        // adapters. Last loses to them, as it is far above the automatic metrics (tens, plus 256 with a static
        // gateway): the phone then carries only what no other adapter can.
        const uint First = 1, Last = 5000;

        // Also called during a session, when the user changes the preference.
        public static void Configure(Tunnel tun, bool preferred)
        {
            uint metric = preferred ? First : Last;
            if (tun.Index == 0 || tun.Luid == 0)
                throw new IOException("Invalid Tetherwire adapter.");
            IpIf r = Get(tun.Index);
            if (r.Luid != tun.Luid || r.DisableDefault != 0)
                throw new IOException("Unexpected Tetherwire adapter configuration.");
            r.Forward = 0; // On if the PC routes between its adapters
            r.Automatic = 0;
            r.Metric = metric;
            r.Site = 0;
            r.Mtu = Frames.Mtu;
            // The iPhone assigns the only address on this point-to-point link, so duplicate address
            // detection only delays the address by seconds.
            r.DadTransmits = 0;
            Check(SetIpInterfaceEntry(ref r), "Configuring Tetherwire adapter");
            r = Get(tun.Index);
            if (r.Luid != tun.Luid || r.Mtu != Frames.Mtu || r.Metric != metric || r.Automatic != 0 ||
                r.DadTransmits != 0 || r.Forward != 0)
                throw new IOException("Windows did not apply the requested metric or MTU.");
            // Windows gives IPv6 Wintun's MTU of 65535. With the Ethernet MTU it fragments large datagrams instead, and
            // every IPv6 packet fits the send buffer and gets the local refusal. The metric ranks the refusal
            // route against another adapter's IPv6 default route like the IPv4 route. IPv6 may be disabled.
            var v6 = new IpIf { Family = 23, Index = tun.Index };
            if (GetIpInterfaceEntry(ref v6) == 0 && v6.Luid == tun.Luid &&
                (v6.Mtu != Frames.Mtu || v6.Automatic != 0 || v6.Metric != metric))
            {
                v6.Mtu = Frames.Mtu;
                v6.Automatic = 0;
                v6.Metric = metric;
                if (SetIpInterfaceEntry(ref v6) != 0)
                    Log.Write("Could not set the IPv6 MTU and metric of the Tetherwire adapter");
            }
        }

        public static void SetDns(Tunnel tun)
        {
            ulong luid = tun.Luid;
            Guid id;
            if (luid == 0 || Get(tun.Index).Luid != luid)
                throw new IOException("Invalid Tetherwire adapter.");
            Check(ConvertInterfaceLuidToGuid(ref luid, out id), "Adapter GUID");
            var d = new DnsSettings { Version = 1, Flags = 2, NameServer = Dns }; // DNS_SETTING_NAMESERVER
            Check(SetInterfaceDnsSettings(id, ref d), "Setting DNS");
        }

        // Install a short-lived IPv4 gateway route or an on-link IPv6 route for local rejection.
        internal sealed class Default : IDisposable
        {
            Route r;
            bool active;
            // IPv6 may be disabled on this PC.
            public static Default Optional(Tunnel tun, int seconds)
            {
                try
                {
                    return new Default(tun, seconds, true);
                }
                catch (Exception e)
                {
                    Log.Write("Could not create an IPv6 route on Tetherwire: " + Log.Describe(e));
                    return null;
                }
            }
            public Default(Tunnel tun, int seconds, bool v6)
            {
                if (tun.Luid == 0 || seconds < 1 || seconds > 120)
                    throw new ArgumentException("Invalid lifetime or interface.");
                InitializeIpForwardEntry(out r);
                if (r.Valid != uint.MaxValue || r.Preferred != uint.MaxValue || r.Metric != uint.MaxValue)
                    throw new IOException("Unrecognized Windows routing table layout.");
                r.Luid = tun.Luid;
                r.Index = 0;
                r.Destination = 0;
                r.Prefix = 0;
                if (v6)
                {
                    r.Family = 23;
                    r.NextFamily = 23;
                    r.Gateway = 0;
                } // On-link IPv6 default
                else
                {
                    r.Family = 2;
                    r.NextFamily = 2;
                    r.Gateway = BitConverter.ToUInt32(Lease.Phone, 0);
                }
                r.Site = 0;
                r.Metric = 1;
                r.Protocol = 3;
                r.Valid = r.Preferred = (uint)seconds;
                r.Auto = 0;
                r.Publish = 0;
                r.Immortal = 0;
                Check(CreateIpForwardEntry2(ref r),
                      v6 ? "Creating IPv6 route" : "Creating route through iPhone");
                active = true;
            }
            public void Refresh(int seconds)
            {
                if (!active || seconds < 1 || seconds > 120)
                    throw new InvalidOperationException();
                r.Valid = r.Preferred = (uint)seconds;
                Check(SetIpForwardEntry2(ref r), "Renewing route through iPhone");
            }
            public void Dispose()
            {
                if (!active)
                    return;
                uint e = DeleteIpForwardEntry2(ref r);
                if (e != 0 && e != 1168 && e != 2)
                    Log.Error("Removing route", (int)e);
                active = false;
            }
        }
    }
}
