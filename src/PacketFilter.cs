using System;
using System.Collections.Generic;

namespace Tetherwire
{
    // Track IP flows initiated by this PC. UDP replies can come from any peer on an active local port.
    sealed class PacketFilter
    {
        readonly byte[] local;
        readonly object gate = new object();
        readonly FlowTable flows = new FlowTable(7200000, 60000), udp = new FlowTable(180000, 180000),
                           localPorts = new FlowTable(180000, 180000), echo = new FlowTable(30000, 30000),
                           peers = new FlowTable(180000, 180000);
        const int Capacity = 65536;
        internal const int Keep = 0, Close = 1, Reopen = 2;
        internal sealed class FlowTable
        {
            struct Entry
            {
                public int When;
                public bool Closing;
            }
            readonly int lifetime, closing;
            readonly Dictionary<ulong, Entry> entries = new Dictionary<ulong, Entry>();
            int cleaned = Environment.TickCount;
            public FlowTable(int ms, int closingMs)
            {
                lifetime = ms;
                closing = closingMs;
            }
            public int Count { get { return entries.Count; } }
            bool Alive(Entry e, int now)
            {
                return unchecked((uint)(now - e.When)) < (uint)(e.Closing ? closing : lifetime);
            }
            public bool Allow(ulong key, bool reply, int now, int mark)
            {
                Entry e;
                if (entries.TryGetValue(key, out e))
                {
                    if (Alive(e, now))
                    {
                        bool closingNow = mark == Close || (mark == Keep && e.Closing);
                        if (e.When != now || e.Closing != closingNow)
                        {
                            e.When = now;
                            e.Closing = closingNow;
                            entries[key] = e;
                        }
                        return true;
                    }
                    entries.Remove(key);
                }
                if (reply)
                    return false;
                if (unchecked((uint)(now - cleaned)) >= 30000 || entries.Count >= Capacity)
                    Clean(now);
                entries.Add(key, new Entry { When = now, Closing = mark == Close });
                return true;
            }
            void Clean(int now)
            {
                var dead = new List<ulong>();
                foreach (var pair in entries)
                    if (!Alive(pair.Value, now))
                        dead.Add(pair.Key);
                foreach (var key in dead)
                    entries.Remove(key);
                cleaned = now;
                if (entries.Count < Capacity)
                    return;
                // Evict the oldest eighth of a full table: exactly an eighth, even when many flows share
                // the same clock tick.
                var keys = new ulong[entries.Count];
                var ages = new uint[entries.Count];
                int i = 0;
                foreach (var pair in entries)
                {
                    keys[i] = pair.Key;
                    ages[i++] = unchecked((uint)(now - pair.Value.When));
                }
                Array.Sort(ages, keys);
                for (i = ages.Length - ages.Length / 8; i < ages.Length; i++)
                    entries.Remove(keys[i]);
            }
        }

        public PacketFilter(Lease lease)
        {
            local = lease.Ip;
        }

        static int U(byte[] b, int at)
        {
            return (b[at] << 8) | b[at + 1];
        }

        static uint Addr(byte[] b, int at)
        {
            return ((uint)U(b, at) << 16) | (uint)U(b, at + 2);
        }

        public static bool Public(byte[] b, int at)
        {
            int x = b[at], y = b[at + 1], z = b[at + 2];
            if (x == 0 || x == 10 || x == 127 || x >= 224)
                return false;
            if (x == 100 && y >= 64 && y <= 127 || x == 169 && y == 254 || x == 172 && y >= 16 && y <= 31)
                return false;
            if (x == 192 && (y == 168 || y == 0 && (z == 0 || z == 2)))
                return false;
            if (x == 198 && (y == 18 || y == 19 || y == 51 && z == 100) || x == 203 && y == 0 && z == 113)
                return false;
            return true;
        }
        bool Match(byte[] b, int ip, int tp, int proto, bool input, bool error)
        {
            uint peer = Addr(b, ip + (input ? 12 : 16));
            uint ports;
            int mark = Keep;
            if (proto == 1)
            {
                if (b[tp] != (input ? 0 : 8) || b[tp + 1] != 0)
                    return false;
                ports = (uint)U(b, tp + 4);
            }
            else if (proto == 6 || proto == 17)
            {
                int src = U(b, tp), dst = U(b, tp + 2);
                if (src == 0 || dst == 0)
                    return false;
                ports = input ? ((uint)dst << 16) | (uint)src : ((uint)src << 16) | (uint)dst;
                if (proto == 6 && !error)
                {
                    int f = b[tp + 13];
                    if ((f & 5) != 0)
                        mark = Close; // FIN or RST
                    else if (!input && (f & 18) == 2)
                        mark = Reopen; // New outbound SYN
                }
            }
            else
                return false;
            ulong key = ((ulong)peer << 32) | ports;
            bool reply = input || error;
            lock (gate)
            {
                // Read the clock under the lock. A reply that waited here while the send thread refreshed
                // the flow would otherwise look 49 days old, and the flow would be dropped.
                int now = Environment.TickCount;
                if (proto == 6)
                {
                    if (!reply)
                        peers.Allow(peer, false, now, Keep);
                    return flows.Allow(key, reply, now, mark);
                }
                if (proto == 1)
                    return echo.Allow(key, reply, now, Keep);
                ulong port = ports >> 16; // Local port
                if (!reply)
                {
                    peers.Allow(peer, false, now, Keep);
                    localPorts.Allow(port, false, now, Keep);
                    return udp.Allow(key, false, now, Keep);
                }
                if (udp.Allow(key, true, now, Keep))
                    return true;
                return !error && localPorts.Allow(port, true, now, Keep);
            }
        }

        // Return the validated IPv4 length or zero to drop the packet.
        public int Accept(byte[] b, int p, int size, bool input)
        {
            if (b == null || p < 0 || size < 20 || p > b.Length - size || (b[p] >> 4) != 4)
                return 0;
            int h = (b[p] & 15) * 4, len = U(b, p + 2), proto = b[p + 9], tp = p + h, body = len - h;
            if (h < 20 || len < h || len > 1500 || len > size || b[p + 8] == 0)
                return 0;
            int frag = U(b, p + 6);
            if ((frag & 0x8000) != 0)
                return 0;
            bool more = (frag & 0x2000) != 0;
            if (!Lease.Same(b, p + (input ? 16 : 12), local))
                return 0;
            int peerAt = p + (input ? 12 : 16);
            if ((frag & 0x1fff) != 0)
            {
                // Later fragments have no ports. Require a recently contacted peer on input.
                if (!Public(b, peerAt))
                    return 0;
                if (!input)
                    return len;
                lock (gate)
                    return peers.Allow(Addr(b, peerAt), true, Environment.TickCount, Keep) ? len : 0;
            }
            if (proto == 1 && input && body >= 8 && (b[tp] == 3 || b[tp] == 11 || b[tp] == 12))
            {
                int inner = tp + 8;
                if (body < 8 + 20)
                    return 0;
                int ih = (b[inner] & 15) * 4;
                if ((b[inner] >> 4) != 4 || ih < 20 || body < 8 + ih + 8 || (U(b, inner + 6) & 0x1fff) != 0 ||
                    !Lease.Same(b, inner + 12, local))
                    return 0;
                return Match(b, inner, inner + ih, b[inner + 9], false, true) ? len : 0;
            }
            if (!Public(b, peerAt))
                return 0;
            if (proto == 6)
            {
                if (body < 20)
                    return 0;
                int th = (b[tp + 12] >> 4) * 4;
                if (th < 20 || th > body)
                    return 0;
                if (input && (b[tp + 13] & 18) == 2)
                    return 0; // Unsolicited inbound SYN
            }
            else if (proto == 17)
            {
                if (body < 8 || !more && U(b, tp + 4) != body)
                    return 0;
            }
            else if (proto == 1)
            {
                if (body < 8)
                    return 0;
            }
            else
                return 0;
            return Match(b, p, tp, proto, input, false) ? len : 0;
        }
    }

    static class Frames
    {
        static int U(byte[] b, int i)
        {
            return (b[i] << 8) | b[i + 1];
        }

        // Reserve an Ethernet header before the outbound IPv4 packet.
        public static byte[] Ethernet(Lease a, int length)
        {
            byte[] b = new byte[length + 14];
            Array.Copy(a.Peer, b, 6);
            Array.Copy(a.Mac, 0, b, 6, 6);
            b[12] = 8;
            return b;
        }

        // Answer the phone's ARP request for the leased address.
        public static byte[] Arp(ArraySegment<byte> f, Lease a)
        {
            byte[] b = f.Array;
            int p = f.Offset;
            if (f.Count < 42 || U(b, p + 12) != 0x806 || U(b, p + 14) != 1 || U(b, p + 16) != 0x800 ||
                U(b, p + 18) != 0x604 || U(b, p + 20) != 1 || !Lease.Same(b, p + 6, a.Peer) ||
                !Lease.Same(b, p + 22, a.Peer) || !Lease.Same(b, p + 28, Lease.Phone) ||
                !Lease.Same(b, p + 38, a.Ip))
                return null;
            byte[] r = Ethernet(a, 46);
            r[13] = 6;
            Array.Copy(b, p + 14, r, 14, 6);
            r[21] = 2;
            Array.Copy(a.Mac, 0, r, 22, 6);
            Array.Copy(a.Ip, 0, r, 28, 4);
            Array.Copy(a.Peer, 0, r, 32, 6);
            Array.Copy(Lease.Phone, 0, r, 38, 4);
            return r;
        }
    }

    // Reject IPv6 locally so applications can retry over IPv4.
    static class Ipv6
    {
        static int U(byte[] b, int i)
        {
            return (b[i] << 8) | b[i + 1];
        }

        static void Put(byte[] b, int i, int v)
        {
            b[i] = (byte)(v >> 8);
            b[i + 1] = (byte)v;
        }

        static int Sum(byte[] b, int p, int n, int acc)
        {
            for (int i = 0; i + 1 < n; i += 2)
                acc += U(b, p + i);
            if ((n & 1) != 0)
                acc += b[p + n - 1] << 8;
            return acc;
        }

        // Include the IPv6 pseudo-header in TCP and ICMPv6 checksums.
        static void Checksum(byte[] r, int at, int proto)
        {
            int n = r.Length - 40;
            int acc = Sum(r, 8, 32, 0) + (n >> 16) + (n & 65535) + proto;
            r[at] = 0;
            r[at + 1] = 0;
            acc = Sum(r, 40, n, acc);
            while (acc > 65535)
                acc = (acc & 65535) + (acc >> 16);
            Put(r, at, ~acc & 65535);
        }

        static byte[] Header(byte[] b, int p, int payload, int proto)
        {
            var r = new byte[40 + payload];
            r[0] = 0x60;
            Put(r, 4, payload);
            r[6] = (byte)proto;
            r[7] = 64;
            Array.Copy(b, p + 24, r, 8, 16); // Original destination
            Array.Copy(b, p + 8, r, 24, 16); // Original source
            return r;
        }

        // Return the reply for Windows or null when no reply is appropriate.
        public static byte[] Refusal(byte[] b, int p, int size)
        {
            if (size < 40 || (b[p] >> 4) != 6)
                return null;
            int plen = U(b, p + 4), nh = b[p + 6], dst = p + 24;
            if (40 + plen > size)
                return null;
            if (b[dst] == 0xff || b[dst] == 0xfe && (b[dst + 1] & 0xc0) == 0x80)
                return null; // Multicast or link-local
            bool zero = true;
            for (int i = 0; i < 16; i++)
                if (b[p + 8 + i] != 0)
                    zero = false;
            if (zero)
                return null;
            int t = p + 40;
            if (nh == 6 && plen >= 20)
            {
                int f = b[t + 13], off = (b[t + 12] >> 4) * 4;
                if ((f & 4) != 0 || off < 20 || off > plen)
                    return null;
                var r = Header(b, p, 20, 6);
                Put(r, 40, U(b, t + 2));
                Put(r, 42, U(b, t));
                long data = plen - off + ((f & 2) != 0 ? 1 : 0) + ((f & 1) != 0 ? 1 : 0);
                if ((f & 16) != 0)
                {
                    Array.Copy(b, t + 8, r, 44, 4);
                    r[53] = 4;
                }
                else
                {
                    uint ack = unchecked((uint)(((long)(uint)((b[t + 4] << 24) | (b[t + 5] << 16) |
                                                              (b[t + 6] << 8) | b[t + 7]) +
                                                 data) &
                                                0xffffffff));
                    r[48] = (byte)(ack >> 24);
                    r[49] = (byte)(ack >> 16);
                    r[50] = (byte)(ack >> 8);
                    r[51] = (byte)ack;
                    r[53] = 0x14;
                }
                r[52] = 0x50;
                Checksum(r, 56, 6);
                return r;
            }
            if (nh == 58 && (plen < 1 || b[t] < 128))
                return null; // Never respond to an ICMPv6 error.
            int quote = Math.Min(size, 1280 - 48);
            var m = Header(b, p, 8 + quote, 58);
            m[40] = 1;
            m[41] = 1; // Administratively prohibited
            Array.Copy(b, p, m, 48, quote);
            Checksum(m, 42, 58);
            return m;
        }
    }
}
