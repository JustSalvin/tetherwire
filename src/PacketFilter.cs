using System;
using System.Collections.Generic;

namespace Tetherwire
{
    // Track IP flows initiated by this PC. UDP replies can come from any peer on an active local port.
    sealed class PacketFilter
    {
        readonly byte[] local;
        readonly object gate = new object();
        // fragments: inbound datagrams whose first fragment was accepted, by peer, protocol and IP identification.
        readonly FlowTable flows = new FlowTable(7200000, 60000), udp = new FlowTable(180000, 180000),
                           localPorts = new FlowTable(180000, 180000), echo = new FlowTable(30000, 30000),
                           fragments = new FlowTable(30000, 30000);
        const int Capacity = 65536;
        // Marks: a TCP reset sent by this PC closes a flow; so do FINs in both directions, since after one FIN the
        // other side may still send. A new outbound SYN reopens it.
        internal const int Keep = 0, Reset = 1, FinOut = 2, FinIn = 4, Reopen = 8;
        internal sealed class FlowTable
        {
            struct Entry
            {
                public int When;
                public int Marks; // Reset, FinOut and FinIn seen
                public bool Closing { get { return (Marks & Reset) != 0 || Marks == (FinOut | FinIn); } }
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
                        int marks = mark == Reopen ? 0 : e.Marks | mark;
                        if (e.When != now || e.Marks != marks)
                        {
                            e.When = now;
                            e.Marks = marks;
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
                entries.Add(key, new Entry { When = now, Marks = mark == Reopen ? 0 : mark });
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

        static uint Addr(byte[] b, int at)
        {
            return (uint)Bytes.U32(b, at);
        }

        // An inbound datagram: source address, protocol and IP identification.
        static ulong Datagram(byte[] b, int ip)
        {
            return ((ulong)Addr(b, ip + 12) << 32) | ((ulong)b[ip + 9] << 16) | (uint)Bytes.U16(b, ip + 4);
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
        bool Match(byte[] b, int ip, int tp, int proto, bool input, bool error, bool more)
        {
            uint peer = Addr(b, ip + (input ? 12 : 16));
            uint ports;
            int mark = Keep;
            if (proto == 1)
            {
                if (b[tp] != (input ? 0 : 8) || b[tp + 1] != 0)
                    return false;
                ports = (uint)Bytes.U16(b, tp + 4);
            }
            else if (proto == 6 || proto == 17)
            {
                int src = Bytes.U16(b, tp), dst = Bytes.U16(b, tp + 2);
                if (src == 0 || dst == 0)
                    return false;
                ports = input ? ((uint)dst << 16) | (uint)src : ((uint)src << 16) | (uint)dst;
                if (proto == 6 && !error)
                {
                    int f = b[tp + 13];
                    if ((f & 4) != 0) // Windows ignores a reset out of its window: only its own ends the flow
                        mark = input ? Keep : Reset;
                    else if ((f & 1) != 0)
                        mark = input ? FinIn : FinOut;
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
                bool ok;
                if (proto == 6)
                    ok = flows.Allow(key, reply, now, mark);
                else if (proto == 1)
                    ok = echo.Allow(key, reply, now, Keep);
                else if (!reply)
                {
                    localPorts.Allow(ports >> 16, false, now, Keep);
                    ok = udp.Allow(key, false, now, Keep);
                }
                else
                    ok = udp.Allow(key, true, now, Keep) || !error && localPorts.Allow(ports >> 16, true, now, Keep);
                if (ok && input && more)
                    fragments.Allow(Datagram(b, ip), false, now, Keep); // Its later fragments carry no ports
                return ok;
            }
        }

        // Return the validated IPv4 length or zero to drop the packet.
        public int Accept(byte[] b, int p, int size, bool input)
        {
            if (b == null || p < 0 || size < 20 || p > b.Length - size || (b[p] >> 4) != 4)
                return 0;
            int h = (b[p] & 15) * 4, len = Bytes.U16(b, p + 2), proto = b[p + 9], tp = p + h, body = len - h;
            if (h < 20 || len < h || len > Frames.Mtu || len > size || b[p + 8] == 0)
                return 0;
            int frag = Bytes.U16(b, p + 6);
            if ((frag & 0x8000) != 0)
                return 0;
            bool more = (frag & 0x2000) != 0;
            if (!Bytes.Same(b, p + (input ? 16 : 12), local))
                return 0;
            int peerAt = p + (input ? 12 : 16);
            if ((frag & 0x1fff) != 0)
            {
                // Later fragments have no ports: on input, accept those of a datagram whose first fragment passed.
                // One that arrives before its first fragment is lost; one inside the first 64 bytes could
                // overwrite the header that passed. On output only the protocols allowed below go out.
                if (!Public(b, peerAt) || proto != 1 && proto != 6 && proto != 17 ||
                    input && (frag & 0x1fff) < 8)
                    return 0;
                if (!input)
                    return len;
                lock (gate)
                    return fragments.Allow(Datagram(b, p), true, Environment.TickCount, Keep) ? len : 0;
            }
            // Before the Public check: routers on private hops send these errors too.
            if (proto == 1 && input && body >= 8 && (b[tp] == 3 || b[tp] == 11 || b[tp] == 12))
            {
                int inner = tp + 8;
                if (body < 8 + 20)
                    return 0;
                int ih = (b[inner] & 15) * 4;
                if ((b[inner] >> 4) != 4 || ih < 20 || body < 8 + ih + 8 || (Bytes.U16(b, inner + 6) & 0x1fff) != 0 ||
                    !Bytes.Same(b, inner + 12, local))
                    return 0;
                return Match(b, inner, inner + ih, b[inner + 9], false, true, false) ? len : 0;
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
                if (body < 8 || !more && (Bytes.U16(b, tp + 4) < 8 || Bytes.U16(b, tp + 4) > body))
                    return 0; // Padding after the datagram is allowed
            }
            else if (proto == 1)
            {
                if (body < 8)
                    return 0;
            }
            else
                return 0;
            return Match(b, p, tp, proto, input, false, more) ? len : 0;
        }
    }
}
