using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;

namespace Tetherwire
{
    // A time limit on the monotonic clock, which changes to the PC's clock do not move.
    struct Deadline
    {
        readonly long end;

        public Deadline(int ms)
        {
            end = Stopwatch.GetTimestamp() + ms * Stopwatch.Frequency / 1000;
        }

        public bool Passed { get { return Stopwatch.GetTimestamp() > end; } }

        // Milliseconds left, at least 1 so that it can serve as a timeout.
        public int Left
        {
            get { return (int)Math.Max(1, (end - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency); }
        }
    }

    // Big-endian fields and checksums of network and usbmux packets.
    static class Bytes
    {
        public static int U16(byte[] b, int i)
        {
            return (b[i] << 8) | b[i + 1];
        }

        public static void Put16(byte[] b, int i, int v)
        {
            b[i] = (byte)(v >> 8);
            b[i + 1] = (byte)v;
        }

        public static int U32(byte[] b, int i)
        {
            return b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3];
        }

        public static void Put32(byte[] b, int i, int v)
        {
            b[i] = (byte)(v >> 24);
            b[i + 1] = (byte)(v >> 16);
            b[i + 2] = (byte)(v >> 8);
            b[i + 3] = (byte)v;
        }

        public static bool Same(byte[] a, int i, byte[] b)
        {
            for (int j = 0; j < b.Length; j++)
                if (a[i + j] != b[j])
                    return false;
            return true;
        }

        public static byte[] Copy(byte[] a, int i, int n)
        {
            var b = new byte[n];
            Array.Copy(a, i, b, 0, n);
            return b;
        }

        // Add n bytes to a ones' complement sum; an odd last byte counts as its high half.
        public static int Sum(byte[] b, int p, int n, int acc)
        {
            for (int i = 0; i + 1 < n; i += 2)
                acc += U16(b, p + i);
            if ((n & 1) != 0)
                acc += b[p + n - 1] << 8;
            return acc;
        }

        // The Internet checksum of a sum: zero when the summed data already holds a correct checksum.
        public static int Fold(int acc)
        {
            while (acc > 65535)
                acc = (acc >> 16) + (acc & 65535);
            return ~acc & 65535;
        }

        public static int Checksum(byte[] b, int p, int n)
        {
            return Fold(Sum(b, p, n, 0));
        }
    }

    // iOS NTB16 blocks contain one Ethernet frame per NDP entry.
    static class Ncm
    {
        public const int Limit = 65536, Header = 108;
        static int LE(byte[] b, int p)
        {
            return b[p] | b[p + 1] << 8;
        }

        static bool Tag(byte[] b, int p, string s)
        {
            for (int i = 0; i < 4; i++)
                if (b[p + i] != s[i])
                    return false;
            return true;
        }

        public static bool Tagged(byte[] b, int size)
        {
            return b != null && b.Length >= 4 && size >= 4 && Tag(b, 0, "NCMH");
        }

        static void Need(bool ok, string s)
        {
            if (!ok)
                throw new InvalidDataException(s);
        }

        public static void Split(byte[] b, int size, List<ArraySegment<byte>> list)
        {
            list.Clear();
            Need(b != null && size <= b.Length && size >= Header && size <= Limit, "Invalid NTB size");
            Need(Tagged(b, size) && LE(b, 4) == 12 && LE(b, 10) == 12, "NTH16");
            int end = LE(b, 8);
            if (end == 0 && size == Limit)
                end = Limit;
            Need(end >= Header && end <= size, "Invalid NTB length");
            Need(Tag(b, 12, "NCM0") && LE(b, 18) == 0, "NDP16");
            int ndp = LE(b, 16);
            Need(ndp >= 16 && ndp <= 96 && ndp % 4 == 0, "Invalid NDP16 length");
            int highestEnd = Header;
            for (int p = 20; p + 4 <= 12 + ndp; p += 4)
            {
                int offset = LE(b, p), length = LE(b, p + 2);
                if (offset == 0 && length == 0)
                {
                    Need(list.Count != 0, "Empty NTB");
                    return;
                }
                Need(offset >= Header && length >= 14 && length <= end - offset, "Frame outside block");
                // Ordered frames need one bounds check. Check all previous ranges for out-of-order frames.
                if (offset < highestEnd)
                {
                    foreach (var f in list)
                        Need(offset >= f.Offset + f.Count || offset + length <= f.Offset,
                             "Overlapping frames");
                }
                highestEnd = Math.Max(highestEnd, offset + length);
                list.Add(new ArraySegment<byte>(b, offset, length));
            }
            throw new InvalidDataException("Missing NDP terminator");
        }
    }

    sealed class Lease
    {
        public static readonly byte[] Phone = { 172, 20, 10, 1 };
        public byte[] Mac, Peer, Ip;
        public uint Seconds;
        // Lease times count from when the request was sent (RFC 2131 4.4.5), like renewals.
        public long Granted = Stopwatch.GetTimestamp();
        public long Age { get { return (Stopwatch.GetTimestamp() - Granted) / Stopwatch.Frequency; } }
        // Seconds the address may still be used before any renewal (Renewal tracks it afterwards): a lease is
        // capped to a day and ends a little early.
        public int Left { get { return Life(Seconds) - Margin - (int)Age; } }
        internal const int Margin = 5;
        internal static int Life(uint seconds)
        {
            return (int)Math.Min(seconds, 86400U);
        }
        public bool RouterConfirmed;
        public string Address { get { return new IPAddress(Ip).ToString(); } }

        public static bool Local(byte[] ip)
        {
            return ip.Length == 4 && ip[0] == 172 && ip[1] == 20 && ip[2] == 10 && ip[3] < 16;
        }

        public static bool ValidMac(byte[] mac)
        {
            return mac.Length == 6 && (mac[0] & 1) == 0 && !Array.TrueForAll(mac, x => x == 0);
        }
    }

    static class Dhcp
    {
        static readonly byte[] Mask = { 255, 255, 255, 240 };
        public static byte[] Discover(byte[] mac, byte[] id)
        {
            if (mac == null || mac.Length != 6 || id == null || id.Length != 4)
                throw new ArgumentException();
            byte[] b = new byte[342];
            for (int i = 0; i < 6; i++)
                b[i] = 255;
            Array.Copy(mac, 0, b, 6, 6);
            Bytes.Put16(b, 12, 2048);
            b[14] = 0x45;
            Bytes.Put16(b, 16, 328);
            b[22] = 64;
            b[23] = 17;
            for (int i = 30; i < 34; i++)
                b[i] = 255;
            Bytes.Put16(b, 24, Bytes.Checksum(b, 14, 20));
            Bytes.Put16(b, 34, 68);
            Bytes.Put16(b, 36, 67);
            Bytes.Put16(b, 38, 308);
            b[42] = 1;
            b[43] = 1;
            b[44] = 6;
            Array.Copy(id, 0, b, 46, 4);
            b[52] = 128;
            Array.Copy(mac, 0, b, 70, 6);
            byte[] opts = { 99, 130, 83, 99, 53, 1, 1, 55, 3, 1, 3, 6, 255 };
            Array.Copy(opts, 0, b, 278, opts.Length);
            return b;
        }

        // A reply of this type to our request, with well-formed options and one message type, up to END. Each other
        // option goes to option (code, offset, length), which can refuse the message.
        static bool Check(ArraySegment<byte> frame, byte[] mac, byte[] id, int type, Func<int, int, int, bool> option)
        {
            byte[] b = frame.Array;
            int p = frame.Offset;
            if (frame.Count < 282 || Bytes.U16(b, p + 12) != 2048)
                return false;
            p += 14;
            int h = (b[p] & 15) * 4, iplen = Bytes.U16(b, p + 2);
            if ((b[p] >> 4) != 4 || h < 20 || iplen < h + 248 || iplen > frame.Count - 14 || b[p + 9] != 17 ||
                (Bytes.U16(b, p + 6) & 0x3fff) != 0 || Bytes.Checksum(b, p, h) != 0)
                return false;
            p += h;
            int u = Bytes.U16(b, p + 4);
            if (Bytes.U16(b, p) != 67 || Bytes.U16(b, p + 2) != 68 || u > iplen - h || u < 248)
                return false;
            int end = p + u;
            p += 8;
            if (b[p] != 2 || b[p + 1] != 1 || b[p + 2] != 6)
                return false;
            for (int i = 0; i < 4; i++)
                if (b[p + 4 + i] != id[i])
                    return false;
            for (int i = 0; i < 6; i++)
                if (b[p + 28 + i] != mac[i])
                    return false;
            if (Bytes.U16(b, p + 236) != 0x6382 || Bytes.U16(b, p + 238) != 0x5363)
                return false;
            p += 240;
            bool typed = false;
            while (p < end)
            {
                int code = b[p++];
                if (code == 255)
                    return typed;
                if (code == 0)
                    continue;
                if (p >= end)
                    return false;
                int len = b[p++];
                if (len > end - p)
                    return false;
                if (code == 53)
                {
                    if (typed || len != 1 || b[p] != type)
                        return false;
                    typed = true;
                }
                else if (option != null && !option(code, p, len))
                    return false;
                p += len;
            }
            return false;
        }

        internal static Lease Parse(ArraySegment<byte> f, byte[] mac, byte[] id, int type)
        {
            byte[] b = f.Array;
            bool server = false, mask = false, router = false, expiry = false;
            uint seconds = 0;
            if (!Check(f, mac, id, type, (code, p, n) =>
                       {
                           if (code == 54)
                           {
                               if (server || n != 4 || !Bytes.Same(b, p, Lease.Phone))
                                   return false;
                               server = true;
                           }
                           else if (code == 1)
                           {
                               if (mask || n != 4 || !Bytes.Same(b, p, Mask))
                                   return false;
                               mask = true;
                           }
                           else if (code == 3)
                           {
                               if (n < 4 || n % 4 != 0 || !Bytes.Same(b, p, Lease.Phone))
                                   return false;
                               router = true;
                           }
                           else if (code == 51)
                           {
                               if (expiry || n != 4)
                                   return false;
                               expiry = true;
                               seconds = (uint)Bytes.U32(b, p);
                           }
                           return true;
                       }) ||
                !server || !mask || type != 2 && !expiry)
                return null;
            int s = f.Offset;
            if (!Bytes.Same(b, s + 26, Lease.Phone))
                return null;
            int udp = s + 14 + (b[s + 14] & 15) * 4;
            var a = new Lease { Mac = mac, Peer = Bytes.Copy(b, s + 6, 6), Ip = Bytes.Copy(b, udp + 24, 4),
                                RouterConfirmed = router, Seconds = seconds };
            if (!Lease.ValidMac(a.Peer) || !Lease.Local(a.Ip) || a.Ip[3] < 2 || a.Ip[3] > 14)
                return null;
            return a;
        }

        static byte[] Request(Lease a, byte[] id)
        {
            byte[] b = Discover(a.Mac, id);
            byte[] opts = { 53, 1, 3, 50, 4, 0, 0, 0, 0, 54, 4, 0, 0, 0, 0, 55, 3, 1, 3, 6, 255 };
            Array.Copy(opts, 0, b, 282, opts.Length);
            Array.Copy(a.Ip, 0, b, 287, 4);
            Array.Copy(Lease.Phone, 0, b, 293, 4);
            return b;
        }

        static Lease Receive(Usb usb, byte[] tx, byte[] mac, byte[] id, Lease offer)
        {
            byte[] rx = new byte[Ncm.Limit];
            int invalid = 0;
            var frames = new List<ArraySegment<byte>>(21);
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                try
                {
                    usb.Send(tx);
                }
                catch (Win32Exception e)
                {
                    // ERROR_SEM_TIMEOUT: the iPhone does not read its USB network interface.
                    if (e.NativeErrorCode == 121)
                        throw new HotspotOff(e);
                    throw;
                }
                var t = Stopwatch.StartNew();
                while (t.ElapsedMilliseconds < 3200 && !SessionStop.Stop)
                {
                    int n = usb.Read(rx);
                    if (!Ncm.Tagged(rx, n))
                        continue;
                    try
                    {
                        Ncm.Split(rx, n, frames);
                    }
                    catch (InvalidDataException e)
                    {
                        if (invalid++ < 3)
                            Log.Write("DHCP skipped an invalid USB block: " + e.Message);
                        continue;
                    }
                    foreach (var f in frames)
                    {
                        if (offer != null && Nak(f, offer, id))
                            throw new IOException("The iPhone rejected the address (DHCPNAK).");
                        var result = Parse(f, mac, id, offer == null ? 2 : 5);
                        if (result != null)
                            return result;
                    }
                }
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
            }
            throw new NoAddress();
        }

        public static Lease Acquire(Usb usb)
        {
            byte[] mac = usb.GetMac(), id = new byte[4];
            if (!Lease.ValidMac(mac))
                throw new InvalidDataException("Invalid MAC address.");
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(id);
            usb.Enable();
            usb.Start();
            Lease offer = Receive(usb, Discover(mac, id), mac, id, null);
            Log.Write("DHCPOFFER " + offer.Address);
            long sent = Stopwatch.GetTimestamp();
            Lease ack = Receive(usb, Request(offer, id), mac, id, offer);
            ack.Granted = sent;
            if (!Bytes.Same(ack.Ip, 0, offer.Ip) || !Bytes.Same(ack.Peer, 0, offer.Peer) || ack.Seconds < 60)
                throw new IOException("Invalid or short DHCP lease.");
            Log.Write("DHCPACK " + ack.Address + "/28, lease " + ack.Seconds + " s");
            return ack;
        }

        internal static byte[] RenewalRequest(Lease a, byte[] id, bool broadcast)
        {
            byte[] b = Discover(a.Mac, id);
            if (!broadcast)
            {
                Array.Copy(a.Peer, b, 6);
                Array.Copy(Lease.Phone, 0, b, 30, 4);
            }
            Array.Copy(a.Ip, 0, b, 26, 4);
            Bytes.Put16(b, 24, 0);
            Bytes.Put16(b, 24, Bytes.Checksum(b, 14, 20));
            b[52] = 0;
            Array.Copy(a.Ip, 0, b, 54, 4);
            b[284] = 3; // DHCPREQUEST with ciaddr set and no options 50 or 54
            return b;
        }

        internal static bool Nak(ArraySegment<byte> f, Lease a, byte[] id)
        {
            return Check(f, a.Mac, id, 6, null) && Bytes.Same(f.Array, f.Offset + 6, a.Peer) &&
                   Bytes.Same(f.Array, f.Offset + 26, Lease.Phone);
        }
    }

    // Renew the lease: Input runs on the receive thread, Tick on the control thread.
    sealed class Renewal
    {
        readonly Lease a;
        readonly object gate = new object();
        long issued, renew, rebind, stop, next;
        byte[] transaction;
        Lease answer;
        public Renewal(Lease lease)
        {
            a = lease;
            Schedule(0, lease.Seconds);
        }

        void Schedule(long start, uint raw)
        {
            int life = Lease.Life(raw);
            if (life < 60)
                throw new IOException("DHCP lease too short.");
            renew = start + life / 2;
            rebind = start + life * 7 / 8;
            stop = start + life - Lease.Margin;
            next = renew;
        }

        public int Left(long now)
        {
            return (int)Math.Max(0, stop - now);
        }

        public void Input(ArraySegment<byte> frame)
        {
            lock (gate)
            {
                if (transaction == null || answer != null)
                    return;
                if (Dhcp.Nak(frame, a, transaction))
                    throw new IOException("The iPhone rejected the lease renewal.");
                var ack = Dhcp.Parse(frame, a.Mac, transaction, 5);
                if (ack == null)
                    return;
                if (!Bytes.Same(ack.Peer, 0, a.Peer) || !Bytes.Same(ack.Ip, 0, a.Ip) ||
                    !ack.RouterConfirmed || ack.Seconds < 60)
                    throw new IOException("DHCP settings changed. Reconnecting.");
                answer = ack;
            }
        }

        public bool Tick(long now, Action<byte[]> send, Action<int> update)
        {
            byte[] packet = null;
            lock (gate)
            {
                if (answer != null)
                {
                    Schedule(issued, answer.Seconds);
                    if (Left(now) < 15)
                        throw new IOException("Late DHCP response.");
                    update(Left(now));
                    answer = null;
                    transaction = null;
                    return true;
                }
                if (now >= stop)
                    throw new IOException("USB lease about to expire. Reconnecting.");
                if (now < next)
                    return false;
                if (transaction == null)
                {
                    // Retransmissions keep the transaction, so a late answer to an earlier one still counts.
                    transaction = new byte[4];
                    using (var rng = RandomNumberGenerator.Create())
                        rng.GetBytes(transaction);
                    issued = now; // The lease counts from the first request
                }
                packet = Dhcp.RenewalRequest(a, transaction, now >= rebind);
                long boundary = now < rebind ? rebind : stop;
                next = Math.Min(boundary, now + Math.Max(5, Math.Min(60, (boundary - now) / 2)));
            }
            send(packet);
            return false;
        }
    }

    // With Personal Hotspot off, the iPhone leaves its USB network interface unread: the first frame times out.
    sealed class HotspotOff : IOException
    {
        public HotspotOff(Exception e) : base("Personal Hotspot is off on the iPhone.", e) {}
    }

    sealed class NoAddress : IOException
    {
        public NoAddress() : base("The iPhone did not assign an address. Check Personal Hotspot.") {}
    }

    static class Frames
    {
        public const int Mtu = 1500, Header = 14, MaxFrame = Mtu + Header; // Ethernet, as the iPhone uses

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
            if (f.Count < 42 || Bytes.U16(b, p + 12) != 0x806 || Bytes.U16(b, p + 14) != 1 || Bytes.U16(b, p + 16) != 0x800 ||
                Bytes.U16(b, p + 18) != 0x604 || Bytes.U16(b, p + 20) != 1 || !Bytes.Same(b, p + 6, a.Peer) ||
                !Bytes.Same(b, p + 22, a.Peer) || !Bytes.Same(b, p + 28, Lease.Phone) ||
                !Bytes.Same(b, p + 38, a.Ip))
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
        // Include the IPv6 pseudo-header in TCP and ICMPv6 checksums.
        static void Checksum(byte[] r, int at, int proto)
        {
            int n = r.Length - 40;
            int acc = Bytes.Sum(r, 8, 32, 0) + (n >> 16) + (n & 65535) + proto;
            r[at] = 0;
            r[at + 1] = 0;
            Bytes.Put16(r, at, Bytes.Fold(Bytes.Sum(r, 40, n, acc)));
        }

        static byte[] Header(byte[] b, int p, int payload, int proto)
        {
            var r = new byte[40 + payload];
            r[0] = 0x60;
            Bytes.Put16(r, 4, payload);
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
            int plen = Bytes.U16(b, p + 4), nh = b[p + 6], dst = p + 24;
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
                Bytes.Put16(r, 40, Bytes.U16(b, t + 2));
                Bytes.Put16(r, 42, Bytes.U16(b, t));
                int data = plen - off + ((f & 2) != 0 ? 1 : 0) + ((f & 1) != 0 ? 1 : 0);
                if ((f & 16) != 0)
                {
                    Array.Copy(b, t + 8, r, 44, 4);
                    r[53] = 4;
                }
                else
                {
                    Bytes.Put32(r, 48, unchecked(Bytes.U32(b, t + 4) + data));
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
