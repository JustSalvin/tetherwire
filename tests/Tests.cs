using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using Tetherwire;
using Microsoft.Win32;

// Offline checks. This entry point never starts the tray or opens a device.
static class Tests
{
    static int checks;

    static void Check(bool ok, string description)
    {
        if (!ok)
            throw new Exception(description);
        checks++;
    }

    static byte[] Ack(uint number, byte port = 1)
    {
        // Ethernet header, IPv4 header, then TCP without options.
        var b = new byte[1514];
        b[14] = 0x45;
        b[17] = 40;
        b[20] = 0x40;
        b[22] = 64;
        b[23] = 6;
        b[26] = 172;
        b[30] = 8;
        b[35] = port;
        b[37] = 80;
        b[42] = (byte)(number >> 24);
        b[43] = (byte)(number >> 16);
        b[44] = (byte)(number >> 8);
        b[45] = (byte)number;
        b[46] = 0x50;
        b[47] = 0x10;
        b[48] = 5;
        return b;
    }

    static void Acknowledgements()
    {
        var sent = new List<byte[]>();
        var batch = new AckBatch((frame, size) => sent.Add(Bytes.Copy(frame, 0, size)));
        var buffer = Ack(15);
        batch.Push(buffer, 40);
        buffer[45] = 18;
        batch.Push(Ack(17, 2), 40);
        batch.Push(buffer, 40);
        buffer[45] = 20;
        batch.Flush();
        Check(sent.Count == 2 && sent[0][45] == 18 && sent[1][45] == 17, "Latest ACK per flow");

        // Change one field at a time to make merging unsafe.
        foreach (int i in new[] { 14, 15, 20, 21, 23, 26, 30, 34, 36, 38, 41, 46, 47, 48 })
        {
            sent.Clear();
            batch.Push(Ack(15), 40);
            var other = Ack(16);
            other[i] = (byte)(i == 48 ? 0 : other[i] + 1);
            batch.Push(other, 40);
            batch.Flush();
            Check(sent.Count == 2 && sent[0][45] == 15 && sent[1][45] == 16, "Header byte " + i);
        }
        foreach (uint number in new uint[] { 15, 14, 100000 })
        {
            sent.Clear();
            batch.Push(Ack(15), 40);
            batch.Push(Ack(number), 40);
            Check(sent.Count == 2, "Preserve ACK " + number);
        }
        sent.Clear();
        batch.Push(Ack(uint.MaxValue - 5), 40);
        batch.Push(Ack(2), 40);
        batch.Flush();
        Check(sent.Count == 1 && sent[0][45] == 2, "Sequence wraparound");
        sent.Clear();
        for (uint i = 0; i < 8; i++)
            batch.Push(Ack(i), 40);
        Check(sent.Count == 1 && sent[0][45] == 7, "Batch capacity");
        sent.Clear();
        batch.Push(Ack(1), 40);
        batch.Push(Ack(2), 1500);
        Check(sent.Count == 2 && sent[1].Length == 1514, "Payload flush");
        batch.Push(Ack(3), 40);
        batch.Push(Ack(4), 0);
        Check(sent.Count == 3 && sent[2][45] == 3, "Empty frame flush");
        batch.Flush();
        Check(sent.Count == 3, "Empty batch");
    }

    static void PutLE16(byte[] b, int offset, int value)
    {
        b[offset] = (byte)value;
        b[offset + 1] = (byte)(value >> 8);
    }

    static void Frames()
    {
        var frames = new List<ArraySegment<byte>>();
        var block = new byte[108 + 3 * 1514];
        System.Text.Encoding.ASCII.GetBytes("NCMH").CopyTo(block, 0);
        System.Text.Encoding.ASCII.GetBytes("NCM0").CopyTo(block, 12);
        PutLE16(block, 4, 12);
        PutLE16(block, 8, block.Length);
        PutLE16(block, 10, 12);
        PutLE16(block, 16, 24);
        PutLE16(block, 20, 1622);
        PutLE16(block, 24, 108);
        PutLE16(block, 28, 3136);
        for (int i = 0; i < 3; i++)
            PutLE16(block, 22 + 4 * i, 1514);
        Ncm.Split(block, block.Length, frames);
        Check(frames.Count == 3, "Unsorted frame offsets");
        foreach (int offset in new[] { 107, 108, 1610, 1622, 3135, 3137 })
        {
            PutLE16(block, 28, offset);
            bool rejected = false;
            try { Ncm.Split(block, block.Length, frames); }
            catch (InvalidDataException) { rejected = true; }
            Check(rejected, "Invalid frame offset " + offset);
        }
    }

    static void Filtering()
    {
        var flows = new PacketFilter.FlowTable(100, 10);
        Check(!flows.Allow(1, true, 1, PacketFilter.Keep), "Unknown flow");
        Check(flows.Allow(1, false, 1, PacketFilter.Keep), "Open flow");
        Check(flows.Allow(1, true, 1, PacketFilter.Reset), "Reset mark");
        Check(!flows.Allow(1, true, 11, PacketFilter.Keep), "Expired flow");
        Check(flows.Allow(1, false, 20, PacketFilter.FinOut) && flows.Allow(1, true, 50, PacketFilter.Keep),
              "Half-closed flow keeps its lifetime");
        Check(flows.Allow(1, true, 50, PacketFilter.FinIn) && !flows.Allow(1, true, 61, PacketFilter.Keep),
              "FINs in both directions close the flow");
        Check(flows.Allow(1, false, 70, PacketFilter.Reset), "Closing flow");
        Check(flows.Allow(1, false, 70, PacketFilter.Reopen), "Reopen flow");
        Check(flows.Allow(1, true, 85, PacketFilter.Keep), "Reply after reopen");

        // A full table loses its oldest eighth, and only that, even when every flow has the same age.
        var full = new PacketFilter.FlowTable(1000000, 1000000);
        for (ulong k = 0; k < 65536; k++)
            full.Allow(k, false, 1, PacketFilter.Keep);
        full.Allow(65536, false, 2, PacketFilter.Keep);
        Check(full.Count == 65536 - 8192 + 1, "Eviction with equal ages left " + full.Count + " flows");
        var aged = new PacketFilter.FlowTable(1000000, 1000000);
        for (ulong k = 0; k < 65536; k++)
            aged.Allow(k, false, (int)(k / 16), PacketFilter.Keep);
        aged.Allow(65536, false, 5000, PacketFilter.Keep);
        Check(aged.Count == 65536 - 8192 + 1 && !aged.Allow(8191, true, 5000, PacketFilter.Keep) &&
              aged.Allow(8192, true, 5000, PacketFilter.Keep), "Eviction of the oldest flows");

        var filter = new PacketFilter(new Lease { Ip = new byte[] { 172, 20, 10, 2 } });
        var packet = Bytes.Copy(Ack(1), 14, 40);
        new byte[] { 172, 20, 10, 2, 8, 8, 8, 8, 128, 1, 1, 187 }.CopyTo(packet, 12);
        var reply = (byte[])packet.Clone();
        new byte[] { 8, 8, 8, 8, 172, 20, 10, 2, 1, 187, 128, 1 }.CopyTo(reply, 12);
        Check(filter.Accept(reply, 0, 40, true) == 0, "Unsolicited TCP packet");
        Check(filter.Accept(packet, 0, 40, false) == 40, "Outgoing TCP packet");
        Check(filter.Accept(reply, 0, 40, true) == 40, "Expected TCP reply");
        packet[8] = 0;
        Check(filter.Accept(packet, 0, 40, false) == 0, "Expired TTL");
        packet[8] = 64;
        packet[16] = 10;
        Check(filter.Accept(packet, 0, 40, false) == 0, "Private destination");
    }

    static byte[] Ip4(int proto, byte[] src, byte[] dst, int fragment, int len)
    {
        var b = new byte[len];
        b[0] = 0x45;
        b[2] = (byte)(len >> 8);
        b[3] = (byte)len;
        b[6] = (byte)(fragment >> 8);
        b[7] = (byte)fragment;
        b[8] = 64;
        b[9] = (byte)proto;
        src.CopyTo(b, 12);
        dst.CopyTo(b, 16);
        return b;
    }

    // The receive thread waits for the filter lock while the send thread refreshes the same flow with a
    // later clock tick. The reply must still be accepted.
    static void FilterClockRace()
    {
        var filter = new PacketFilter(new Lease { Ip = new byte[] { 172, 20, 10, 2 } });
        var packet = Bytes.Copy(Ack(1), 14, 40);
        new byte[] { 172, 20, 10, 2, 8, 8, 8, 8, 128, 1, 1, 187 }.CopyTo(packet, 12);
        var reply = (byte[])packet.Clone();
        new byte[] { 8, 8, 8, 8, 172, 20, 10, 2, 1, 187, 128, 1 }.CopyTo(reply, 12);
        Check(filter.Accept(packet, 0, 40, false) == 40, "Race: outgoing TCP packet");
        object gate = typeof(PacketFilter).GetField("gate", BindingFlags.NonPublic | BindingFlags.Instance)
                          .GetValue(filter);
        int accepted = -1;
        var receiver = new Thread(() => accepted = filter.Accept(reply, 0, 40, true));
        lock (gate)
        {
            receiver.Start();
            var waited = System.Diagnostics.Stopwatch.StartNew();
            while ((receiver.ThreadState & ThreadState.WaitSleepJoin) == 0 && waited.ElapsedMilliseconds < 2000)
                Thread.Sleep(1);
            Check((receiver.ThreadState & ThreadState.WaitSleepJoin) != 0, "Race: reply waits for the filter lock");
            int tick = Environment.TickCount;
            while (Environment.TickCount == tick)
                Thread.Sleep(1);
            // The lock is reentrant: this thread refreshes the flow with the newer tick.
            Check(filter.Accept(packet, 0, 40, false) == 40, "Race: newer outgoing packet");
        }
        receiver.Join();
        Check(accepted == 40, "Race: reply that waited for the filter lock");
    }

    static readonly byte[] ClientMac = { 2, 0, 0, 0, 0, 1 }, PhoneMac = { 2, 0, 0, 0, 0, 2 }, Xid = { 1, 2, 3, 4 };

    // Ones' complement sum folded to 16 bits. A block with a valid checksum sums to 0xffff.
    static int Fold(byte[] b, int p, int n, long acc)
    {
        for (int i = 0; i < n; i += 2)
            acc += (b[p + i] << 8) | (i + 1 < n ? b[p + i + 1] : 0);
        while (acc > 0xffff)
            acc = (acc & 0xffff) + (acc >> 16);
        return (int)acc;
    }

    static byte[] Clear(byte[] b, int at, int n)
    {
        Array.Clear(b, at, n);
        return b;
    }

    static void Sign(byte[] f)
    {
        f[24] = f[25] = 0;
        int sum = ~Fold(f, 14, 20, 0) & 0xffff;
        f[24] = (byte)(sum >> 8);
        f[25] = (byte)sum;
    }

    // A broadcast DHCP reply from the iPhone for 172.20.10.host, reusing the Discover layout.
    // Options: type at 282, server id at 285, mask at 291, router at 297, lease 3600 s at 303, END at 309.
    static byte[] Reply(byte[] id, int type, byte host)
    {
        var f = Dhcp.Discover(ClientMac, id);
        PhoneMac.CopyTo(f, 6);
        Lease.Phone.CopyTo(f, 26);
        Sign(f);
        f[35] = 67;
        f[37] = 68;
        f[42] = 2;
        new byte[] { 172, 20, 10, host }.CopyTo(f, 58);
        new byte[] { 53, 1, (byte)type, 54, 4, 172, 20, 10, 1, 1, 4, 255, 255, 255, 240,
                     3, 4, 172, 20, 10, 1, 51, 4, 0, 0, 14, 16, 255 }.CopyTo(f, 282);
        return f;
    }

    static Lease Parse(byte[] f, int type)
    {
        return Dhcp.Parse(new ArraySegment<byte>(f), ClientMac, Xid, type);
    }

    static void Reject(string what, Action<byte[]> change)
    {
        var f = Reply(Xid, 5, 3);
        change(f);
        Check(Parse(f, 5) == null, what);
    }

    static void DhcpReplies()
    {
        Check(Fold(Dhcp.Discover(ClientMac, Xid), 14, 20, 0) == 0xffff, "Discover IPv4 checksum");
        var offer = Parse(Clear(Reply(Xid, 2, 3), 303, 6), 2);
        Check(offer != null && offer.Address == "172.20.10.3" && Bytes.Same(offer.Peer, 0, PhoneMac) &&
              offer.RouterConfirmed, "DHCPOFFER without lease time");
        var f = Reply(Xid, 5, 14);
        var block = new byte[f.Length + 9];
        f.CopyTo(block, 7);
        var ack = Dhcp.Parse(new ArraySegment<byte>(block, 7, f.Length), ClientMac, Xid, 5);
        Check(ack != null && ack.Address == "172.20.10.14" && ack.Seconds == 3600 && ack.RouterConfirmed &&
              Bytes.Same(ack.Peer, 0, PhoneMac) && ack.Mac == ClientMac, "DHCPACK at an offset");
        var plain = Parse(Clear(Reply(Xid, 5, 2), 297, 6), 5);
        Check(plain != null && plain.Address == "172.20.10.2" && !plain.RouterConfirmed, "DHCPACK without router");
        Check(Parse(Reply(Xid, 2, 3), 5) == null && Parse(Reply(Xid, 5, 3), 2) == null, "Wrong message type");
        Check(Parse(Reply(new byte[] { 1, 2, 3, 5 }, 5, 3), 5) == null, "Wrong transaction");
        Check(Dhcp.Parse(new ArraySegment<byte>(Reply(Xid, 5, 3)), PhoneMac, Xid, 5) == null, "Wrong client MAC");
        foreach (byte host in new byte[] { 0, 1, 15 })
            Check(Parse(Reply(Xid, 5, host), 5) == null, "Address 172.20.10." + host);
        Reject("Other subnet", x => x[60] = 11);
        Reject("IPv4 checksum", x => x[25] ^= 1);
        Reject("Not from the iPhone", x => { x[29] = 9; Sign(x); });
        Reject("Option past the end", x => x[304] = 200);
        Reject("Truncated options", x => x[39] = 16); // UDP length 272 ends inside option 51
        Reject("Missing END", x => x[309] = 0);
        Reject("Foreign server", x => x[290] = 9);
        Reject("Missing server", x => Clear(x, 285, 6));
        Reject("Missing mask", x => Clear(x, 291, 6));
        Reject("Foreign router", x => x[302] = 9);
        Reject("Missing lease time", x => Clear(x, 303, 6));
        Reject("Duplicate option 53", x => new byte[] { 53, 1, 5, 255 }.CopyTo(x, 309));

        var lease = new Lease { Mac = ClientMac, Peer = PhoneMac, Ip = new byte[] { 172, 20, 10, 3 } };
        var nak = new ArraySegment<byte>(Reply(Xid, 6, 0));
        Check(Dhcp.Nak(nak, lease, Xid), "DHCPNAK");
        Check(!Dhcp.Nak(nak, lease, new byte[] { 1, 2, 3, 5 }), "DHCPNAK for another transaction");
        Check(!Dhcp.Nak(new ArraySegment<byte>(Reply(Xid, 5, 3)), lease, Xid), "DHCPACK is not a DHCPNAK");
        nak.Array[11] = 9;
        Check(!Dhcp.Nak(nak, lease, Xid), "DHCPNAK from another MAC");
        var all = new byte[] { 255, 255, 255, 255, 255, 255 };
        foreach (bool broadcast in new[] { false, true })
        {
            var r = Dhcp.RenewalRequest(lease, Xid, broadcast);
            Check(Bytes.Same(r, 0, broadcast ? all : PhoneMac) && Bytes.Same(r, 6, ClientMac) &&
                  Bytes.Same(r, 30, broadcast ? Bytes.Copy(all, 0, 4) : Lease.Phone) &&
                  Bytes.Same(r, 26, lease.Ip) && Bytes.Same(r, 54, lease.Ip) && Bytes.Same(r, 46, Xid) &&
                  r[52] == 0 && r[284] == 3 && Fold(r, 14, 20, 0) == 0xffff,
                  broadcast ? "Broadcast renewal" : "Unicast renewal");
        }
    }

    static bool Throws(Action action)
    {
        try { action(); }
        catch (IOException) { return true; }
        return false;
    }

    static void Renewals()
    {
        // Lease 3600 s from time 0: T1 1800, T2 3150, give up at 3595.
        var lease = new Lease { Mac = ClientMac, Peer = PhoneMac, Ip = new byte[] { 172, 20, 10, 3 },
                                Seconds = 3600 };
        var sent = new List<byte[]>();
        int updated = -1;
        Action<byte[]> send = sent.Add;
        Action<int> update = x => updated = x;
        var r = new Renewal(lease);
        Check(!r.Tick(1799, send, update) && sent.Count == 0 && r.Left(1799) == 1796, "No renewal before T1");
        Check(!r.Tick(1800, send, update) && sent.Count == 1 && Bytes.Same(sent[0], 0, PhoneMac), "Unicast at T1");
        Check(!r.Tick(1859, send, update) && sent.Count == 1, "Wait before retry");
        Check(!r.Tick(1860, send, update) && sent.Count == 2 && Bytes.Same(sent[1], 0, PhoneMac) &&
              Bytes.Same(sent[1], 46, Bytes.Copy(sent[0], 46, 4)), "Retry with the same transaction");
        Check(!r.Tick(3150, send, update) && sent.Count == 3 && sent[2][0] == 255 && sent[2][30] == 255,
              "Broadcast at T2");
        Check(Throws(() => r.Tick(3595, send, update)) && sent.Count == 3 && updated == -1, "Expiry");

        r = new Renewal(lease);
        r.Tick(1800, send, update);
        var id = Bytes.Copy(sent[sent.Count - 1], 46, 4);
        r.Input(new ArraySegment<byte>(Reply(Xid, 5, 3)));
        Check(!r.Tick(1810, send, update) && updated == -1, "Ignore other transaction");
        r.Input(new ArraySegment<byte>(Reply(id, 5, 3)));
        Check(r.Tick(1810, send, update) && updated == 3585 && r.Left(1810) == 3585, "Renewed lease");
        int count = sent.Count;
        Check(!r.Tick(3599, send, update) && sent.Count == count, "No renewal before new T1");
        Check(!r.Tick(3600, send, update) && sent.Count == count + 1, "Renewal at new T1");
        id = Bytes.Copy(sent[count], 46, 4);
        var bad = new[] { Reply(id, 5, 4), Clear(Reply(id, 5, 3), 297, 6), Reply(id, 6, 0) };
        for (int i = 0; i < bad.Length; i++)
            Check(Throws(() => r.Input(new ArraySegment<byte>(bad[i]))), "Rejected renewal " + i);

        // An answer that arrived just before the old deadline still applies at that deadline.
        r = new Renewal(lease);
        r.Tick(3150, send, update);
        id = Bytes.Copy(sent[sent.Count - 1], 46, 4);
        r.Input(new ArraySegment<byte>(Reply(id, 5, 3)));
        Check(r.Tick(3595, send, update) && updated == 3150 && r.Left(3595) == 3150, "Answer applied at the old deadline");
    }

    // IPv6 packet from 2001:db8::1 to 2001:db8:1::2 starting with the given upper-layer bytes.
    static byte[] Ip6(int next, int payload, params byte[] upper)
    {
        var b = new byte[40 + payload];
        b[0] = 0x60;
        b[4] = (byte)(payload >> 8);
        b[5] = (byte)payload;
        b[6] = (byte)next;
        b[7] = 64;
        b[8] = b[24] = 0x20;
        b[9] = b[25] = 1;
        b[10] = b[26] = 0xd;
        b[11] = b[27] = 0xb8;
        b[23] = 1;
        b[29] = 1;
        b[39] = 2;
        upper.CopyTo(b, 40);
        return b;
    }

    // Verify a TCP or ICMPv6 checksum including the IPv6 pseudo-header.
    static bool Valid6(byte[] r, int proto)
    {
        int n = r.Length - 40;
        return Fold(r, 40, n, Fold(r, 8, 32, 0) + n + proto) == 0xffff;
    }

    static void Ipv6Refusals()
    {
        // SYN with an MSS option from port 50000 to 443, sequence 0x12345678.
        var syn = Ip6(6, 24, 0xc3, 0x50, 1, 0xbb, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0x60, 2, 0xff, 0xff,
                      0, 0, 0, 0, 2, 4, 5, 0xb4);
        var frame = new byte[14 + syn.Length + 6];
        syn.CopyTo(frame, 14);
        var r = Ipv6.Refusal(frame, 14, syn.Length);
        Check(r != null && r.Length == 60 && r[0] == 0x60 && r[4] == 0 && r[5] == 20 && r[6] == 6 &&
              Bytes.Same(r, 8, Bytes.Copy(syn, 24, 16)) && Bytes.Same(r, 24, Bytes.Copy(syn, 8, 16)) &&
              Bytes.Same(r, 40, new byte[] { 1, 0xbb, 0xc3, 0x50, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x79, 0x50,
                                             0x14 }) &&
              Valid6(r, 6), "TCP reset for SYN");
        // PSH/ACK with three data bytes acknowledging 0xa1b2c3d4.
        var data = Ip6(6, 23, 0xc3, 0x50, 1, 0xbb, 0, 0, 0, 1, 0xa1, 0xb2, 0xc3, 0xd4, 0x50, 0x18, 1, 0,
                       0, 0, 0, 0, 1, 2, 3);
        r = Ipv6.Refusal(data, 0, data.Length);
        Check(r != null && Bytes.Same(r, 44, new byte[] { 0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0, 0x50, 4 }) &&
              Valid6(r, 6), "TCP reset for ACK");
        // UDP to port 53 with five payload bytes, so the quoted packet has an odd length.
        var udp = Ip6(17, 13, 0xc3, 0x50, 0, 53, 0, 13, 0, 0, 1, 2, 3, 4, 5);
        var m = Ipv6.Refusal(udp, 0, udp.Length);
        Check(m != null && m.Length == 48 + udp.Length && m[4] == 0 && m[5] == 8 + udp.Length && m[6] == 58 &&
              m[40] == 1 && m[41] == 1 && Bytes.Same(m, 44, new byte[4]) && Bytes.Same(m, 48, udp) &&
              Bytes.Same(m, 8, Bytes.Copy(udp, 24, 16)) && Valid6(m, 58), "ICMPv6 for UDP");
        var large = Ip6(17, 1400, 0xc3, 0x50, 0, 53, 5, 0x78);
        for (int i = 48; i < large.Length; i++)
            large[i] = (byte)i;
        m = Ipv6.Refusal(large, 0, large.Length);
        Check(m != null && m.Length == 1280 && Bytes.Same(m, 48, Bytes.Copy(large, 0, 1232)) && Valid6(m, 58),
              "ICMPv6 quote limit");
        var ping = Ip6(58, 8, 128, 0, 0, 0, 0, 1, 0, 1);
        Check(Ipv6.Refusal(ping, 0, ping.Length) != null, "ICMPv6 for echo request");

        var reset = (byte[])data.Clone();
        reset[53] = 0x14;
        var multicast = (byte[])syn.Clone();
        multicast[24] = 0xff;
        var link = (byte[])syn.Clone();
        link[24] = 0xfe;
        link[25] = 0x80;
        var silent = new[] { Ip6(58, 8, 1, 4), reset, multicast, link, Clear((byte[])syn.Clone(), 8, 16) };
        var names = new[] { "ICMPv6 error", "TCP reset", "Multicast", "Link-local", "Unspecified source" };
        for (int i = 0; i < silent.Length; i++)
            Check(Ipv6.Refusal(silent[i], 0, silent[i].Length) == null, "No reply to " + names[i]);
        Check(Ipv6.Refusal(syn, 0, syn.Length - 1) == null, "Truncated IPv6 packet");
    }

    static bool Rejects(string text)
    {
        try { Plist.Read(System.Text.Encoding.UTF8.GetBytes(text)); }
        catch (IOException) { return true; }
        return false;
    }

    static void PropertyLists()
    {
        var inner = new Dictionary<string, object>();
        inner["Deep"] = new List<object> { "x", 7L, new byte[0] };
        var d = new Dictionary<string, object>();
        d["Text"] = "<a href=\"x\">&amp; 'q' ü€</a>";
        d["Key <&>"] = "";
        d["Space"] = " \t ";
        d["Lines\r"] = "a\r\nb\rc\n";
        d["Data"] = new byte[] { 0, 1, 254, 255 };
        d["Yes"] = true;
        d["No"] = false;
        d["Number"] = -1234567890123L;
        d["Int"] = 42;
        d["Inner"] = inner;
        d["List"] = new List<object> { "s", new Dictionary<string, object>(), false };
        var back = Plist.Read(Plist.Write(d));
        var data = (byte[])back["Data"];
        var deep = (List<object>)((Dictionary<string, object>)back["Inner"])["Deep"];
        var list = (List<object>)back["List"];
        Check(back.Count == d.Count && (string)back["Text"] == (string)d["Text"] && (string)back["Key <&>"] == "",
              "Plist strings");
        Check((string)back["Space"] == " \t " && (string)back["Lines\r"] == "a\r\nb\rc\n",
              "Plist whitespace and carriage returns");
        Check(data.Length == 4 && Bytes.Same(data, 0, (byte[])d["Data"]), "Plist data");
        Check((bool)back["Yes"] && !(bool)back["No"] && (long)back["Number"] == -1234567890123L &&
              (long)back["Int"] == 42, "Plist scalars");
        Check(deep.Count == 3 && (string)deep[0] == "x" && (long)deep[1] == 7 && ((byte[])deep[2]).Length == 0,
              "Plist nested dictionary");
        Check(list.Count == 3 && (string)list[0] == "s" && ((Dictionary<string, object>)list[1]).Count == 0 &&
              !(bool)list[2], "Plist list");
        Check(Rejects("bplist00Ñ\u0001\u0002"), "Binary plist");
        Check(Rejects("<plist><dict><key>a</key></dict></plist>"), "Key without value");
        Check(Rejects("<plist><dict><string>a</string><string>b</string></dict></plist>"), "Value without key");
        Check(Rejects("<plist><dict><key>a</key><foo/></dict></plist>"), "Unknown element");
        Check(Rejects("<plist><array/></plist>") && Rejects("<plist/>"), "Root is not a dictionary");
    }

    static X509Certificate2 Certificate(RSA key)
    {
        var request = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(1));
    }

    // Records submitted OUT transfers and completes each one in full.
    sealed class FakePipe : IAsyncPipe
    {
        public readonly List<int> Lengths = new List<int>();
        public bool Complete = true;
        public int Aborts;
        public ManualResetEvent Hold, Waiting; // With Hold, writes stay pending until an abort and set Waiting
        public void Submit(Transfer s, bool input)
        {
            Lengths.Add(s.Count);
        }
        public bool Wait(Transfer s, int milliseconds)
        {
            return Complete;
        }
        public int Finish(Transfer s, out int size)
        {
            if (Hold != null)
            {
                Waiting.Set();
                Hold.WaitOne();
                size = 0;
                return 995; // Aborted
            }
            size = s.Count;
            return 0;
        }
        public void Abort(bool input)
        {
            Aborts++;
            if (Hold != null)
                Hold.Set();
        }
    }

    // A read still pending when the wait ends stays queued: no cancel, no resubmission, nothing consumed.
    static void PendingReads()
    {
        var pipe = new FakePipe();
        int consumed = 0;
        using (var rx = new Transfers(pipe, true, 4, 0))
        {
            Check(pipe.Lengths.Count == 4, "Reads queued at start");
            pipe.Complete = false;
            rx.Receive((b, n) => consumed++, 0);
            Check(consumed == 0 && pipe.Lengths.Count == 4 && pipe.Aborts == 0, "Pending read left queued");
            pipe.Complete = true;
            rx.Receive((b, n) => consumed += n, 0);
            Check(consumed == Ncm.Limit && pipe.Lengths.Count == 5, "Completed read consumed and replaced");
        }
        Check(pipe.Aborts == 1, "Reads cancelled only at close");
    }

    // Ending a session cancels the USB queue: queued writes are aborted and new ones refused.
    static void CancelledWrites()
    {
        var pipe = new FakePipe();
        var frame = new byte[100];
        using (var tx = new Transfers(pipe, false, 2, 1024))
        {
            tx.Write(frame, frame.Length);
            tx.Cancel();
            Check(pipe.Aborts == 1, "Queued writes aborted");
            bool refused = false;
            try
            {
                tx.Write(frame, frame.Length);
            }
            catch (OperationCanceledException)
            {
                refused = true;
            }
            Check(refused && pipe.Lengths.Count == 1, "Writes refused after cancel");
        }
    }

    // A stop ends a write blocked on a full queue, from the thread that requests the stop.
    static void StopInterruptsWrites()
    {
        var pipe = new FakePipe { Hold = new ManualResetEvent(false), Waiting = new ManualResetEvent(false) };
        var frame = new byte[100];
        using (var tx = new Transfers(pipe, false, 2, 1024))
        {
            tx.Write(frame, frame.Length);
            tx.Write(frame, frame.Length);
            Exception error = null;
            var sender = new Thread(() =>
            {
                try
                {
                    tx.Write(frame, frame.Length);
                }
                catch (Exception e)
                {
                    error = e;
                }
            });
            sender.Start();
            bool blocked = pipe.Waiting.WaitOne(2000) && sender.IsAlive;
            using (SessionStop.Interrupt(tx.Cancel))
                SessionStop.Stop = true;
            bool ended = sender.Join(2000);
            SessionStop.Stop = false;
            Check(blocked && ended && error != null, "Stop ends a write blocked on a full queue");
        }
        pipe.Hold.Dispose();
        pipe.Waiting.Dispose();
    }

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr guid, IntPtr owner);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiGetDeviceInstallParamsW(IntPtr set, IntPtr data, byte[] p);
    [DllImport("setupapi.dll")]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    // Windows accepts the install parameters only with their exact size.
    static void InstallParams()
    {
        IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
        try
        {
            Func<int, bool> read = size =>
            {
                var p = new byte[UsbMode.InstallParamsSize];
                BitConverter.GetBytes(size).CopyTo(p, 0);
                return SetupDiGetDeviceInstallParamsW(set, IntPtr.Zero, p);
            };
            Check(read(UsbMode.InstallParamsSize) && !read(UsbMode.InstallParamsSize - 8), "Install parameters size");
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(set);
        }
    }

    // Only the filters the app removed come back; the current list decides the others.
    static void FilterRestore()
    {
        string[] apple = { "AppleKmdfFilter", "WUDFRd" };
        Check(String.Join(",", UsbMode.Merge(new[] { "WUDFRd", "Uninstalled", "AppleKmdfFilter" }, new[] { "Added" },
                                             apple)) == "WUDFRd,AppleKmdfFilter,Added", "Only removed filters restored");
        // A second suspension after a driver update added WUDFRd first: the backup gains it, in its place.
        string[] backup = UsbMode.Merge(new[] { "AppleKmdfFilter" }, new[] { "WUDFRd", "AppleKmdfFilter" }, apple);
        Check(String.Join(",", UsbMode.Merge(backup, new string[0], apple)) == "WUDFRd,AppleKmdfFilter",
              "Filters added between two suspensions restored in order");
        // A removed filter goes back after its original predecessor, before a filter that followed it; filters
        // another installer moved keep their new order.
        Check(String.Join(",", UsbMode.Merge(new[] { "AppleKmdfFilter", "X" }, new[] { "X" }, apple)) ==
              "AppleKmdfFilter,X", "Restored before an existing filter");
        Check(String.Join(",", UsbMode.Merge(new[] { "X", "AppleKmdfFilter", "Y" }, new[] { "Y", "X" }, apple)) ==
              "Y,X,AppleKmdfFilter", "Moved filters keep their order");
    }

    // Later fragments carry no ports: they pass only after the first fragment of the same datagram did.
    static void Fragments()
    {
        byte[] local = { 172, 20, 10, 2 }, server = { 9, 9, 9, 9 }, other = { 1, 1, 1, 1 };
        var filter = new PacketFilter(new Lease { Ip = local });
        Func<int, byte[], int, int, byte[]> fragment = (proto, from, offset, id) =>
        {
            var f = Ip4(proto, from, local, offset, offset == 0x2000 ? 1500 : 548); // First: offset 0, more fragments
            f[4] = (byte)(id >> 8);
            f[5] = (byte)id;
            return f;
        };
        Func<byte[], int> accept = f => filter.Accept(f, 0, f.Length, true);

        var ping = Ip4(1, local, server, 0, 28);
        ping[20] = 8; // Echo request
        Check(accept(fragment(1, server, 185, 7)) == 0, "Fragment of a datagram never seen");
        Check(filter.Accept(ping, 0, ping.Length, false) == 28, "Outgoing echo request");
        Check(accept(fragment(1, server, 185, 7)) == 0, "Fragment before its first fragment");
        Check(accept(fragment(1, server, 0x2000, 7)) == 1500 && accept(fragment(1, server, 185, 7)) == 548,
              "Fragmented echo reply");
        Check(accept(fragment(1, server, 185, 8)) == 0, "Fragment of another datagram");
        Check(accept(fragment(1, other, 185, 7)) == 0, "Fragment from another peer");
        Check(accept(fragment(1, server, 1, 7)) == 0 && accept(fragment(1, server, 7, 7)) == 0,
              "Fragment overlapping the first one's header");
        Check(accept(fragment(1, server, 8, 7)) == 548, "Fragment after the first 64 bytes");
        var gre = Ip4(47, local, server, 185, 548);
        var udpOut = Ip4(17, local, server, 185, 548);
        Check(filter.Accept(gre, 0, gre.Length, false) == 0 && filter.Accept(udpOut, 0, udpOut.Length, false) == 548,
              "Outgoing later fragments only of allowed protocols");

        // A UDP reply from another peer on an active local port.
        var request = Ip4(17, local, server, 0, 28);
        request[20] = 0x13; request[21] = 0x88; request[22] = 0; request[23] = 53; // 5000 -> 53
        request[25] = 8; // UDP length
        Check(filter.Accept(request, 0, request.Length, false) == 28, "Outgoing UDP request");
        var first = fragment(17, other, 0x2000, 9);
        first[20] = 0; first[21] = 53; first[22] = 0x13; first[23] = 0x88;
        first[24] = 2008 >> 8; first[25] = 2008 & 255; // UDP length of the whole datagram
        Check(accept(first) == 1500 && accept(fragment(17, other, 185, 9)) == 548, "Fragmented UDP reply");

        // A TCP reply on a known flow.
        var syn = Ip4(6, local, server, 0, 40);
        syn[20] = 0x13; syn[21] = 0x89; syn[22] = 1; syn[23] = 187; syn[32] = 0x50; syn[33] = 2; // 5001 -> 443 SYN
        Check(filter.Accept(syn, 0, syn.Length, false) == 40, "Outgoing TCP SYN");
        var segment = fragment(6, server, 0x2000, 10);
        segment[20] = 1; segment[21] = 187; segment[22] = 0x13; segment[23] = 0x89; segment[32] = 0x50;
        segment[33] = 0x10; // ACK
        Check(accept(segment) == 1500 && accept(fragment(6, server, 185, 10)) == 548, "Fragmented TCP segment");

        // ICMP errors from a router on a private hop, quoting the start of a packet this PC sent.
        Func<byte[], byte[], byte[]> error = (from, quoted) =>
        {
            var e = Ip4(1, from, local, 0, 56);
            e[20] = 3; // Destination unreachable
            Array.Copy(quoted, 0, e, 28, 28);
            return e;
        };
        byte[] router = { 192, 168, 1, 1 };
        Check(accept(error(router, syn)) == 56, "ICMP error for a known flow");
        var unknown = (byte[])syn.Clone();
        unknown[21] = 0x8a; // Port 5002
        Check(accept(error(router, unknown)) == 0, "ICMP error for an unknown flow");
        var foreign = (byte[])syn.Clone();
        foreign[12] = 10; // Not this PC
        Check(accept(error(router, foreign)) == 0, "ICMP error quoting another source");
        var cut = Ip4(1, router, local, 0, 40); // The quote ends inside the inner IP header
        cut[20] = 3;
        Array.Copy(syn, 0, cut, 28, 12);
        Check(accept(cut) == 0, "ICMP error with a truncated inner packet");
    }

    static void ZeroLengthPackets()
    {
        var pipe = new FakePipe();
        var frame = new byte[1514];
        using (var tx = new Transfers(pipe, false, 2, 1024))
        {
            foreach (int len in new[] { 1023, 1024, 1025, 1514, 14 })
                tx.Write(frame, len);
            tx.Flush();
        }
        Check(String.Join(",", pipe.Lengths) == "1023,1024,0,1025,1514,14", "Zero-length write after 1024 bytes");
        pipe.Lengths.Clear();
        using (var tx = new Transfers(pipe, false, 2, 512))
        {
            tx.Write(frame, 512);
            tx.Write(frame, 1024);
            tx.Flush();
        }
        Check(String.Join(",", pipe.Lengths) == "512,0,1024,0", "Zero-length writes for 512-byte packets");
    }

    static Dictionary<string, object> Device(long id, string type, string serial)
    {
        var props = new Dictionary<string, object>();
        props["ConnectionType"] = type;
        props["SerialNumber"] = serial;
        var d = new Dictionary<string, object>();
        d["DeviceID"] = id;
        d["Properties"] = props;
        return d;
    }

    static void AppleServiceMessages()
    {
        var q = new Dictionary<string, object>();
        q["MessageType"] = "ListDevices";
        byte[] f = AppleService.Frame(q);
        Check(BitConverter.ToInt32(f, 0) == f.Length && BitConverter.ToInt32(f, 4) == 1 &&
              BitConverter.ToInt32(f, 8) == 8 && BitConverter.ToInt32(f, 12) == 1, "usbmux header");
        var back = AppleService.Read(new MemoryStream(f));
        Check(back["MessageType"] as string == "ListDevices", "usbmux plist round trip");
        Check(Throws(() => AppleService.Read(new MemoryStream(new byte[16]))), "usbmux short header rejected");

        // An iPad listed first, then the tethering iPhone; the service adds a dash to the USB serial.
        const string phone = "000081400002A4B6C8D0E1F3";
        var reply = new Dictionary<string, object>();
        reply["DeviceList"] = new List<object> { Device(3, "Network", "00008140-0002A4B6C8D0E1F3"),
                                                 Device(7, "USB", "00008103-001234567890ABCD"),
                                                 Device(9, "USB", "00008140-0002a4b6c8d0e1f3") };
        Check(AppleService.FindDevice(Plist.Read(Plist.Write(reply)), phone) == 9, "Device chosen by serial number");
        reply["DeviceList"] = new List<object> { Device(3, "Network", "00008140-0002A4B6C8D0E1F3"),
                                                 Device(7, "USB", "00008103-001234567890ABCD") };
        Check(AppleService.FindDevice(reply, phone) == -1, "Other devices and Wi-Fi ignored");
        Check(AppleService.FindDevice(new Dictionary<string, object>(), phone) == -1, "Empty device list");
    }

    // A failing device keeps its backup and does not stop the others.
    static void IndependentRestore()
    {
        string path = @"Software\Tetherwire-tests-" + Guid.NewGuid().ToString("N");
        try
        {
            foreach (string name in new[] { "A", "B", "C" })
                using (var k = Registry.CurrentUser.CreateSubKey(path + "\\" + name + @"\Device Parameters"))
                    k.SetValue("Saved", 1);
            Registry.CurrentUser.CreateSubKey(path + @"\D").Dispose();
            var failures = new List<Exception>();
            int n = UsbMode.Restore(Registry.CurrentUser, path, (dev, k) =>
            {
                if (dev.Name.EndsWith("\\B"))
                    throw new UnauthorizedAccessException("denied");
                k.DeleteValue("Saved");
                return 1;
            }, failures);
            Check(n == 2 && failures.Count == 1, "Restore continues after a failing device");
            using (var b = Registry.CurrentUser.OpenSubKey(path + @"\B\Device Parameters"))
                Check(b.GetValue("Saved") != null, "Failed restore keeps its backup");
            Check(UsbMode.Restore(Registry.CurrentUser, path + @"\Missing", (dev, k) => 1, failures) == 0 &&
                  failures.Count == 1, "Missing device key restores nothing");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(path, false);
        }
    }

    // The iPhone is preferred unless the user turned that off.
    static void NetworkPreference()
    {
        string path = @"Software\Tetherwire-tests-" + Guid.NewGuid().ToString("N");
        try
        {
            Check(Setup.ReadPreference(Registry.CurrentUser, path), "iPhone preferred by default");
            Setup.WritePreference(Registry.CurrentUser, path, false);
            Check(!Setup.ReadPreference(Registry.CurrentUser, path), "Preference turned off");
            Setup.WritePreference(Registry.CurrentUser, path, true);
            Check(Setup.ReadPreference(Registry.CurrentUser, path), "Preference turned on again");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(path, false);
        }
    }

    // A reply nested deeper than lockdown ever nests is refused instead of overflowing the stack.
    static void PropertyListDepth()
    {
        Func<int, byte[]> nested = n => Encoding.UTF8.GetBytes(
            "<plist><dict><key>a</key>" + new StringBuilder().Insert(0, "<array>", n) +
            new StringBuilder().Insert(0, "</array>", n) + "</dict></plist>");
        Check(Plist.Read(nested(20)).ContainsKey("a"), "Nested property list");
        Check(Throws(() => Plist.Read(nested(60000))), "Deeply nested property list refused");
        foreach (string inside in new[] { "key", "string" })
        {
            string deep = new StringBuilder().Insert(0, "<b>", 60000) + new StringBuilder().Insert(0, "</b>", 60000).ToString();
            string doc = inside == "key" ? "<plist><dict><key>" + deep + "</key><string/></dict></plist>"
                                         : "<plist><dict><key>a</key><string>" + deep + "</string></dict></plist>";
            Check(Throws(() => Plist.Read(Encoding.UTF8.GetBytes(doc))), "Deep elements inside a " + inside + " refused");
        }
    }

    // A data folder refuses a junction in its place.
    static void DataFolderLinks()
    {
        string root = Path.Combine(Path.GetTempPath(), "Tetherwire-tests-" + Guid.NewGuid().ToString("N"));
        string target = Path.Combine(root, "target"), link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        try
        {
            using (var mklink = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + target + "\"")
                                       { UseShellExecute = false, CreateNoWindow = true,
                                         RedirectStandardOutput = true }))
            {
                mklink.StandardOutput.ReadToEnd();
                mklink.WaitForExit();
            }
            Check(Directory.Exists(link), "Junction created for the test");
            Check(Throws(() => Setup.PrepareFolder(link)), "Junction refused as data folder");
        }
        finally
        {
            if (Directory.Exists(link))
                Directory.Delete(link); // Removes the junction only
            Directory.Delete(root, true);
        }
    }

    // Installed files are written whole: new, replaced, or left alone when identical.
    static void WholeWrites()
    {
        string root = Path.Combine(Path.GetTempPath(), "Tetherwire-tests-" + Guid.NewGuid().ToString("N"));
        string file = Path.Combine(root, "file.bin");
        Directory.CreateDirectory(root);
        try
        {
            Setup.WriteIfDifferent(file, new byte[] { 1, 2, 3 });
            Check(Bytes.Same(File.ReadAllBytes(file), 0, new byte[] { 1, 2, 3 }), "New file written");
            var written = File.GetLastWriteTimeUtc(file);
            File.SetLastWriteTimeUtc(file, written.AddHours(-1));
            Setup.WriteIfDifferent(file, new byte[] { 1, 2, 3 });
            Check(File.GetLastWriteTimeUtc(file) == written.AddHours(-1), "Identical file left alone");
            Setup.WriteIfDifferent(file, new byte[] { 4, 5 });
            byte[] now = File.ReadAllBytes(file);
            Check(now.Length == 2 && now[0] == 4 && now[1] == 5, "Different file replaced");
            Setup.WriteIfDifferent(file, new byte[] { 4, 6 });
            now = File.ReadAllBytes(file);
            Check(now.Length == 2 && now[1] == 6, "Same length, different content replaced");
            Setup.WriteIfDifferent(file, new byte[] { 4 });
            Check(File.ReadAllBytes(file).Length == 1, "Shorter content replaced, not taken as a prefix");
            Check(Directory.GetFiles(root).Length == 1, "No temporary file left");
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    static void Main()
    {
        Acknowledgements();
        ZeroLengthPackets();
        IndependentRestore();
        NetworkPreference();
        FilterClockRace();
        PendingReads();
        AppleServiceMessages();
        Frames();
        Filtering();
        DhcpReplies();
        Renewals();
        Ipv6Refusals();
        PropertyLists();
        CancelledWrites();
        StopInterruptsWrites();
        FilterRestore();
        InstallParams();
        Fragments();
        PropertyListDepth();
        DataFolderLinks();
        WholeWrites();
        using (var key = new RSACng(2048))
        using (var other = new RSACng(2048))
        using (var saved = Certificate(key))
        using (var renewed = Certificate(key))
        using (var unknown = Certificate(other))
        {
            Check(PairingRecord.MatchesDevice(saved, renewed), "Same device key");
            Check(!PairingRecord.MatchesDevice(saved, unknown), "Different device key");
            Check(!PairingRecord.MatchesDevice(saved, null), "Missing certificate");
        }
        Console.WriteLine("Passed {0} checks.", checks);
    }
}
