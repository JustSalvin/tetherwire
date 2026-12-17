using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IPhoneUsb;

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
        var batch = new AckBatch((frame, size) => sent.Add(Lease.Copy(frame, 0, size)));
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

    static void Put16(byte[] b, int offset, int value)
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
        Put16(block, 4, 12);
        Put16(block, 8, block.Length);
        Put16(block, 10, 12);
        Put16(block, 16, 24);
        Put16(block, 20, 1622);
        Put16(block, 24, 108);
        Put16(block, 28, 3136);
        for (int i = 0; i < 3; i++)
            Put16(block, 22 + 4 * i, 1514);
        Check(Ncm.Split(block, block.Length, frames).Count == 3, "Unsorted frame offsets");
        foreach (int offset in new[] { 107, 108, 1610, 1622, 3135, 3137 })
        {
            Put16(block, 28, offset);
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
        Check(flows.Allow(1, true, 1, PacketFilter.Close), "Closing reply");
        Check(!flows.Allow(1, true, 11, PacketFilter.Keep), "Expired flow");
        Check(flows.Allow(1, false, 20, PacketFilter.Close), "Closing flow");
        Check(flows.Allow(1, false, 20, PacketFilter.Reopen), "Reopen flow");
        Check(flows.Allow(1, true, 35, PacketFilter.Keep), "Reply after reopen");

        var filter = new PacketFilter(new Lease { Ip = new byte[] { 172, 20, 10, 2 } });
        var packet = Lease.Copy(Ack(1), 14, 40);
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

    static X509Certificate2 Certificate(RSA key)
    {
        var request = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(1));
    }

    static void Main()
    {
        Acknowledgements();
        Frames();
        Filtering();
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
