using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace Tetherwire
{
    static class SessionStop
    {
        // Any thread can request cancellation. Only the monitor resets it between sessions.
        static readonly ManualResetEventSlim stopped = new ManualResetEventSlim(false, 0);
        public static bool Stop
        {
            get { return stopped.IsSet; }
            set {
                if (value)
                    stopped.Set();
                else
                    stopped.Reset();
            }
        }

        public static bool WaitForStop(int milliseconds)
        {
            return stopped.Wait(milliseconds);
        }
    }

    // One lease and tunnel per connection. Receive, transmit and maintenance run on separate threads.
    sealed class Session
    {
        readonly Tunnel tun;
        readonly Lease lease;
        readonly string device;
        readonly Transfers queue;
        readonly PacketFilter filter;
        readonly Renewal renewal;
        readonly object writer = new object();
        readonly List<ArraySegment<byte>> frames = new List<ArraySegment<byte>>(21);
        Exception failure;
        long progress;
        public long Received, Sent;
        long fullQueueDrops, skippedBlocks;
        int brokenRun;
        long Now
        {
            get { return lease.Age; }
        }

        Session(Tunnel t, Lease a, string id, Transfers tx)
        {
            tun = t;
            lease = a;
            device = id;
            queue = tx;
            filter = new PacketFilter(a);
            renewal = new Renewal(a);
        }

        internal const string Requesting = "Requesting an address";

        public static void Run(Target t, Action<string> stage, Action<Session> online)
        {
            Tunnel.CheckNetwork();
            stage(Requesting);
            using (var usb = new Usb(t))
            {
                var lease = Dhcp.Acquire(usb);
                if (!lease.RouterConfirmed)
                    throw new IOException("The iPhone did not advertise a router. Restart Personal Hotspot.");
                using (var tun = new Tunnel())
                {
                    stage("Preparing network adapter");
                    tun.Open(lease, Routes.Configure);
                    if (SessionStop.Stop)
                        throw new OperationCanceledException();
                    Routes.SetDns(tun);
                    usb.EnableParallelWrites();
                    usb.DisableReadTimeout();
                    using (var tx = new Transfers(usb, false, 32, usb.OutputPacketSize))
                    using (var rx = new Transfers(usb, true, 16, 0))
                    {
                        new Session(tun, lease, t.Id, tx).Loop(rx, online);
                    }
                }
            }
        }

        // Logged at each lease renewal (every 30 minutes with an iPhone) and at the end, to follow long sessions.
        // Wintun queue drops are IPv4 packets lost because Windows did not read them in time.
        string Health()
        {
            using (var p = Process.GetCurrentProcess())
                return "Up " + TimeSpan.FromSeconds(Now) + ", received " + Volatile.Read(ref Received) / 1000000 +
                       " MB, sent " + Volatile.Read(ref Sent) / 1000000 + " MB, Wintun queue drops " +
                       Volatile.Read(ref fullQueueDrops) + ", invalid USB blocks " + Volatile.Read(ref skippedBlocks) +
                       ", memory " + p.PrivateMemorySize64 / 1048576 + " MB, handles " + p.HandleCount + ", CPU " +
                       (long)p.TotalProcessorTime.TotalSeconds + " s";
        }

        void Send(byte[] packet, int len)
        {
            lock (writer)
            {
                queue.Write(packet, len);
            }
        }

        void Loop(Transfers reader, Action<Session> online)
        {
            var control = new Thread(() => Guard(() => Control(online)));
            control.IsBackground = true;
            control.Name = "Session monitor";
            var sender = new Thread(() => Guard(Outbound));
            sender.IsBackground = true;
            sender.Name = "USB send";
            sender.Start();
            control.Start();
            try
            {
                Action<byte[], int> process = Incoming;
                while (!SessionStop.Stop)
                {
                    reader.Receive(process, 650);
                    Volatile.Write(ref progress, Now);
                }
            }
            catch (Exception e)
            {
                Interlocked.CompareExchange(ref failure, e, null);
            }
            finally
            {
                SessionStop.Stop = true;
                control.Join();
                sender.Join();
            }
            Log.Write("Session ended. " + Health());
            if (failure != null && !(failure is OperationCanceledException))
                throw failure;
            try
            {
                lock (writer)
                {
                    queue.Flush();
                }
            }
            catch (Exception e)
            {
                Log.Write("Draining the USB queue: " + e.Message);
            }
        }
        void Guard(Action work)
        {
            try
            {
                work();
            }
            catch (Exception e)
            {
                Interlocked.CompareExchange(ref failure, e, null);
                SessionStop.Stop = true;
            }
        }

        // Forward packets from Wintun to the phone.
        void WriteFrame(byte[] frame, int size)
        {
            Send(frame, size);
            Volatile.Write(ref Sent, Sent + size - 14);
        }
        void Outbound()
        {
            byte[] tmp = Frames.Ethernet(lease, 1500);
            var pending = new AckBatch(WriteFrame);
            Action flush = pending.Flush;
            while (!SessionStop.Stop)
            {
                int size = tun.Take(tmp, flush);
                if (size < 0)
                    continue;
                if (size == 0)
                {
                    pending.Flush();
                    lock (writer)
                        queue.Flush();
                    continue;
                }
                if ((tmp[14] >> 4) == 6)
                {
                    pending.Flush();
                    var refusal = Ipv6.Refusal(tmp, 14, size);
                    if (refusal != null)
                        tun.Inject(refusal, 0, refusal.Length);
                    continue;
                }
                pending.Push(tmp, filter.Accept(tmp, 14, size, false));
            }
        }

        // Each inbound NCM block contains one or more Ethernet frames. The iPhone also sends a few short
        // control messages: ignore them. Skip a broken block whole; only a run of them ends the session.
        void Incoming(byte[] b, int n)
        {
            if (n < Ncm.Header && !Ncm.Tagged(b, n))
                return;
            try
            {
                Ncm.Split(b, n, frames);
                brokenRun = 0;
            }
            catch (InvalidDataException e)
            {
                if (++skippedBlocks <= 3)
                    Log.Write("Skipped an invalid USB block of " + n + " bytes: " + e.Message);
                if (++brokenRun >= 8)
                    throw new IOException("The iPhone sent invalid data (" + e.Message + ").", e);
                return;
            }
            int delivered = 0;
            foreach (var f in frames)
            {
                int p = f.Offset;
                if (b[p + 12] != 8)
                    continue;
                if (b[p + 13] == 6)
                {
                    var answer = Frames.Arp(f, lease);
                    if (answer != null)
                        Send(answer, answer.Length);
                    continue;
                }
                if (b[p + 13] != 0)
                    continue;
                if (f.Count >= 282 && b[p + 23] == 17)
                {
                    int udp = p + 14 + (b[p + 14] & 15) * 4; // Within the 282 bytes: the header is at most 60
                    if (b[udp] == 0 && b[udp + 1] == 67)
                        renewal.Input(f); // A DHCP reply
                }
                if (!Bytes.Same(b, p, lease.Mac) || !Bytes.Same(b, p + 6, lease.Peer))
                    continue;
                int len = filter.Accept(b, p + 14, f.Count - 14, true);
                if (len == 0)
                    continue;
                if (tun.Inject(b, p + 14, len))
                    delivered += len;
                else
                    fullQueueDrops++;
            }
            if (delivered > 0)
                Volatile.Write(ref Received, Received + delivered);
        }

        // Watch USB progress and renew the lease and routes.
        void Control(Action<Session> online)
        {
            int lifetime = Math.Min(120, renewal.Left(Now));
            using (var route = new Routes.Default(tun, lifetime, false))
            using (var block6 = Routes.Default.Optional(tun, lifetime))
            {
                online(this);
                Action<byte[]> dhcp = packet => Send(packet, packet.Length);
                long refresh = Now + 45, check = Now + 4, lastSeen = Now, seen = Volatile.Read(ref progress);
                Action<int> renewAddress = tun.RenewAddress;
                while (!SessionStop.WaitForStop(1000))
                {
                    long now = Now, p = Volatile.Read(ref progress);
                    if (p != seen)
                    {
                        seen = p;
                        lastSeen = now;
                    }
                    else if (now - lastSeen > 10)
                        throw new IOException("USB receive stalled.");
                    if (now >= check)
                    {
                        if (!Devices.IsPresent(device))
                            throw new IOException("iPhone disconnected.");
                        check = now + 4;
                    }
                    bool renewed = renewal.Tick(now, dhcp, renewAddress);
                    if (renewed)
                        Log.Write("Lease renewed. " + Health());
                    if (renewed || now >= refresh)
                    {
                        int life = Math.Max(1, Math.Min(120, renewal.Left(now)));
                        route.Refresh(life);
                        if (block6 != null)
                            block6.Refresh(life);
                        refresh = now + 45;
                    }
                }
            }
        }
    }
}
