using System;

namespace Tetherwire
{
    // Keep only the latest cumulative ACK per flow among packets already waiting in Wintun.
    sealed class AckBatch
    {
        const int Capacity = 8;
        const int Ip = 14, Tcp = Ip + 20, FrameSize = Tcp + 20;
        readonly byte[][] frames = new byte[Capacity][];
        readonly Action<byte[], int> send;
        int count, consumed;

        public AckBatch(Action<byte[], int> write)
        {
            send = write;
            for (int i = 0; i < Capacity; i++)
                frames[i] = new byte[FrameSize];
        }

        // Only plain IPv4 acknowledgements qualify. Preserve options, ECN, fragments and small windows.
        static bool PlainAck(byte[] frame, int size)
        {
            return size == 40 && frame[Ip] == 0x45 && frame[Ip + 1] == 0 && (frame[Ip + 6] & 0xbf) == 0 &&
                   frame[Ip + 7] == 0 && frame[Ip + 9] == 6 && frame[Tcp + 12] == 0x50 &&
                   frame[Tcp + 13] == 0x10 && frame[Tcp + 14] != 0;
        }

        static uint AckNumber(byte[] frame)
        {
            return ((uint)frame[Tcp + 8] << 24) | ((uint)frame[Tcp + 9] << 16) |
                   ((uint)frame[Tcp + 10] << 8) | frame[Tcp + 11];
        }

        static bool SameFlow(byte[] a, byte[] b)
        {
            // IPv4 addresses followed by TCP ports.
            for (int i = Ip + 12; i < Tcp + 4; i++)
                if (a[i] != b[i])
                    return false;
            return true;
        }
        bool Store(byte[] frame)
        {
            int index = 0;
            while (index < count && !SameFlow(frames[index], frame))
                index++;
            if (index < count)
            {
                byte[] previous = frames[index];
                // Preserve duplicates, out-of-order acknowledgements and sequence changes.
                for (int i = Tcp + 4; i < Tcp + 8; i++)
                    if (frame[i] != previous[i])
                        return false;
                uint advance = unchecked(AckNumber(frame) - AckNumber(previous));
                if (advance == 0 || advance > 65535)
                    return false;
            }
            else
                count++;
            Buffer.BlockCopy(frame, 0, frames[index], 0, FrameSize);
            return true;
        }

        public void Push(byte[] frame, int ipLength)
        {
            if (PlainAck(frame, ipLength) && Store(frame))
            {
                if (++consumed == Capacity)
                    Flush();
                return;
            }
            Flush();
            if (ipLength > 0)
                send(frame, Ip + ipLength);
        }

        public void Flush()
        {
            for (int i = 0; i < count; i++)
                send(frames[i], FrameSize);
            count = consumed = 0;
        }
    }
}
