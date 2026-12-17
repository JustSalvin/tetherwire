using System;
using System.ComponentModel;
using System.IO;
using System.Text;

namespace Tetherwire
{
    // Rotate the local diagnostic log. Never log packet contents. The log lives where only administrators can
    // change anything: in a folder a user controls, a link could make this elevated process write, delete or move
    // other files.
    static class Log
    {
        static readonly object gate = new object();
        public static readonly string Path = System.IO.Path.Combine(Setup.Folder, "logs", App.Title + ".log");
        static int folder; // 0 not prepared yet, 1 ready, -1 being prepared
        static int failedAt = Environment.TickCount - 60000; // The last failure to prepare it
        static int rotateFailedAt = Environment.TickCount - 60000; // The last failure to rotate the log

        public static bool Ready { get { lock (gate) return folder > 0; } }
        public static void Write(string text)
        {
            try
            {
                lock (gate)
                {
                    if (folder == 0 && unchecked(Environment.TickCount - failedAt) >= 60000) // Retry each minute
                    {
                        folder = -1; // Its own messages are not logged
                        try
                        {
                            Setup.PrepareDataFolder("logs", true);
                            folder = 1;
                        }
                        finally
                        {
                            if (folder < 0)
                            {
                                folder = 0;
                                failedAt = Environment.TickCount;
                            }
                        }
                    }
                    if (folder <= 0)
                        return;
                    var info = new FileInfo(Path);
                    if (info.Exists && info.Length > 1000000 &&
                        unchecked(Environment.TickCount - rotateFailedAt) >= 60000) // Retry each minute
                    {
                        try
                        {
                            if (File.Exists(Path + ".old"))
                                File.Replace(Path, Path + ".old", null); // Keeps both if it fails
                            else
                                File.Move(Path, Path + ".old");
                        }
                        catch (Exception) // Another program has a file open: keep appending meanwhile
                        {
                            rotateFailedAt = Environment.TickCount;
                        }
                    }
                    File.AppendAllText(Path,
                                       DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + Line(text, 2000) +
                                           Environment.NewLine,
                                       Encoding.UTF8);
                }
            }
            catch (Exception)
            {
            }
        }

        // Text from a device can be long or span lines: keep one bounded line.
        public static string Line(string s, int max)
        {
            var b = new StringBuilder(Math.Min(s.Length, max));
            foreach (char c in s)
            {
                if (b.Length == max)
                    break;
                b.Append(Char.IsControl(c) ? ' ' : c);
            }
            return b.ToString();
        }

        // A Windows error with what failed: "Opening iPhone: Access is denied (5)".
        public static void Error(string op, int code)
        {
            Write(Describe(new Win32Exception(code, op)));
        }

        public static string Describe(Exception e)
        {
            var w = e as Win32Exception;
            if (w == null)
                return e.Message;
            string native = new Win32Exception(w.NativeErrorCode).Message;
            return w.Message == native ? native + " (" + w.NativeErrorCode + ")"
                                       : w.Message + ": " + native + " (" + w.NativeErrorCode + ")";
        }
    }
}
