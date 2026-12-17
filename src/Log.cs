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
        static int folder; // 0 not prepared yet, 1 ready, -1 unusable

        public static bool Ready { get { lock (gate) return folder > 0; } }
        public static void Write(string text)
        {
            try
            {
                lock (gate)
                {
                    if (folder == 0)
                    {
                        folder = -1;
                        Setup.PrepareDataFolder("logs", true);
                        folder = 1;
                    }
                    if (folder < 0)
                        return;
                    var info = new FileInfo(Path);
                    if (info.Exists && info.Length > 1000000)
                    {
                        File.Delete(Path + ".old");
                        File.Move(Path, Path + ".old");
                    }
                    File.AppendAllText(Path,
                                       DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + text +
                                           Environment.NewLine,
                                       Encoding.UTF8);
                }
            }
            catch (Exception)
            {
            }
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
