using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

// Platform calls load DLLs from System32 only, never from the folder holding the executable (Downloads, for
// example), which the elevated process would otherwise try first. Wintun is loaded from its verified path
// before any call, and Windows reuses that module by name.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Reflection.AssemblyTitle("Tetherwire")]
[assembly: System.Reflection.AssemblyProduct("Tetherwire")]
[assembly: System.Reflection.AssemblyVersion("1.3.1.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.3.1.0")]

namespace Tetherwire
{
    static class App
    {
        public const string Title = "Tetherwire";
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetDefaultDllDirectories(uint flags);

        [STAThread]
        static void Main(string[] args)
        {
            bool login = args.Length == 1 && args[0] == "/login";
            try
            {
                if (!SetDefaultDllDirectories(0x800))
                    throw new Win32Exception();
                // An error on the interface thread ends Application.Run (see below). One on another thread still
                // restores Apple's USB settings; otherwise they would wait for the next start.
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
                AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                {
                    Log.Write("Crash: " + e.ExceptionObject);
                    UsbMode.Close();
                };
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                if (!new WindowsPrincipal(WindowsIdentity.GetCurrent())
                         .IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("Run " + Title + " as administrator.");
                bool first;
                using (var guard = new Mutex(false, @"Global\" + Title, out first))
                {
                    if (!first)
                    {
                        if (!login)
                            MessageBox.Show(Title + " is already running. Look for its icon in the system tray.",
                                            Title);
                        return;
                    }
                    Setup.HoldImage();
                    Setup.UpdateAutostartCopy();
                    Setup.LoadPreference();
                    Tunnel.CheckWindows();
                    using (var tray = new Tray())
                    {
                        try
                        {
                            Application.Run(tray);
                        }
                        finally
                        {
                            tray.Quit(); // Every way out restores Apple's settings and stops the worker
                        }
                    }
                }
            }
            catch (Exception e)
            {
                Log.Write("Stopped: " + Log.Describe(e));
                MessageBox.Show(Log.Describe(e), Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    // Hidden top-level window for hardware notifications.
    sealed class DeviceWindow : Form
    {
        public event Action DevicesChanged;
        public event Action<bool> Sleeping;
        public event Action CloseRequested; // A close request or the end of the Windows session
        protected override void WndProc(ref Message message)
        {
            const int WM_CLOSE = 0x10, WM_ENDSESSION = 0x16;
            if (message.Msg == WM_CLOSE || message.Msg == WM_ENDSESSION && message.WParam != IntPtr.Zero)
            {
                if (CloseRequested != null)
                    CloseRequested();
                return;
            }
            const int WM_DEVICECHANGE = 0x0219, DBT_DEVNODES_CHANGED = 7;
            // SystemEvents.PowerModeChanged misses PBT_APMRESUMEAUTOMATIC, the one sent on every resume.
            const int WM_POWERBROADCAST = 0x0218, PBT_APMSUSPEND = 4, PBT_APMRESUMEAUTOMATIC = 0x12;
            if (message.Msg == WM_POWERBROADCAST && Sleeping != null)
            {
                if (message.WParam == new IntPtr(PBT_APMSUSPEND))
                    Sleeping(true);
                else if (message.WParam == new IntPtr(PBT_APMRESUMEAUTOMATIC))
                    Sleeping(false);
            }
            if (message.Msg == WM_DEVICECHANGE && message.WParam == new IntPtr(DBT_DEVNODES_CHANGED))
            {
                if (DevicesChanged != null)
                    DevicesChanged();
                message.Result = new IntPtr(1);
                return;
            }
            base.WndProc(ref message);
        }
    }

    sealed class Tray : ApplicationContext
    {
        readonly NotifyIcon icon = new NotifyIcon();
        readonly TrayMenu menu;
        readonly TrayMenu.Item status, detail, speed, toggle, driver, autostart, prefer, options, exit;
        bool menuOpen, asking; // asking: the driver prompt is open
        readonly System.Windows.Forms.Timer tick = new System.Windows.Forms.Timer();
        readonly DeviceWindow ui = new DeviceWindow();
        readonly DeviceMonitor monitor;
        Icon online, offline, warning;
        bool darkIcons;
        long lastRx, lastTx, lastTicks;
        string asked; // The request last shown in a balloon or prompt
        Session lastSession;
        volatile bool closing;

        public Tray()
        {
            IntPtr handle = ui.Handle; // Create the window before the worker can invoke UI callbacks.
            monitor = new DeviceMonitor(InstallDriver, StateChanged);
            ui.DevicesChanged += monitor.DeviceChanged;
            ui.CloseRequested += Quit;
            ui.Sleeping += monitor.SetSleeping;
            status = new TrayMenu.Item { Text = "Starting", Enabled = false };
            detail = new TrayMenu.Item { Enabled = false };
            speed = new TrayMenu.Item { Text = "", Enabled = false };
            toggle = new TrayMenu.Item { Click = delegate {
                monitor.SetEnabled(!monitor.Enabled);
                Refresh();
            } };
            driver = new TrayMenu.Item { Text = "Install iPhone driver...", Click = delegate { AskDriver(); } };
            autostart = new TrayMenu.Item { Text = "Start at sign-in", Click = delegate { ToggleAutostart(); } };
            prefer = new TrayMenu.Item { Text = "Prefer iPhone over other networks",
                                         Click = delegate { TogglePreference(); } };
            options = new TrayMenu.Item { Text = "Options", Items = new[] {
                autostart, prefer, new TrayMenu.Item { Text = "Open log", Click = delegate { OpenLog(); } },
                TrayMenu.Item.Separator,
                new TrayMenu.Item { Text = "Remove iPhone driver...", Click = delegate { RemoveDriver(); } }
            } };
            exit = new TrayMenu.Item { Text = "Exit", Click = delegate { Quit(); } };
            menu = new TrayMenu(handle);
            DrawIcons();
            icon.Icon = offline;
            icon.Text = App.Title;
            icon.Visible = true;
            icon.MouseClick += (s, e) =>
            {
                if (e.Button == MouseButtons.Left || e.Button == MouseButtons.Right)
                    ShowMenu();
            };
            tick.Interval = 1000;
            tick.Tick += delegate
            {
                Refresh();
            };
            Microsoft.Win32.SystemEvents.UserPreferenceChanged += OnPreferenceChanged;
            monitor.Start();
        }

        void StateChanged()
        {
            if (closing)
                return;
            try
            {
                ui.BeginInvoke(new Action(Refresh));
            }
            catch (InvalidOperationException)
            {
                if (!closing)
                    throw;
            }
        }

        void OnPreferenceChanged(object sender, Microsoft.Win32.UserPreferenceChangedEventArgs e)
        {
            StateChanged(); // The taskbar may have changed theme: redraw the icon.
        }

        // Draw the icons for the taskbar's theme. Returns the icons they replace, to dispose once unused.
        Icon[] DrawIcons()
        {
            bool dark = TrayMenu.SystemDark();
            if (online != null && dark == darkIcons)
                return null;
            var old = online == null ? null : new[] { online, offline, warning };
            Color phone = dark ? Color.White : Color.Black;
            int size = SystemInformation.SmallIconSize.Width;
            online = Draw(size, phone, Color.FromArgb(22, 198, 12));
            offline = Draw(size, phone, Color.FromArgb(120, phone));
            warning = Draw(size, phone, Color.FromArgb(247, 99, 12));
            darkIcons = dark;
            return old;
        }

        [DllImport("user32.dll")]
        static extern bool DestroyIcon(IntPtr handle);

        // A phone with its cable ending in a plug, on a 16-unit grid so that edges fall on whole pixels at
        // 16 px. The phone's island is a hole; the cable shows the state.
        static Icon Draw(int size, Color phone, Color cable)
        {
            using (var bmp = new Bitmap(size, size))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.ScaleTransform(size / 16f, size / 16f);
                using (var body = new GraphicsPath(FillMode.Alternate))
                using (var b = new SolidBrush(phone))
                {
                    AddRound(body, 2, 1, 7, 11.5f, 2);
                    AddRound(body, 4.5f, 2.25f, 2, 1, 0.5f);
                    g.FillPath(b, body);
                }
                using (var wire = new GraphicsPath())
                using (var plug = new GraphicsPath())
                using (var p = new Pen(cable, 1.5f))
                using (var b = new SolidBrush(cable))
                {
                    wire.AddLine(5.5f, 12.5f, 5.5f, 13);
                    wire.AddBezier(5.5f, 13, 5.5f, 15.75f, 12.5f, 15.75f, 12.5f, 13);
                    wire.AddLine(12.5f, 13, 12.5f, 9);
                    g.DrawPath(p, wire);
                    AddRound(plug, 11, 5.5f, 3, 4, 0.75f);
                    g.FillPath(b, plug);
                    g.FillRectangle(b, 11.5f, 3.5f, 2, 2.25f);
                }
                IntPtr handle = bmp.GetHicon();
                try
                {
                    return (Icon)Icon.FromHandle(handle).Clone();
                }
                finally
                {
                    DestroyIcon(handle);
                }
            }
        }

        static void AddRound(GraphicsPath path, float x, float y, float w, float h, float r)
        {
            float d = r * 2;
            path.StartFigure();
            path.AddArc(x, y, d, d, 180, 90);
            path.AddArc(x + w - d, y, d, d, 270, 90);
            path.AddArc(x + w - d, y + h - d, d, d, 0, 90);
            path.AddArc(x, y + h - d, d, d, 90, 90);
            path.CloseFigure();
        }

        static string Mbps(long bytes, double seconds)
        {
            double v = seconds > 0 ? bytes * 8 / seconds / 1e6 : 0;
            return v < 10 ? v.ToString("0.0") : v.ToString("0");
        }

        void ShowMenu()
        {
            if (closing || menuOpen || asking)
                return;
            menuOpen = true;
            try
            {
                Refresh();
                autostart.Checked = Setup.AutostartEnabled();
                prefer.Checked = Setup.PreferPhone;
                var items = new List<TrayMenu.Item> { status };
                if (detail.Text.Length > 0)
                    items.Add(detail);
                if (monitor.Current != null)
                    items.Add(speed);
                items.Add(TrayMenu.Item.Separator);
                items.Add(toggle);
                if (monitor.MissingDriver != null)
                    items.Add(driver);
                items.AddRange(new[] { options, TrayMenu.Item.Separator, exit });
                tick.Enabled = monitor.Current != null;
                menu.Show(items.ToArray());
            }
            finally
            {
                menuOpen = false;
                tick.Stop();
                lastSession = null;
                StateChanged(); // A request that came while the menu was open
            }
        }

        // The open menu keeps its width, so every speed is padded to the width of the longest one.
        static readonly Font MenuFont = SystemFonts.MenuFont;
        static readonly int SpeedWidth = Measure("Download 8888   Upload 8888 Mbit/s");
        static int Measure(string s)
        {
            return TextRenderer.MeasureText(s, MenuFont).Width;
        }

        void ShowSpeed(string s)
        {
            var padded = new StringBuilder(s);
            for (int i = 0; i < 40 && Measure(padded.ToString()) < SpeedWidth; i++) // Bounded, whatever the font
                padded.Append(' ');
            menu.SetText(speed, padded.ToString());
        }

        void Refresh()
        {
            if (closing)
                return;
            var shown = monitor.Status; // State and detail from the same moment
            string s = shown.Item1, d = shown.Item2;
            menu.SetText(status, s);
            menu.SetText(detail, d);
            toggle.Text = monitor.Enabled ? "Disable" : "Enable";
            var session = monitor.Current;
            bool on = session != null;
            tick.Enabled = on && menuOpen;
            if (on)
            {
                long rx = Volatile.Read(ref session.Received), tx = Volatile.Read(ref session.Sent),
                     now = Stopwatch.GetTimestamp();
                double secs = (now - lastTicks) / (double)Stopwatch.Frequency;
                if (session != lastSession || secs > 2.5)
                {
                    lastSession = session;
                    ShowSpeed("Download ...   Upload ...");
                }
                else if (secs > 0)
                {
                    ShowSpeed("Download " + Mbps(rx - lastRx, secs) + "   Upload " + Mbps(tx - lastTx, secs) +
                              " Mbit/s");
                }
                lastRx = rx;
                lastTx = tx;
                lastTicks = now;
            }
            else
                lastSession = null;
            Icon[] old = DrawIcons();
            Icon next = on ? online : monitor.MissingDriver != null || s.StartsWith(DeviceMonitor.Retrying, StringComparison.Ordinal) ? warning : offline;
            if (icon.Icon != next)
                icon.Icon = next;
            if (old != null)
                foreach (var i in old)
                    i.Dispose();
            string tip = App.Title + " - " + s;
            icon.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
            // Show each request once until the iPhone connects or goes away: retries pass through other states.
            if (on || s == DeviceMonitor.Waiting)
                asked = null;
            else if (s != asked && s == DeviceMonitor.DriverRequired && !menuOpen) // Asked once the menu closes
            {
                asked = s;
                ui.BeginInvoke(new Action(AskDriver)); // After this refresh returns
            }
            else if (s != asked && d.Length > 0 &&
                     (s == DeviceMonitor.TrustComputer || s == DeviceMonitor.UnlockPhone || s == DeviceMonitor.TurnOnHotspot))
            {
                icon.ShowBalloonTip(10000, s, d, ToolTipIcon.Info);
                asked = s;
            }
        }

        // Keep driver messages visible above other windows: they can come minutes after the click.
        static DialogResult OnTop(string text, MessageBoxButtons buttons, MessageBoxIcon kind,
                                  MessageBoxDefaultButton button)
        {
            using (var owner = new Form { TopMost = true, ShowInTaskbar = false,
                                          FormBorderStyle = FormBorderStyle.None,
                                          StartPosition = FormStartPosition.Manual,
                                          Location = new Point(-32000, -32000), Size = new Size(1, 1) })
            {
                owner.Show();
                owner.Activate();
                return MessageBox.Show(owner, text, App.Title, buttons, kind, button);
            }
        }

        // Asked once when the worker finds the wrong driver, and from the menu. The worker installs.
        void AskDriver()
        {
            Target t = monitor.MissingDriver;
            if (closing || asking || t == null)
                return;
            asked = DeviceMonitor.DriverRequired; // Asked from the menu too: not again on its own
            bool yes;
            asking = true; // The menu stays closed while the prompt is open.
            try
            {
                yes = OnTop(App.Title + " needs the libusbK driver on the network interface. This is a " +
                                 "one-time installation on this PC.\n\n" +
                                     "Windows will make these changes.\n" +
                                     "- Trust the driver certificate created by Zadig in the machine-wide Root " +
                                     "and Trusted Publishers stores.\n" +
                                     "- Switch the iPhone network interface from \"" + t.DriverName +
                                     "\" to libusbK.\n" +
                                     ("- Apple USB tethering will be unavailable until you remove this " +
                                      "driver.\n\n") +
                                     "Install the driver now?",
                                 MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                                 MessageBoxDefaultButton.Button1) == DialogResult.Yes;
            }
            finally
            {
                asking = false;
            }
            if (yes)
                monitor.RequestDriver(t);
            else
                Log.Write("User declined driver installation.");
        }

        bool InstallDriver()
        {
            try
            {
                bool reboot = Setup.InstallDriver();
                ui.BeginInvoke(new Action(delegate {
                    OnTop(reboot
                              ? "Driver installed. Restart Windows to finish."
                              : "Driver installed. Reconnect your iPhone if it does not connect automatically.",
                          MessageBoxButtons.OK, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1);
                }));
                return true;
            }
            catch (Exception e)
            {
                string msg = Log.Describe(e);
                Log.Write("Driver installation failed: " + msg);
                ui.BeginInvoke(new Action(delegate {
                    OnTop("Driver installation failed.\n\n" + msg, MessageBoxButtons.OK, MessageBoxIcon.Error,
                          MessageBoxDefaultButton.Button1);
                }));
                return false;
            }
        }

        void ToggleAutostart()
        {
            try
            {
                if (Setup.AutostartEnabled())
                    Setup.DisableAutostart();
                else
                {
                    Setup.EnableAutostart();
                    MessageBox.Show("Windows will start the copy in " + Setup.Folder +
                                        " at sign-in with administrator privileges.",
                                    App.Title);
                }
            }
            catch (Exception e)
            {
                MessageBox.Show("Could not change startup settings.\n\n" + Log.Describe(e),
                                App.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void TogglePreference()
        {
            try
            {
                Setup.SetPreferPhone(!Setup.PreferPhone);
            }
            catch (Exception e)
            {
                MessageBox.Show("Could not save the network preference.\n\n" + Log.Describe(e),
                                App.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void RemoveDriver()
        {
            if (MessageBox.Show(
                    "Remove the " + App.Title + " driver and the trust entries it added?\n\n" +
                        "This disconnects " + App.Title + ". When you reconnect, Windows can use the Apple driver " +
                        "if available.",
                    App.Title, MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            // Stay disabled after removal to avoid an immediate reinstall prompt.
            monitor.SetEnabled(false);
            Cursor.Current = Cursors.WaitCursor;
            try
            {
                if (!monitor.WaitForIdle())
                    throw new TimeoutException("The connection is still closing. Try again shortly.");
                string restore = monitor.Status.Item2; // Disable restored Apple's USB settings; a failure says so
                string report = Setup.RemoveDriver() + (restore.Length > 0 ? restore + "\n" : "");
                MessageBox.Show(report + "\nReconnect your iPhone. Tethering is now disabled in this app.",
                                App.Title);
            }
            catch (Exception e)
            {
                MessageBox.Show("Removal failed.\n\n" + Log.Describe(e), App.Title,
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor.Current = Cursors.Default;
            }
        }

        void OpenLog()
        {
            try
            {
                Log.Write("Log opened");
                if (!Log.Ready)
                    throw new IOException("The log folder is unavailable.");
                // Explorer hands the file to the desktop shell, which opens it without administrator rights.
                using (Process.Start(new ProcessStartInfo(
                           Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"),
                           "\"" + Log.Path + "\"") { UseShellExecute = false })) {}
            }
            catch (Exception e)
            {
                MessageBox.Show(e.Message, App.Title);
            }
        }

        internal void Quit()
        {
            if (closing)
                return;
            closing = true;
            monitor.Quit(); // First no new work, such as a driver installation, starts
            UsbMode.Close(); // Then at once: Windows may end the process while the worker stops
            try
            {
                tick.Stop();
                icon.Text = App.Title + " - closing";
            }
            catch (Exception e) // The interface may be gone after Application.Run failed
            {
                Log.Write("Closing: " + Log.Describe(e));
            }
            monitor.Join();
            try
            {
                icon.Visible = false;
                ExitThread();
            }
            catch (Exception e)
            {
                Log.Write("Closing: " + Log.Describe(e));
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Microsoft.Win32.SystemEvents.UserPreferenceChanged -= OnPreferenceChanged;
                icon.Dispose();
                tick.Dispose();
                ui.Dispose();
                foreach (var i in new[] { online, offline, warning })
                    if (i != null)
                        i.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
