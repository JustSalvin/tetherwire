using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

// Platform calls load DLLs from System32 only, never from the folder holding the executable (Downloads, for
// example), which the elevated process would otherwise try first. Wintun is loaded from its verified path
// before any call, and Windows reuses that module by name.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Reflection.AssemblyTitle("Tetherwire")]
[assembly: System.Reflection.AssemblyProduct("Tetherwire")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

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
                // Resolve native dependencies from System32 and load Wintun by verified absolute path.
                if (!SetDefaultDllDirectories(0x800))
                    throw new Win32Exception();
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
                    Tunnel.CheckLayout();
                    using (var tray = new Tray())
                        Application.Run(tray);
                }
            }
            catch (Exception e)
            {
                Log.Write("Startup failed: " + DeviceMonitor.Describe(e));
                MessageBox.Show(DeviceMonitor.Describe(e), Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    // Hidden top-level window for hardware notifications.
    sealed class DeviceWindow : Form
    {
        public event Action DevicesChanged;
        public event Action<bool> Sleeping;
        protected override void WndProc(ref Message message)
        {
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
        readonly ContextMenuStrip menu = new ContextMenuStrip();
        readonly ToolStripMenuItem status, detail, speed, toggle, driver, autostart;
        readonly int speedWidth; // Fits any speed, so the menu keeps its width when numbers replace "..."
        readonly System.Windows.Forms.Timer tick = new System.Windows.Forms.Timer();
        readonly DeviceWindow ui = new DeviceWindow();
        readonly DeviceMonitor monitor;
        readonly Icon online = Draw(Color.FromArgb(0, 150, 80)),
                      offline = Draw(Color.FromArgb(120, 120, 120)),
                      warning = Draw(Color.FromArgb(215, 120, 0));
        long lastRx, lastTx, lastTicks;
        string asked; // The request last shown in a balloon
        Session lastSession;
        volatile bool closing;

        public Tray()
        {
            IntPtr handle = ui.Handle; // Create the window before the worker can invoke UI callbacks.
            monitor = new DeviceMonitor(AskDriver, StateChanged);
            ui.DevicesChanged += monitor.DeviceChanged;
            ui.Sleeping += monitor.SetSleeping;
            status = new ToolStripMenuItem("Starting") { Enabled = false };
            status.Font = new Font(status.Font, FontStyle.Bold);
            detail = new ToolStripMenuItem("") { Enabled = false };
            speed = new ToolStripMenuItem("") { Enabled = false, Visible = false };
            toggle = new ToolStripMenuItem("Disable", null, delegate {
                monitor.SetEnabled(!monitor.Enabled);
                Refresh();
            });
            driver = new ToolStripMenuItem("Install iPhone driver...", null,
                                           delegate { monitor.RequestDriver(); });
            autostart = new ToolStripMenuItem("Start at sign-in", null, delegate { ToggleAutostart(); });
            var options = new ToolStripMenuItem("Options");
            options.DropDownItems.AddRange(new ToolStripItem[] {
                autostart, new ToolStripMenuItem("Open log", null, delegate { OpenLog(); }),
                new ToolStripSeparator(),
                new ToolStripMenuItem("Remove iPhone driver...", null, delegate { RemoveDriver(); })
            });
            menu.Items.AddRange(
                new ToolStripItem[] { status, detail, speed, new ToolStripSeparator(), toggle, driver,
                                      options, new ToolStripSeparator(),
                                      new ToolStripMenuItem("Exit", null, delegate { Quit(); }) });
            speed.Text = "Download 8888   Upload 8888 Mbit/s";
            speed.Visible = true;
            speedWidth = menu.GetPreferredSize(Size.Empty).Width;
            speed.Visible = false;
            options.DropDownOpening += delegate
            {
                autostart.Checked = Setup.AutostartEnabled();
            };
            menu.Opening += delegate
            {
                Refresh();
            };
            menu.Opened += delegate
            {
                tick.Enabled = monitor.Current != null;
            };
            menu.Closed += delegate
            {
                tick.Stop();
                lastSession = null;
            };
            icon.ContextMenuStrip = menu;
            icon.Icon = offline;
            icon.Text = App.Title;
            icon.Visible = true;
            icon.MouseClick += (s, e) =>
            {
                if (e.Button == MouseButtons.Left)
                {
                    var show =
                        typeof(NotifyIcon)
                            .GetMethod("ShowContextMenu", System.Reflection.BindingFlags.Instance |
                                                              System.Reflection.BindingFlags.NonPublic);
                    if (show != null)
                        show.Invoke(icon, null);
                }
            };
            tick.Interval = 1000;
            tick.Tick += delegate
            {
                Refresh();
            };
            Microsoft.Win32.SystemEvents.SessionEnding += OnSessionEnding;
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

        [DllImport("user32.dll")]
        static extern bool DestroyIcon(IntPtr handle);
        static Icon Draw(Color color)
        {
            using (var bmp = new Bitmap(32, 32))
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (var path = new GraphicsPath())
                {
                    var r = new Rectangle(8, 2, 16, 28);
                    int d = 6;
                    path.AddArc(r.X, r.Y, d, d, 180, 90);
                    path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
                    path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
                    path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
                    path.CloseFigure();
                    using (var b = new SolidBrush(color))
                        g.FillPath(b, path);
                }
                using (var w = new SolidBrush(Color.White))
                {
                    g.FillRectangle(w, 11, 6, 10, 18);
                    g.FillEllipse(w, 14, 25, 4, 4);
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

        static string Mbps(long bytes, double seconds)
        {
            double v = seconds > 0 ? bytes * 8 / seconds / 1e6 : 0;
            return v < 10 ? v.ToString("0.0") : v.ToString("0");
        }

        void Refresh()
        {
            if (closing)
                return;
            string s = monitor.State, d = monitor.Detail;
            status.Text = s;
            detail.Text = d;
            detail.Visible = d.Length > 0;
            toggle.Text = monitor.Enabled ? "Disable" : "Enable";
            driver.Visible = monitor.NeedsDriver;
            var session = monitor.Current;
            bool on = session != null;
            tick.Enabled = on && menu.Visible;
            if (on)
            {
                long rx = Volatile.Read(ref session.Received), tx = Volatile.Read(ref session.Sent),
                     now = Stopwatch.GetTimestamp();
                double secs = (now - lastTicks) / (double)Stopwatch.Frequency;
                if (session != lastSession || secs > 2.5)
                {
                    lastSession = session;
                    speed.Text = "Download ...   Upload ...";
                }
                else if (secs > 0)
                {
                    speed.Text = "Download " + Mbps(rx - lastRx, secs) + "   Upload " +
                                 Mbps(tx - lastTx, secs) + " Mbit/s";
                }
                lastRx = rx;
                lastTx = tx;
                lastTicks = now;
            }
            else
                lastSession = null;
            speed.Visible = on;
            var min = on ? new Size(speedWidth, 0) : Size.Empty;
            if (menu.MinimumSize != min)
                menu.MinimumSize = min;
            Icon next = on ? online : monitor.NeedsDriver || s.StartsWith("Retrying") ? warning : offline;
            if (icon.Icon != next)
                icon.Icon = next;
            string tip = App.Title + " - " + s;
            icon.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
            // Show each request once until the iPhone connects or goes away: retries pass through other states.
            if (on || s == "Waiting for iPhone")
                asked = null;
            else if (s != asked &&
                     (s == "Trust this computer" || s == "Unlock your iPhone" || s == DeviceMonitor.TurnOnHotspot))
            {
                icon.ShowBalloonTip(10000, s, d, ToolTipIcon.Info);
                asked = s;
            }
        }

        // Keep the driver prompt visible above other windows.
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

        // Ask on the UI thread and install on the worker.
        bool AskDriver(Target t)
        {
            bool yes = (bool)ui.Invoke(new Func<bool>(delegate {
                return OnTop(App.Title + " needs the libusbK driver on the network interface. This is a " +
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
            }));
            if (!yes)
            {
                Log.Write("User declined driver installation.");
                return false;
            }
            try
            {
                bool reboot = Setup.InstallDriver(IntPtr.Zero);
                ui.BeginInvoke(new Action(delegate {
                    MessageBox.Show(
                        reboot
                            ? "Driver installed. Restart Windows to finish."
                            : "Driver installed. Reconnect your iPhone if it does not connect automatically.",
                        App.Title);
                }));
                return true;
            }
            catch (Exception e)
            {
                string msg = DeviceMonitor.Describe(e);
                Log.Write("Driver installation failed: " + msg);
                ui.BeginInvoke(new Action(delegate {
                    MessageBox.Show("Driver installation failed.\n\n" + msg, App.Title, MessageBoxButtons.OK,
                                    MessageBoxIcon.Error);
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
                MessageBox.Show("Could not change startup settings.\n\n" + DeviceMonitor.Describe(e),
                                App.Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void RemoveDriver()
        {
            if (MessageBox.Show(
                    "Remove the " + App.Title + " driver and the trust entries added by this version?\n\n" +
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
                string report = Setup.RemoveDriver();
                MessageBox.Show(report + "\nReconnect your iPhone. Tethering is now disabled in this app.",
                                App.Title);
            }
            catch (Exception e)
            {
                MessageBox.Show("Removal failed.\n\n" + DeviceMonitor.Describe(e), App.Title,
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
                Process.Start(
                    new ProcessStartInfo("notepad.exe", "\"" + Log.Path + "\"") { UseShellExecute = false });
            }
            catch (Exception e)
            {
                MessageBox.Show(e.Message, App.Title);
            }
        }

        // Restored USB settings take effect on the next cable connection.
        static void RestoreApple()
        {
            try
            {
                UsbMode.Reset();
            }
            catch (Exception e)
            {
                Log.Write("Could not restore Apple settings: " + DeviceMonitor.Describe(e));
            }
        }

        static void OnSessionEnding(object sender, Microsoft.Win32.SessionEndingEventArgs e)
        {
            RestoreApple();
        }

        void Quit()
        {
            if (closing)
                return;
            closing = true;
            tick.Stop();
            icon.Text = App.Title + " - closing";
            monitor.Quit();
            icon.Visible = false;
            RestoreApple();
            ExitThread();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                Microsoft.Win32.SystemEvents.SessionEnding -= OnSessionEnding;
                icon.Dispose();
                menu.Dispose();
                tick.Dispose();
                ui.Dispose();
                online.Dispose();
                offline.Dispose();
                warning.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
