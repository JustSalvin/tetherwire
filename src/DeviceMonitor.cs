using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace Tetherwire
{
    // One worker owns the device from detection through disconnect and retry.
    sealed class DeviceMonitor
    {
        readonly AutoResetEvent wake = new AutoResetEvent(false);
        readonly ManualResetEvent idle = new ManualResetEvent(false), paused = new ManualResetEvent(false);
        readonly object sync = new object();
        readonly Thread worker;
        readonly Func<Target, bool> askDriver;
        readonly Action changed;
        volatile bool enabled = true, quit, driverRequested, watchDevices, sleeping;
        volatile Session current;
        volatile Tuple<string, string> status = Tuple.Create("Starting", ""); // State and detail, read together
        volatile bool needsDriver;
        bool modeTried, denied, settled;
        int revision;
        long onlineSince;
        public bool Enabled { get { return enabled; } }

        public string State { get { return status.Item1; } }

        public string Detail { get { return status.Item2; } }
        public Tuple<string, string> Status { get { return status; } }

        public Session Current { get { return current; } }

        public bool NeedsDriver { get { return needsDriver; } }

        // The driver prompt returns true after a successful installation.
        public DeviceMonitor(Func<Target, bool> askDriver, Action changed)
        {
            this.askDriver = askDriver;
            this.changed = changed;
            worker = new Thread(Loop);
            worker.IsBackground = true;
            worker.Name = "iPhone monitor";
        }

        public void Start()
        {
            worker.Start();
        }

        public void DeviceChanged()
        {
            if (enabled && !quit && watchDevices)
                wake.Set();
        }

        public void SetEnabled(bool on)
        {
            lock (sync)
            {
                if (enabled == on)
                    return;
                if (on)
                {
                    idle.Reset();
                    sleeping = false; // A way out if Windows never sent the resume notice
                }
                enabled = on;
                revision++;
                SessionStop.Stop = true;
                wake.Set();
            }
        }

        // End the session before the PC sleeps and start a fresh one when it wakes up. Windows allows about
        // two seconds for the suspend notification, so wait briefly for the session to close.
        public void SetSleeping(bool on)
        {
            lock (sync)
            {
                if (quit || sleeping == on)
                    return;
                sleeping = on;
                revision++;
                if (on)
                    SessionStop.Stop = true;
                wake.Set();
                if (!enabled)
                    return; // Nothing to close
            }
            if (on)
                paused.WaitOne(1500);
        }

        public bool WaitForIdle()
        {
            return idle.WaitOne(10000);
        }

        public void RequestDriver()
        {
            driverRequested = true;
            wake.Set();
        }

        public void Quit()
        {
            lock (sync)
            {
                quit = true;
                revision++;
                SessionStop.Stop = true;
                wake.Set();
            }
            if (worker.Join(10000))
            {
                wake.Dispose();
                idle.Dispose();
                paused.Dispose();
            }
        }

        // States the tray reacts to.
        public const string Waiting = "Waiting for iPhone", Connected = "Connected", Retrying = "Retrying in ",
                            TrustComputer = "Trust this computer", Unlock = "Unlock your iPhone",
                            TurnOnHotspot = "Turn on Personal Hotspot";
        const string Enabling = "Enabling USB tethering";

        void Show(string s, string d)
        {
            if (status.Item1 == s && status.Item2 == d)
                return;
            status = Tuple.Create(s, d);
            changed();
        }

        void Loop()
        {
            // Undo USB settings left by a run that did not exit cleanly. They apply at the next cable
            // connection, and Ensure saves and changes them again if the iPhone still needs it.
            try
            {
                int n = UsbMode.Reset();
                if (n > 0)
                    Log.Write("Restored " + n + " USB settings left by a previous run");
            }
            catch (Exception e)
            {
                Log.Write("USB restore failed: " + Log.Describe(e));
            }
            int errors = 0;
            bool asked = false;
            while (true)
            {
                int rev;
                bool active;
                lock (sync)
                {
                    if (quit)
                        return;
                    rev = revision;
                    active = enabled && !sleeping;
                    if (active)
                        SessionStop.Stop = false;
                    else
                        wake.Reset();
                }
                if (!active && enabled)
                {
                    // Asleep: keep the USB settings and wait for the PC to wake up.
                    watchDevices = false;
                    needsDriver = false;
                    Show("Paused", "The connection resumes when the PC wakes up.");
                    paused.Set();
                    wake.WaitOne();
                    paused.Reset();
                    // The iPhone may come back without its network interface: allow a new attempt.
                    modeTried = false;
                    continue;
                }
                if (!active)
                {
                    watchDevices = false;
                    needsDriver = false;
                    modeTried = false;
                    driverRequested = false;
                    try
                    {
                        UsbMode.Reset();
                    }
                    catch (Exception e)
                    {
                        Log.Write("USB restore failed: " + Log.Describe(e));
                    }
                    Show("Disabled", "");
                    lock (sync)
                    {
                        if (!enabled)
                            idle.Set();
                    }
                    wake.WaitOne();
                    continue;
                }
                int delay = 2;
                Target t = null;
                try
                {
                    watchDevices = true;
                    bool present;
                    t = Target.Find(out present);
                    if (t != null || !present)
                        settled = false;
                    if (t == null)
                    {
                        needsDriver = false;
                        asked = false;
                        if (!present)
                        {
                            modeTried = false;
                            denied = false;
                            errors = 0; // The next iPhone starts with quick retries.
                            Show(Waiting,
                                 "Connect your iPhone by USB, unlock it and turn on Personal Hotspot.");
                            // WM_DEVICECHANGE wakes the worker. Poll occasionally in case a notification was
                            // missed.
                            delay = 30;
                        }
                        else if (!settled)
                        {
                            // Windows adds the iPhone's interfaces one by one: give the network interface a few
                            // seconds before changing USB settings or telling the user to reconnect.
                            settled = true;
                            Show("Connecting to iPhone", "Waiting for its USB network interface.");
                            delay = 3;
                        }
                        else if (!modeTried)
                        {
                            watchDevices = false;
                            // Windows selected a configuration without USB networking.
                            modeTried = true;
                            Show(Enabling, "Checking USB configurations.");
                            UsbMode.Result mode;
                            try
                            {
                                mode = UsbMode.Ensure();
                            }
                            catch
                            {
                                modeTried = false;
                                throw;
                            }
                            switch (mode)
                            {
                            case UsbMode.Result.NoPhone:
                                modeTried = false; // Unplugged meanwhile: look again.
                                delay = 1;
                                break;
                            case UsbMode.Result.Applied:
                                Show(Enabling,
                                     "The USB connection is restarting. Wait a few seconds.");
                                delay = 4;
                                break;
                            case UsbMode.Result.Replug:
                                Show("Reconnect your iPhone",
                                     "USB networking is ready. Unplug the cable and reconnect it.");
                                break;
                            case UsbMode.Result.NoNetworkMode:
                                Show("USB tethering unavailable", "The iPhone did not offer a USB network " +
                                                                  "interface. See the log for details.");
                                break;
                            default:
                                Show("iPhone connected, hotspot unavailable",
                                     "Unlock your iPhone, turn on Personal Hotspot and reconnect the cable.");
                                break;
                            }
                        }
                        else if (State == Enabling)
                        {
                            Show("iPhone connected, hotspot unavailable",
                                 "Unlock your iPhone, turn on Personal Hotspot and reconnect the cable.");
                        }
                        else
                            delay = 30;
                    }
                    else if (!t.IsLibusbK)
                    {
                        needsDriver = true;
                        Show("Driver required", "The USB network interface uses " + t.DriverName +
                                                    ". Choose \"Install iPhone driver\".");
                        if (!asked || driverRequested)
                        {
                            watchDevices = false;
                            asked = true;
                            driverRequested = false;
                            Show("Installing driver", "Follow the prompts to continue.");
                            delay = askDriver(t) ? 1 : 3;
                        }
                        else
                            delay = 30;
                    }
                    else
                    {
                        needsDriver = false;
                        if (denied)
                        {
                            Show("Trust request declined",
                                 "Disconnect and reconnect your iPhone to try again.");
                            delay = 30;
                        }
                        else
                        {
                            // Creating the virtual adapter also triggers WM_DEVICECHANGE.
                            watchDevices = false;
                            Show("Connecting to iPhone", "Opening a pairing session.");
                            string skipped;
                            try
                            {
                                skipped = Pairing.Unlock(t, Show);
                            }
                            catch (PairingDenied)
                            {
                                denied = true;
                                throw;
                            }
                            string stage = null;
                            try
                            {
                                Session.Run(t, s =>
                                            {
                                                stage = s;
                                                Show(s, "");
                                            },
                                            s =>
                                            {
                                                current = s;
                                                Volatile.Write(ref onlineSince, Stopwatch.GetTimestamp());
                                                Show(Connected, "");
                                            });
                            }
                            catch (Exception e)
                            {
                                // A missing pairing driver explains a failure to get an address, nothing later.
                                if (current != null || skipped == null || stage != Session.Requesting ||
                                    e is OperationCanceledException)
                                    throw;
                                throw new IOException("This PC could not pair with the iPhone (" + skipped + "). " +
                                                      "Windows Update needs to install the Apple driver. Keep this " +
                                                      "PC online with the iPhone connected for a few minutes, then " +
                                                      "reconnect the cable. (" + Log.Describe(e) + ")", e);
                            }
                            errors = 0;
                            delay = 1;
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (Exception e)
                {
                    watchDevices = false;
                    lock (sync)
                    {
                        if (!quit && rev == revision)
                        {
                            // Unplugging the cable or sleeping ends a working session with a USB error, often
                            // before Windows removes the device: reconnect at once. A session that fails soon
                            // after connecting gets the growing delay, so a recurring fault cannot loop quickly.
                            bool online = current != null, lasted = online &&
                                Stopwatch.GetTimestamp() - Volatile.Read(ref onlineSince) > 10 * Stopwatch.Frequency;
                            if (lasted)
                            {
                                errors = 0;
                                delay = 1;
                                Show("Connection lost", Log.Describe(e));
                                Log.Write("Connection lost: " + Log.Describe(e));
                            }
                            else if (!online && t != null && !Devices.IsPresent(t.Id))
                            {
                                delay = 1;
                                Show(Waiting, "");
                                Log.Write("iPhone disconnected");
                            }
                            else if (e is HotspotOff)
                            {
                                // The user is probably about to turn the hotspot on: retry often for a minute,
                                // then as rarely as after other errors, in case the iPhone is only charging.
                                if (errors++ == 0)
                                    Log.Write(e.Message);
                                delay = errors <= 12 ? 5 : 30;
                                Show(TurnOnHotspot, "On the iPhone, open Settings > Personal Hotspot and turn " +
                                                    "on Allow Others to Join.");
                            }
                            else
                            {
                                delay = Math.Min(30, 2 << Math.Min(4, errors++));
                                Show(Retrying + delay + " s", Log.Describe(e));
                                Log.Write("Error: " + Log.Describe(e));
                            }
                        }
                    }
                }
                finally
                {
                    if (current != null)
                    {
                        current = null;
                        if (enabled && !quit && State == Connected)
                            Show(Waiting, "");
                        else
                            changed();
                    }
                }
                if (quit)
                    return;
                wake.WaitOne(delay * 1000);
            }
        }
    }
}
