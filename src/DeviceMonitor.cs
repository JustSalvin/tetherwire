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
        readonly Func<bool> installDriver;
        readonly Action changed;
        volatile bool enabled = true, quit, watchDevices, sleeping, installing;
        volatile Session current;
        volatile Tuple<string, string> status = Tuple.Create("Starting", ""); // State and detail, read together
        volatile Target missingDriver; // The network interface while it does not use libusbK
        volatile string driverRequested; // The interface the user agreed to install the driver for
        bool modeTried, fresh; // fresh: Disable asked to restore USB settings and forget the connection state
        bool restarted; // Ensure changed the USB configuration and the outcome is not reported yet
        string replug, replugStatus; // The interface that needs a reconnection, after a trust request failed
        int errors; // Failures in a row, for the retry delay
        long missingSince; // Since when Windows is expected to add what awaited names
        string awaited; // "" for the network interface, or the interface whose driver is awaited
        int revision;
        long onlineSince;
        public bool Enabled { get { return enabled; } }

        string State { get { return status.Item1; } }

        public Tuple<string, string> Status { get { return status; } }

        public Session Current { get { return current; } }

        public Target MissingDriver { get { return missingDriver; } }

        // installDriver runs on the worker after RequestDriver and returns true once the driver is installed.
        public DeviceMonitor(Func<bool> installDriver, Action changed)
        {
            this.installDriver = installDriver;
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
                if (quit || enabled == on)
                    return;
                if (!on)
                    fresh = true; // Even if Enable follows before the worker sees Disable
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
            return !quit && idle.WaitOne(10000);
        }

        // The user agreed to install the driver for this interface: an answer about another iPhone, or given after
        // Disable, does not count.
        public void RequestDriver(Target t)
        {
            lock (sync)
            {
                var missing = missingDriver;
                if (!enabled || quit || missing == null || missing.Id != t.Id)
                    return;
                driverRequested = t.Id;
                wake.Set();
            }
        }

        // Exit: no new work starts after this, including a driver installation. Join then waits for the worker.
        public void Quit()
        {
            lock (sync)
            {
                quit = true;
                revision++;
                SessionStop.Stop = true;
                wake.Set();
            }
        }

        public void Join()
        {
            // An installation starts only under sync and not after Quit. Windows cannot cancel one.
            if (worker.Join(installing ? Timeout.Infinite : 10000))
            {
                wake.Dispose();
                idle.Dispose();
                paused.Dispose();
            }
        }

        // The connection state that a new iPhone, or Enable, starts without.
        void Forget()
        {
            modeTried = false;
            restarted = false;
            missingSince = 0;
            replug = null;
            driverRequested = null;
            errors = 0; // Quick retries again
        }

        // Windows adds the iPhone's interfaces and their drivers one by one, each with a device notification. True
        // once what is awaited (see awaited) has had a few seconds; waiting for something else starts afresh.
        bool Settled(string what)
        {
            if (missingSince == 0 || awaited != what)
            {
                missingSince = Stopwatch.GetTimestamp();
                awaited = what;
            }
            return Stopwatch.GetTimestamp() - missingSince >= 4 * Stopwatch.Frequency;
        }

        // Undo this app's USB settings: "" or a note for the user.
        static string RestoreUsb()
        {
            try
            {
                int n = UsbMode.Reset();
                if (n > 0)
                    Log.Write("Restored " + n + " USB settings");
                return "";
            }
            catch (Exception e)
            {
                Log.Write("USB restore failed: " + Log.Describe(e));
                return "Apple's USB settings could not be restored. Enable and disable again, or exit, to retry.";
            }
        }

        // States the tray reacts to.
        public const string Waiting = "Waiting for iPhone", Retrying = "Retrying in ",
                            TrustComputer = "Trust this computer", UnlockPhone = "Unlock your iPhone",
                            TurnOnHotspot = "Turn on Personal Hotspot", DriverRequired = "Driver required";
        const string Connected = "Connected", Enabling = "Enabling USB tethering", Connecting = "Connecting to iPhone",
                     Unavailable = "iPhone connected, hotspot unavailable",
                     UnavailableDetail = "Unlock your iPhone, turn on Personal Hotspot and reconnect the cable.";

        void Show(string s, string d)
        {
            d = Log.Line(d, 300); // Errors can quote what the device sent
            if (status.Item1 == s && status.Item2 == d)
                return;
            status = Tuple.Create(s, d);
            changed();
        }

        // Wait for the delay or a wake-up. After an error (backoff), device notifications end the wait only if the
        // interface that failed is gone, so that our own adapter's notifications cannot turn a recurring fault into
        // a quick loop. Commands always end it.
        void Wait(int seconds, bool backoff, string id, int rev)
        {
            long until = Stopwatch.GetTimestamp() + seconds * Stopwatch.Frequency;
            for (;;)
            {
                long left = (until - Stopwatch.GetTimestamp()) * 1000 / Stopwatch.Frequency;
                if (left <= 0 || !wake.WaitOne((int)left) || !backoff)
                    return;
                lock (sync)
                    if (quit || rev != revision || driverRequested != null)
                        return;
                if (id != null && !Devices.IsPresent(id))
                    return;
            }
        }

        void Loop()
        {
            // Undo USB settings left by a run that did not exit cleanly. They apply at the next cable
            // connection, and Ensure saves and changes them again if the iPhone still needs it.
            RestoreUsb();
            while (true)
            {
                int rev;
                bool active, on, reset;
                lock (sync)
                {
                    if (quit)
                        return;
                    rev = revision;
                    on = enabled;
                    active = on && !sleeping;
                    reset = fresh && (active || !on); // Disable, even if Enable followed; not consumed while asleep
                    if (reset)
                    {
                        fresh = false;
                        Forget();
                    }
                    if (active)
                        SessionStop.Stop = false;
                    else
                        wake.Reset();
                }
                if (!active && on)
                {
                    // Asleep: keep the USB settings and wait for the PC to wake up.
                    watchDevices = false;
                    missingDriver = null;
                    Show("Paused", "The connection resumes when the PC wakes up.");
                    paused.Set();
                    wake.WaitOne();
                    paused.Reset();
                    // The iPhone may come back without its network interface: allow a new attempt.
                    modeTried = false;
                    missingSince = 0;
                    continue;
                }
                if (!active)
                {
                    watchDevices = false;
                    missingDriver = null;
                    Show("Disabled", RestoreUsb());
                    lock (sync)
                    {
                        if (!enabled)
                            idle.Set();
                    }
                    wake.WaitOne();
                    continue;
                }
                if (reset)
                    RestoreUsb(); // Its note is for the Disabled state; the log has the failure
                int delay = 2;
                bool backoff = false; // After an error
                Target t = null;
                try
                {
                    watchDevices = true;
                    bool present;
                    t = Target.Find(out present);
                    if (t != null) // The interface is back: if it goes away again, look at the USB mode afresh
                    {
                        restarted = false;
                        modeTried = false;
                    }
                    if (t == null ? !present : t.Service.Length > 0) // Not waiting for an interface or driver
                        missingSince = 0;
                    if (t == null)
                    {
                        missingDriver = null;
                        driverRequested = null;
                        if (!present)
                        {
                            Forget(); // The next iPhone starts afresh
                            Show(Waiting,
                                 "Connect your iPhone by USB, unlock it and turn on Personal Hotspot.");
                            // WM_DEVICECHANGE wakes the worker. Poll occasionally in case a notification was
                            // missed.
                            delay = 30;
                        }
                        else if (!Settled(""))
                        {
                            // Before changing USB settings or telling the user to reconnect.
                            Show(Connecting, "Waiting for its USB network interface.");
                            delay = 1;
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
                                restarted = true;
                                missingSince = 0; // The interfaces after the restart get their own wait
                                delay = 4;
                                break;
                            case UsbMode.Result.Replug:
                                Show(ReconnectRequired.Reconnect,
                                     "USB networking is ready. Unplug the cable and reconnect it.");
                                break;
                            case UsbMode.Result.NoNetworkMode:
                                Show("USB tethering unavailable", "The iPhone did not offer a USB network " +
                                                                  "interface. See the log for details.");
                                break;
                            default:
                                Show(Unavailable, UnavailableDetail);
                                break;
                            }
                        }
                        else if (restarted) // Still missing after the restart and its wait
                        {
                            restarted = false;
                            Show(Unavailable, UnavailableDetail);
                        }
                        else
                            delay = 30;
                    }
                    else if (t.Service.Length == 0 && !Settled(t.Id))
                    {
                        // Before asking to install the driver.
                        Show(Connecting, "Waiting for the driver of its USB network interface.");
                        delay = 1;
                    }
                    else if (!t.IsLibusbK)
                    {
                        missingDriver = t;
                        bool install;
                        lock (sync) // Not after Disable, sleep or Exit, which Quit's wait relies on
                        {
                            install = driverRequested == t.Id && rev == revision && !quit;
                            if (install)
                            {
                                driverRequested = null;
                                installing = true;
                            }
                        }
                        if (install)
                        {
                            watchDevices = false;
                            Show("Installing driver", "");
                            try
                            {
                                delay = installDriver() ? 1 : 3;
                            }
                            finally
                            {
                                installing = false;
                            }
                        }
                        else
                        {
                            Show(DriverRequired, "The USB network interface uses " + t.DriverName +
                                                 ". Choose \"Install iPhone driver\".");
                            delay = 30;
                        }
                    }
                    else
                    {
                        missingDriver = null;
                        driverRequested = null; // Windows may have bound the driver itself
                        if (replug == t.Id)
                        {
                            Show(replugStatus, ReconnectRequired.Replug);
                            delay = 30;
                        }
                        else
                        {
                            // Creating the virtual adapter also triggers WM_DEVICECHANGE.
                            watchDevices = false;
                            Show(Connecting, "Opening a pairing session.");
                            string skipped;
                            try
                            {
                                skipped = Pairing.Unlock(t, Show);
                            }
                            catch (ReconnectRequired e)
                            {
                                replug = t.Id;
                                replugStatus = e.Status;
                                throw;
                            }
                            try
                            {
                                Session.Run(t, s => Show(s, ""),
                                            s =>
                                            {
                                                current = s;
                                                Volatile.Write(ref onlineSince, Stopwatch.GetTimestamp());
                                                Show(Connected, "");
                                            });
                            }
                            catch (Exception e)
                            {
                                // A missing pairing driver explains an iPhone that assigns no address, nothing else.
                                if (skipped == null || !(e is NoAddress))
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
                catch (OperationCanceledException) // Disable, sleep or Exit: the next iteration shows why
                {
                }
                catch (Exception e)
                {
                    // Keep watching during the delay: if the iPhone goes away, say so at once, and a replug after a
                    // declined trust request is noticed. Other notifications do not end the delay (see below).
                    watchDevices = true;
                    backoff = true;
                    // Outside the lock, which the UI thread takes: Windows can be slow to answer.
                    bool gone = t != null && !Devices.IsPresent(t.Id);
                    long online = current == null ? 0 : Stopwatch.GetTimestamp() - Volatile.Read(ref onlineSince);
                    string line = null; // Written after the lock, which the interface thread takes
                    lock (sync)
                    {
                        if (!quit && rev == revision)
                        {
                            if (gone) // No fault to slow down
                            {
                                errors = 0;
                                delay = 1;
                                Show(Waiting, "");
                                line = "iPhone disconnected";
                            }
                            else if (online > 10 * Stopwatch.Frequency)
                            {
                                // Unplugging the cable or sleeping ends a working session with a USB error, often
                                // before Windows removes the device: reconnect at once. If losses recur, the delay
                                // grows as after other errors; a long session starts afresh.
                                if (online > 120 * Stopwatch.Frequency)
                                    errors = 0;
                                delay = errors == 0 ? 1 : Math.Min(30, 2 << Math.Min(4, errors));
                                errors++;
                                Show("Connection lost", Log.Describe(e));
                                line = "Connection lost: " + Log.Describe(e);
                            }
                            else if (e is ReconnectRequired)
                            {
                                delay = 30;
                                Show(((ReconnectRequired)e).Status, ReconnectRequired.Replug);
                            }
                            else if (e is HotspotOff)
                            {
                                // The user is probably about to turn the hotspot on: retry often for a minute,
                                // then as rarely as after other errors, in case the iPhone is only charging.
                                if (errors++ == 0)
                                    line = e.Message;
                                delay = errors <= 12 ? 5 : 30;
                                Show(TurnOnHotspot, "On the iPhone, open Settings > Personal Hotspot and turn " +
                                                    "on Allow Others to Join.");
                            }
                            else
                            {
                                delay = Math.Min(30, 2 << Math.Min(4, errors++));
                                Show(Retrying + delay + " s", Log.Describe(e));
                                line = "Error: " + Log.Describe(e);
                            }
                        }
                    }
                    if (line != null)
                        Log.Write(line);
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
                Wait(delay, backoff, t == null ? null : t.Id, rev);
            }
        }
    }
}
