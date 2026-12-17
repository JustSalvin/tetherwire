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
        bool modeTried, fresh; // fresh: Disable asked to forget the connection state
        string denied; // The interface whose trust request the user declined
        int errors; // Failures in a row, for the retry delay
        long missingSince; // When the iPhone was first seen without its network interface
        int revision;
        long onlineSince;
        public bool Enabled { get { return enabled; } }

        string State { get { return status.Item1; } }

        public Tuple<string, string> Status { get { return status; } }

        public Session Current { get { return current; } }

        public Target MissingDriver { get { return missingDriver; } }

        // install runs on the worker after RequestDriver and returns true once the driver is installed.
        public DeviceMonitor(Func<bool> install, Action changed)
        {
            this.installDriver = install;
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

        public void Quit()
        {
            bool install;
            lock (sync)
            {
                quit = true;
                revision++;
                SessionStop.Stop = true;
                wake.Set();
                install = installing; // Starts only under this lock, and not after quit
            }
            if (worker.Join(install ? Timeout.Infinite : 10000)) // Windows cannot cancel a driver installation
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
            missingSince = 0;
            denied = null;
            driverRequested = null;
            errors = 0; // Quick retries again
        }

        // States the tray reacts to.
        public const string Waiting = "Waiting for iPhone", Connected = "Connected", Retrying = "Retrying in ",
                            TrustComputer = "Trust this computer", Unlock = "Unlock your iPhone",
                            TurnOnHotspot = "Turn on Personal Hotspot", DriverRequired = "Driver required";
        const string Enabling = "Enabling USB tethering", Declined = "Trust request declined",
                     Unavailable = "iPhone connected, hotspot unavailable",
                     UnavailableDetail = "Unlock your iPhone, turn on Personal Hotspot and reconnect the cable.";
        internal const string Replug = "Disconnect and reconnect your iPhone to try again.";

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
                    if (fresh)
                    {
                        fresh = false;
                        Forget();
                    }
                    if (active)
                        SessionStop.Stop = false;
                    else
                        wake.Reset();
                }
                if (!active && enabled)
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
                    string note = "";
                    try
                    {
                        UsbMode.Reset();
                    }
                    catch (Exception e)
                    {
                        Log.Write("USB restore failed: " + Log.Describe(e));
                        note = "Apple's USB settings could not be restored. Enable and disable again, or exit, " +
                               "to retry.";
                    }
                    Show("Disabled", note);
                    lock (sync)
                    {
                        if (!enabled)
                            idle.Set();
                    }
                    wake.WaitOne();
                    continue;
                }
                int delay = 2;
                bool backoff = false; // After an error
                Target t = null;
                try
                {
                    watchDevices = true;
                    bool present;
                    t = Target.Find(out present);
                    if (t != null || !present)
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
                        else if (missingSince == 0 || Stopwatch.GetTimestamp() - missingSince < 4 * Stopwatch.Frequency)
                        {
                            // Windows adds the iPhone's interfaces one by one, each with a device notification:
                            // give the network interface a few seconds before changing USB settings or telling
                            // the user to reconnect.
                            if (missingSince == 0)
                                missingSince = Stopwatch.GetTimestamp();
                            Show("Connecting to iPhone", "Waiting for its USB network interface.");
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
                                Show(Unavailable, UnavailableDetail);
                                break;
                            }
                        }
                        else if (State == Enabling)
                        {
                            Show(Unavailable, UnavailableDetail);
                        }
                        else
                            delay = 30;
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
                        if (denied == t.Id)
                        {
                            Show(Declined, Replug);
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
                                denied = t.Id;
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
                catch (OperationCanceledException)
                {
                }
                catch (Exception e)
                {
                    // Keep watching during the delay: if the iPhone goes away, say so at once, and a replug after a
                    // declined trust request is noticed. Other notifications do not end the delay (see below).
                    watchDevices = true;
                    backoff = true;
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
                            else if (t != null && !Devices.IsPresent(t.Id)) // Gone: no fault to slow down
                            {
                                delay = 1;
                                Show(Waiting, "");
                                Log.Write("iPhone disconnected");
                            }
                            else if (e is PairingDenied)
                            {
                                delay = 30;
                                Show(Declined, Replug);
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
                Wait(delay, backoff, t == null ? null : t.Id, rev);
            }
        }
    }
}
