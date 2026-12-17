using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Tetherwire
{
    // Select the zero-based USB configuration containing Apple's network interface.
    static class UsbMode
    {
        const string ValueName = "OriginalConfigurationValue";
        static readonly string[] AppleLower = { "AppleLowerFilter" }, AppleUpper = { "AppleKmdfFilter", "WUDFRd" };
        const string SavedLowerFilters = App.Title + "LowerFilters",
                     SavedUpperFilters = App.Title + "UpperFilters", SavedValue = App.Title + "ConfigurationValue";
        static readonly Guid HubInterface = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_DevNode_Registry_PropertyW(uint dn, uint property, out uint type,
                                                            out uint value, ref uint len, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
                                                 uint mode, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inSize,
                                           byte[] output, int outSize, out int returned, IntPtr ov);

        [StructLayout(LayoutKind.Sequential)]
        struct DevInfoData
        {
            public uint Size;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct PropChange
        {
            public uint HeaderSize, Function, StateChange, Scope, Profile;
        }

        [DllImport("setupapi.dll", SetLastError = true)]
        static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr guid, IntPtr owner);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool SetupDiOpenDeviceInfoW(IntPtr set, string id, IntPtr owner, uint flags,
                                                  ref DevInfoData data);
        [DllImport("setupapi.dll", SetLastError = true)]
        static extern bool SetupDiSetClassInstallParamsW(IntPtr set, ref DevInfoData data, ref PropChange p,
                                                         int size);
        [DllImport("setupapi.dll", SetLastError = true)]
        static extern bool SetupDiCallClassInstaller(uint function, IntPtr set, ref DevInfoData data);
        [DllImport("setupapi.dll", SetLastError = true)]
        static extern bool SetupDiGetDeviceInstallParamsW(IntPtr set, ref DevInfoData data, byte[] p);
        [DllImport("setupapi.dll", SetLastError = true)]
        static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        internal const int InstallParamsSize = 584; // SP_DEVINSTALL_PARAMS_W on x64

        public enum Result
        {
            NoPhone,
            AlreadySet,
            Applied,
            Replug,
            NoNetworkMode
        }

        // Backups, the changes they protect and the restarts that apply them happen under this lock, and Reset
        // takes it too. After the final restore (Exit or the end of the Windows session) no change starts, so it
        // cannot fall between a backup and its change.
        static readonly object Gate = new object();
        static bool closed;

        static void CheckOpen()
        {
            if (closed)
                throw new IOException("USB changes are off until " + App.Title + " restarts.");
        }

        static void Cr(int cr, string op)
        {
            if (cr != 0)
                throw new IOException(op + ": configuration manager error " + cr + ".");
        }

        // Read a descriptor through the parent hub.
        static byte[] Descriptor(SafeFileHandle hub, uint port, int type, int index, int length)
        {
            var buf = new byte[12 + length];
            BitConverter.GetBytes(port).CopyTo(buf, 0);
            buf[4] = 0x80;
            buf[5] = 6; // GET_DESCRIPTOR
            buf[6] = (byte)index;
            buf[7] = (byte)type; // wValue
            buf[10] = (byte)length;
            buf[11] = (byte)(length >> 8);
            int got;
            if (!DeviceIoControl(hub, 0x220410, buf, buf.Length, buf, buf.Length, out got, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Reading USB descriptor");
            if (got < 12)
                throw new IOException("Empty USB descriptor.");
            var data = new byte[got - 12];
            Array.Copy(buf, 12, data, 0, data.Length);
            return data;
        }

        // Return the configuration index, or -1 if networking is unavailable.
        static int FindNetworkConfiguration(string parent)
        {
            uint dn;
            Cr(Devices.CM_Locate_DevNodeW(out dn, parent, 0), "Locating iPhone");
            uint type, port, len = 4;
            Cr(CM_Get_DevNode_Registry_PropertyW(dn, 0x1D /* CM_DRP_ADDRESS */, out type, out port, ref len,
                                                 0),
               "Reading USB port");
            string hubId = Devices.Parent(parent);
            string[] hubs = hubId == null ? new string[0] : Devices.Interfaces(HubInterface, hubId);
            if (hubs.Length == 0)
                throw new IOException("Cannot access the iPhone USB hub.");
            string path = hubs[0];
            using (var hub = CreateFileW(path, 0x40000000, 2, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (hub.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Opening USB hub");
                byte[] device = Descriptor(hub, port, 1, 0, 18);
                if (device.Length < 18 || device[1] != 1)
                    throw new IOException("Invalid device descriptor.");
                int count = device[17];
                Log.Write("iPhone on port " + port + ": " + count + " configurations");
                for (int i = 0; i < count; i++)
                {
                    byte[] head = Descriptor(hub, port, 2, i, 9);
                    if (head.Length < 9 || head[1] != 2)
                        continue;
                    int total = head[2] | head[3] << 8;
                    if (total < 9)
                        continue;
                    byte[] c = Descriptor(hub, port, 2, i, Math.Min(total, 4096));
                    if (c.Length < 9)
                        continue;
                    int value = c[5];
                    bool net = false;
                    var summary = new System.Text.StringBuilder();
                    for (int p = 0; p + 2 <= c.Length && c[p] >= 2; p += c[p])
                    {
                        if (c[p + 1] == 4 && c[p] >= 9 && p + 9 <= c.Length)
                        {
                            summary.Append(" if" + c[p + 2] + "." + c[p + 3] + "=" + c[p + 5] + "/" +
                                           c[p + 6] + "/" + c[p + 7]);
                            // Only the interface and setting a session can open (see Usb).
                            if (c[p + 5] == 255 && c[p + 6] == 253 && c[p + 7] == 1)
                            {
                                if (c[p + 2] == 2 && c[p + 3] == 1)
                                    net = true;
                                else if (c[p + 2] != 2)
                                    Log.Write("Unexpected network interface " + c[p + 2] +
                                              ". Expected interface 2.");
                            }
                        }
                    }
                    Log.Write("  configuration " + value + " (index " + i + "):" + summary);
                    if (net)
                        return i;
                }
            }
            return -1;
        }

        // Restart the device using a property change. Logs why it failed or was deferred.
        static bool Restart(string id)
        {
            IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            if (set != new IntPtr(-1))
            {
                try
                {
                    var d = new DevInfoData { Size = (uint)Marshal.SizeOf(typeof(DevInfoData)) };
                    // DIF_PROPERTYCHANGE, DICS_PROPCHANGE, DICS_FLAG_CONFIGSPECIFIC
                    var p = new PropChange { HeaderSize = 8, Function = 0x12, StateChange = 3, Scope = 2,
                                             Profile = 0 };
                    if (SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref d) &&
                        SetupDiSetClassInstallParamsW(set, ref d, ref p, Marshal.SizeOf(typeof(PropChange))) &&
                        SetupDiCallClassInstaller(0x12, set, ref d))
                    {
                        // Windows accepts the change but defers it when a program holds the device open.
                        var install = new byte[InstallParamsSize];
                        BitConverter.GetBytes(InstallParamsSize).CopyTo(install, 0);
                        if (!SetupDiGetDeviceInstallParamsW(set, ref d, install))
                        {
                            // Not known to have restarted: the caller asks for a reconnection.
                            Log.Error("Reading the restart state of " + Devices.Kind(id), Marshal.GetLastWin32Error());
                            return false;
                        }
                        int flags = BitConverter.ToInt32(install, 4);
                        if ((flags & 0x180) == 0) // DI_NEEDRESTART, DI_NEEDREBOOT
                            return true;
                        Log.Write("Restarting " + Devices.Kind(id) + ": Windows applies the change at the next " +
                                  ((flags & 0x100) != 0 ? "restart" : "connection"));
                        return false;
                    }
                    err = Marshal.GetLastWin32Error(); // Before the cleanup changes it
                }
                finally
                {
                    SetupDiDestroyDeviceInfoList(set);
                }
            }
            Log.Error("Restarting " + Devices.Kind(id), err);
            return false;
        }

        public static Result Ensure()
        {
            string parent = Array.Find(Devices.Present(),
                                       id => id.StartsWith(Devices.PhonePrefix, StringComparison.OrdinalIgnoreCase));
            if (parent == null)
                return Result.NoPhone;
            CheckOpen();
            string key = Devices.EnumKey + parent + @"\Device Parameters";
            int index = FindNetworkConfiguration(parent);
            if (index < 0)
            {
                Log.Write("No USB configuration includes a network interface.");
                return Result.NoNetworkMode;
            }
            // The restart stays under the lock: a final restore must not run between the change and the restart.
            lock (Gate)
            {
                bool changed;
                CheckOpen();
                if (SessionStop.Stop)
                    throw new OperationCanceledException(); // Disabled while the descriptors were read
                changed = SuspendFilters(parent, "LowerFilters", SavedLowerFilters, AppleLower);
                using (var k = Registry.LocalMachine.CreateSubKey(key))
                {
                    object old = k.GetValue(ValueName);
                    if (!(old is int && (int)old == index))
                    {
                        // An empty string records an absent value.
                        if (k.GetValue(SavedValue) == null)
                        {
                            if (old == null)
                                k.SetValue(SavedValue, "", RegistryValueKind.String);
                            else if (old is int)
                                k.SetValue(SavedValue, old, RegistryValueKind.DWord);
                            else
                                throw new IOException("Unexpected USB configuration type.");
                        }
                        k.SetValue(ValueName, index, RegistryValueKind.DWord);
                        changed = true;
                    }
                }
                if (!changed)
                {
                    Log.Write("Configuration at index " + index + " already selected.");
                    return Result.AlreadySet;
                }
                Log.Write("Selected USB configuration at index " + index);
                if (Restart(parent))
                {
                    Log.Write("Restarted iPhone USB device");
                    return Result.Applied;
                }
                return Result.Replug;
            }
        }

        static bool Same(string a, string b)
        {
            return String.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // Suspend Apple's filters on the pairing interface and restart it under WinUSB. False if nothing changed.
        internal static bool SuspendPairingFilters(string id)
        {
            lock (Gate) // A final restore must not run between the change and the restart.
            {
                CheckOpen();
                if (SessionStop.Stop)
                    throw new OperationCanceledException();
                if (!SuspendFilters(id, "UpperFilters", SavedUpperFilters, AppleUpper))
                    return false;
                // Until restarted, the interface still runs Apple's filters, and the next attempt finds them
                // already removed: wait for the reconnection.
                if (!Restart(id))
                    throw new ReconnectRequired(ReconnectRequired.Reconnect);
                Log.Write("Restarted pairing interface");
                return true;
            }
        }

        // After this app suspended Apple's filters, the service cannot see the iPhone until they are restored
        // and the device restarts.
        internal static bool PairingFiltersSuspended(string id)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(Devices.EnumKey + id + @"\Device Parameters"))
                return k != null && k.GetValue(SavedUpperFilters) != null;
        }

        // If the device's filter list includes remove[0], save the list in Device Parameters under saved and
        // take out every filter in remove. Reset restores the saved list. False if nothing changed. Callers hold Gate
        // until the device restarts.
        static bool SuspendFilters(string id, string list, string saved, string[] remove)
        {
            using (var dev = Registry.LocalMachine.OpenSubKey(Devices.EnumKey + id, true))
            {
                if (dev == null)
                    return false;
                var filters = dev.GetValue(list) as string[];
                if (filters == null || !Array.Exists(filters, f => Same(f, remove[0])))
                    return false;
                var rest = Array.FindAll(filters, f => !Array.Exists(remove, r => Same(f, r)));
                using (var p = dev.CreateSubKey("Device Parameters"))
                {
                    // An earlier backup holds the original list (Windows may have restored only part of it);
                    // add what was installed since.
                    var earlier = p.GetValue(saved) as string[];
                    bool backup = earlier == null;
                    p.SetValue(saved, backup ? filters : Merge(earlier, filters, remove),
                               RegistryValueKind.MultiString);
                    try
                    {
                        if (rest.Length == 0)
                            dev.DeleteValue(list);
                        else
                            dev.SetValue(list, rest, RegistryValueKind.MultiString);
                    }
                    catch
                    {
                        // The filters are unchanged: a backup left behind would mark them as suspended.
                        if (backup)
                            p.DeleteValue(saved, false);
                        throw;
                    }
                }
                Log.Write("Suspended filter " + remove[0] + " on " + Devices.Kind(id));
                return true;
            }
        }

        // The current list, with each filter this app removed put back after its nearest original predecessor still
        // there. The current list decides the others, so a filter that another installer added, removed or moved
        // meanwhile stays as it is.
        internal static string[] Merge(string[] original, string[] current, string[] removed)
        {
            var result = new List<string>(current);
            int at = 0; // After the last original filter seen
            foreach (string filter in original)
            {
                int found = result.FindIndex(f => Same(f, filter));
                if (found >= 0)
                    at = found + 1;
                else if (Array.Exists(removed, f => Same(f, filter)))
                    result.Insert(at++, filter);
            }
            return result.ToArray();
        }

        // The last restore, at Exit, sign-out or a crash: no USB change starts afterwards, even if the worker
        // is still running. Restored settings take effect on the next cable connection.
        internal static void Close()
        {
            try
            {
                Reset(true);
            }
            catch (Exception e)
            {
                Log.Write("Could not restore Apple settings: " + Log.Describe(e));
            }
        }

        // Restore each saved setting on its own: a failure keeps that backup for the next attempt and does not
        // stop the others. Throws after trying them all. With final (Exit, sign-out) no change starts afterwards.
        public static int Reset(bool final = false)
        {
            lock (Gate)
            {
                if (final)
                    closed = true;
                var failures = new List<Exception>();
                const string device = Devices.EnumKey + Devices.PhoneId;
                RegistryKey hive = Registry.LocalMachine;
                int n = Restore(hive, device, RestoreConfiguration, failures) +
                        Restore(hive, device, Saved("LowerFilters", SavedLowerFilters, AppleLower), failures) +
                        Restore(hive, Devices.EnumKey + Devices.PairingId, Saved("UpperFilters", SavedUpperFilters, AppleUpper),
                                failures);
                if (failures.Count > 0)
                    throw new IOException("Could not restore " + failures.Count + " iPhone USB settings: " +
                                          failures[0].Message, failures[0]);
                return n;
            }
        }

        // Run restore on the Device Parameters of every instance of a device.
        internal static int Restore(RegistryKey hive, string path, Func<RegistryKey, RegistryKey, int> restore,
                                    List<Exception> failures)
        {
            int n = 0;
            try
            {
                using (var root = hive.OpenSubKey(path, true))
                {
                    if (root == null)
                        return 0;
                    foreach (string instance in root.GetSubKeyNames())
                    {
                        try
                        {
                            using (var dev = root.OpenSubKey(instance, true))
                            using (var k = dev == null ? null : dev.OpenSubKey("Device Parameters", true))
                                if (k != null)
                                    n += restore(dev, k);
                        }
                        catch (Exception e)
                        {
                            failures.Add(e);
                        }
                    }
                }
            }
            catch (Exception e)
            {
                failures.Add(e);
            }
            return n;
        }

        static int RestoreConfiguration(RegistryKey dev, RegistryKey parameters)
        {
            object saved = parameters.GetValue(SavedValue);
            if (saved is int)
                parameters.SetValue(ValueName, (int)saved, RegistryValueKind.DWord);
            else if (String.Equals(saved as string, "", StringComparison.Ordinal))
                parameters.DeleteValue(ValueName, false);
            else
                return 0;
            parameters.DeleteValue(SavedValue);
            return 1;
        }

        // Restore a filter list that SuspendFilters saved under saved.
        static Func<RegistryKey, RegistryKey, int> Saved(string list, string saved, string[] removed)
        {
            return (dev, parameters) =>
            {
                var original = parameters.GetValue(saved) as string[];
                if (original == null)
                    return 0;
                // A filter whose driver was uninstalled meanwhile would stop the device from starting.
                var installed = Array.FindAll(removed, f =>
                {
                    using (var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" +
                                                                          f))
                        return service != null;
                });
                string[] merged = Merge(original, dev.GetValue(list) as string[] ?? new string[0], installed);
                if (merged.Length > 0)
                    dev.SetValue(list, merged, RegistryValueKind.MultiString);
                else
                    dev.DeleteValue(list, false); // As before the suspension, when the list was absent
                parameters.DeleteValue(saved);
                return 1;
            };
        }
    }
}
