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
        const string ParentPrefix = @"USB\VID_05AC&PID_12A8\";
        const string ValueName = "OriginalConfigurationValue";
        // The saved values keep the name from before the rename, so settings saved by an earlier version stay
        // restorable.
        const string AppleFilter = "AppleLowerFilter", SavedFilters = App.OldName + "LowerFilters",
                     SavedValue = App.OldName + "ConfigurationValue";
        static readonly Guid HubInterface = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Locate_DevNodeW(out uint dn, string id, uint flags);
        // The iPhone's USB serial number: the last part of the instance ID of the interface's parent.
        internal static string SerialOf(string interfaceId)
        {
            uint node, parent;
            var buffer = new char[512];
            if (CM_Locate_DevNodeW(out node, interfaceId, 0) != 0 || CM_Get_Parent(out parent, node, 0) != 0 ||
                CM_Get_Device_IDW(parent, buffer, buffer.Length, 0) != 0)
                return null;
            string id = new string(buffer).Split('\0')[0];
            if (!id.StartsWith(ParentPrefix, StringComparison.OrdinalIgnoreCase) || id.Length == ParentPrefix.Length)
                return null;
            return id.Substring(ParentPrefix.Length);
        }

        internal static bool IsPresent(string id)
        {
            uint node;
            return CM_Locate_DevNodeW(out node, id, 0) == 0;
        }

        [DllImport("cfgmgr32.dll")]
        static extern int CM_Get_Parent(out uint parent, uint dn, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_IDW(uint dn, [Out] char[] buffer, int len, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_DevNode_Registry_PropertyW(uint dn, uint property, out uint type,
                                                            out uint value, ref uint len, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_List_SizeW(out int count, ref Guid g, string id,
                                                             uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_ListW(ref Guid g, string id, [Out] char[] list, int n,
                                                        uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_List_SizeW(out int count, string filter, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_ListW(string filter, [Out] char[] list, int count, uint flags);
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
        static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

        public enum Result
        {
            NoPhone,
            AlreadySet,
            Applied,
            Replug,
            NoNetworkMode
        }

        static string Parent()
        {
            int n;
            if (CM_Get_Device_ID_List_SizeW(out n, "USB", 0x101) != 0 || n < 1)
                return null;
            var buf = new char[n];
            if (CM_Get_Device_ID_ListW("USB", buf, n, 0x101) != 0)
                return null;
            foreach (string id in new string(buf).Split(new[] { '\0' }))
                if (id.StartsWith(ParentPrefix, StringComparison.OrdinalIgnoreCase))
                    return id;
            return null;
        }

        static void Cr(int cr, string op)
        {
            if (cr != 0)
                throw new IOException(op + " failed (CR " + cr + ").");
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
            uint dn, hubDn;
            Cr(CM_Locate_DevNodeW(out dn, parent, 0), "Locating iPhone");
            Cr(CM_Get_Parent(out hubDn, dn, 0), "Locating USB hub");
            uint type, port, len = 4;
            Cr(CM_Get_DevNode_Registry_PropertyW(dn, 0x1D /* CM_DRP_ADDRESS */, out type, out port, ref len,
                                                 0),
               "Reading USB port");
            var idBuf = new char[400];
            Cr(CM_Get_Device_IDW(hubDn, idBuf, idBuf.Length, 0), "Reading USB hub");
            string hubId = new string(idBuf).TrimEnd('\0');
            Guid g = HubInterface;
            int n;
            Cr(CM_Get_Device_Interface_List_SizeW(out n, ref g, hubId, 0), "Listing USB hubs");
            var list = new char[n];
            Cr(CM_Get_Device_Interface_ListW(ref g, hubId, list, n, 0), "Listing USB hubs");
            string path = new string(list).Split(new[] { '\0' })[0];
            if (path.Length == 0)
                throw new IOException("Cannot access the iPhone USB hub.");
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
                    byte[] c = Descriptor(hub, port, 2, i, Math.Min(total, 4096));
                    int value = c[5];
                    bool net = false;
                    var summary = new System.Text.StringBuilder();
                    for (int p = 0; p + 2 <= c.Length && c[p] >= 2; p += c[p])
                    {
                        if (c[p + 1] == 4 && c[p] >= 9 && p + 9 <= c.Length)
                        {
                            summary.Append(" if" + c[p + 2] + "." + c[p + 3] + "=" + c[p + 5] + "/" +
                                           c[p + 6] + "/" + c[p + 7]);
                            if (c[p + 5] == 255 && c[p + 6] == 253 && c[p + 7] == 1)
                            {
                                net = true;
                                if (c[p + 2] != 2)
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

        // Restart the device using a property change.
        internal static bool Restart(string id)
        {
            IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            if (set == new IntPtr(-1))
                return false;
            try
            {
                var d = new DevInfoData { Size = (uint)Marshal.SizeOf(typeof(DevInfoData)) };
                if (!SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref d))
                    return false;
                // DIF_PROPERTYCHANGE, DICS_PROPCHANGE, DICS_FLAG_CONFIGSPECIFIC
                var p = new PropChange { HeaderSize = 8, Function = 0x12, StateChange = 3, Scope = 2,
                                         Profile = 0 };
                if (!SetupDiSetClassInstallParamsW(set, ref d, ref p, Marshal.SizeOf(typeof(PropChange))))
                    return false;
                return SetupDiCallClassInstaller(0x12, set, ref d);
            }
            finally
            {
                SetupDiDestroyDeviceInfoList(set);
            }
        }

        public static Result Ensure()
        {
            string parent = Parent();
            if (parent == null)
                return Result.NoPhone;
            string key = @"SYSTEM\CurrentControlSet\Enum\" + parent + @"\Device Parameters";
            int index = FindNetworkConfiguration(parent);
            if (index < 0)
            {
                Log.Write("No USB configuration includes a network interface.");
                return Result.NoNetworkMode;
            }
            bool changed = RemoveAppleFilter(parent);
            using (var k = Registry.LocalMachine.CreateSubKey(key))
            {
                object old = k.GetValue(ValueName);
                if (!(old is int && (int)old == index))
                {
                    // An empty string records an absent value. Earlier versions saved existing DWORDs.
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
            Log.Write("USB restart failed (" + Marshal.GetLastWin32Error() + ")");
            return Result.Replug;
        }

        static bool Same(string a, string b)
        {
            return String.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // Save the lower filter list before removing AppleLowerFilter.
        static bool RemoveAppleFilter(string parent)
        {
            using (var dev =
                       Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + parent, true))
            {
                if (dev == null)
                    return false;
                var filters = dev.GetValue("LowerFilters") as string[];
                if (filters == null || !Array.Exists(filters, f => Same(f, AppleFilter)))
                    return false;
                var rest = Array.FindAll(filters, f => !Same(f, AppleFilter));
                using (var p = dev.CreateSubKey("Device Parameters"))
                {
                    p.SetValue(SavedFilters, filters, RegistryValueKind.MultiString);
                    try
                    {
                        if (rest.Length == 0)
                            dev.DeleteValue("LowerFilters");
                        else
                            dev.SetValue("LowerFilters", rest, RegistryValueKind.MultiString);
                    }
                    catch
                    {
                        p.DeleteValue(SavedFilters, false); // The filters are unchanged
                        throw;
                    }
                }
                Log.Write("Suspended filter " + AppleFilter);
                return true;
            }
        }

        // Restore only saved settings and retain filters added by other drivers.
        internal static void RestoreFilters(RegistryKey dev, string name, string[] original)
        {
            var current = dev.GetValue(name) as string[];
            var result = new List<string>(original);
            if (current != null)
                foreach (string filter in current)
                    if (!result.Exists(f => Same(f, filter)))
                        result.Add(filter);
            dev.SetValue(name, result.ToArray(), RegistryValueKind.MultiString);
        }

        static readonly object restoreLock = new object();
        // Restore each saved setting on its own: a failure keeps that backup for the next attempt and does not
        // stop the others. Throws after trying them all.
        public static int Reset()
        {
            lock (restoreLock)
            {
                var failures = new List<Exception>();
                const string device = @"SYSTEM\CurrentControlSet\Enum\USB\VID_05AC&PID_12A8";
                RegistryKey hive = Registry.LocalMachine;
                int n = Restore(hive, device, RestoreConfiguration, failures) +
                        Restore(hive, device, RestoreParentFilters, failures) +
                        Restore(hive, Pairing.InterfaceKey, Pairing.RestoreFilters, failures);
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

        static int RestoreParentFilters(RegistryKey dev, RegistryKey parameters)
        {
            var saved = parameters.GetValue(SavedFilters) as string[];
            if (saved == null)
                return 0;
            RestoreFilters(dev, "LowerFilters", saved);
            parameters.DeleteValue(SavedFilters);
            return 1;
        }
    }
}
