using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Tetherwire
{
    // Plug and Play lookups shared by the USB, mode and pairing code.
    static class Devices
    {
        internal const string EnumKey = @"SYSTEM\CurrentControlSet\Enum\";
        // The iPhone's composite USB device, parent of its interfaces.
        internal const string PhonePrefix = @"USB\VID_05AC&PID_12A8\";

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_List_SizeW(out int count, string filter, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_ID_ListW(string filter, [Out] char[] list, int count, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_List_SizeW(out int count, ref Guid g, string id, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_Interface_ListW(ref Guid g, string id, [Out] char[] list, int n, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        internal static extern int CM_Locate_DevNodeW(out uint dn, string id, uint flags);
        [DllImport("cfgmgr32.dll")]
        static extern int CM_Get_Parent(out uint parent, uint dn, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        static extern int CM_Get_Device_IDW(uint dn, [Out] char[] buffer, int len, uint flags);

        static void Validate(int cr, int count, string what)
        {
            if (cr != 0 || count < 1 || count > 4194304)
                throw new IOException(what + " unavailable (" + cr + ").");
        }

        static string[] Split(char[] list)
        {
            return new string(list).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
        }

        // Present USB devices. Throws if Windows cannot list them, so that an error is never taken for an
        // unplugged iPhone.
        internal static string[] Present()
        {
            int n;
            Validate(CM_Get_Device_ID_List_SizeW(out n, "USB", 0x101), n, "USB device list");
            var names = new char[n];
            Validate(CM_Get_Device_ID_ListW("USB", names, n, 0x101), n, "USB device list");
            return Split(names);
        }

        internal static bool IsPresent(string id)
        {
            uint node;
            return CM_Locate_DevNodeW(out node, id, 0) == 0;
        }

        // The instance ID of a present device's parent, or null.
        internal static string Parent(string id)
        {
            uint node, parent;
            var buffer = new char[512];
            if (CM_Locate_DevNodeW(out node, id, 0) != 0 || CM_Get_Parent(out parent, node, 0) != 0 ||
                CM_Get_Device_IDW(parent, buffer, buffer.Length, 0) != 0)
                return null;
            return new string(buffer).Split('\0')[0];
        }

        // The device's driver service, "" without a driver, or null if the device has no registry key.
        internal static string Service(string id)
        {
            using (var node = Registry.LocalMachine.OpenSubKey(EnumKey + id))
                return node == null ? null : node.GetValue("Service", "") as string ?? "";
        }

        // Paths of the device's interfaces of one class.
        internal static string[] Interfaces(Guid cls, string id)
        {
            int n;
            Validate(CM_Get_Device_Interface_List_SizeW(out n, ref cls, id, 0), n, "Device interface list");
            var list = new char[n];
            Validate(CM_Get_Device_Interface_ListW(ref cls, id, list, n, 0), n, "Device interface list");
            return Split(list);
        }

        // Paths of the interfaces under the GUIDs the device's driver registered (WinUSB and libusbK).
        internal static List<string> Interfaces(string id)
        {
            var paths = new List<string>();
            using (var key = Registry.LocalMachine.OpenSubKey(EnumKey + id + @"\Device Parameters"))
            {
                if (key == null)
                    return paths;
                foreach (string prop in new[] { "DeviceInterfaceGUIDs", "DeviceInterfaceGUID" })
                {
                    object x = key.GetValue(prop);
                    foreach (string s in x as string[] ?? new[] { x as string })
                    {
                        Guid g;
                        if (Guid.TryParse(s, out g))
                            foreach (string path in Interfaces(g, id))
                                if (!paths.Exists(p => String.Equals(p, path, StringComparison.OrdinalIgnoreCase)))
                                    paths.Add(path);
                    }
                }
            }
            return paths;
        }

        static bool Same(string a, string b)
        {
            return String.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // If the device's filter list includes remove[0], save the list in Device Parameters under saved and
        // take out every filter in remove. UsbMode.Reset restores the saved list. False if nothing changed.
        internal static bool SuspendFilters(string id, string list, string saved, params string[] remove)
        {
            lock (UsbMode.Gate)
            {
                UsbMode.CheckOpen();
                using (var dev = Registry.LocalMachine.OpenSubKey(EnumKey + id, true))
                {
                    if (dev == null)
                        return false;
                    var filters = dev.GetValue(list) as string[];
                    if (filters == null || !Array.Exists(filters, f => Same(f, remove[0])))
                        return false;
                    var rest = Array.FindAll(filters, f => !Array.Exists(remove, r => Same(f, r)));
                    using (var p = dev.CreateSubKey("Device Parameters"))
                    {
                        p.SetValue(saved, filters, RegistryValueKind.MultiString);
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
                            p.DeleteValue(saved, false);
                            throw;
                        }
                    }
                    Log.Write("Suspended filter " + remove[0] + " on " + id.Substring(0, id.LastIndexOf('\\')));
                    return true;
                }
            }
        }
    }
}
