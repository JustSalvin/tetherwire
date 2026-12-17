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
        // The iPhone's composite USB device, parent of its interfaces, and its pairing interface.
        internal const string PhoneId = @"USB\VID_05AC&PID_12A8", PhonePrefix = PhoneId + @"\",
                              PairingId = PhoneId + "&MI_01";

        // A device ID without its instance part, which for the iPhone is its serial number: for the log.
        internal static string Kind(string id)
        {
            int end = id.LastIndexOf('\\');
            return end < 0 ? id : id.Substring(0, end);
        }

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
            for (int attempt = 0; ; attempt++)
            {
                int n;
                Validate(CM_Get_Device_ID_List_SizeW(out n, "USB", 0x101), n, "USB device list");
                var names = new char[n];
                int cr = CM_Get_Device_ID_ListW("USB", names, n, 0x101);
                if (cr == 0x1A && attempt < 2) // CR_BUFFER_SMALL: a device arrived meanwhile
                    continue;
                Validate(cr, n, "USB device list");
                return Split(names);
            }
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

        // The interface classes the device's driver registered (WinUSB and libusbK).
        internal static List<Guid> Classes(string id)
        {
            var classes = new List<Guid>();
            using (var key = Registry.LocalMachine.OpenSubKey(EnumKey + id + @"\Device Parameters"))
            {
                if (key == null)
                    return classes;
                foreach (string prop in new[] { "DeviceInterfaceGUIDs", "DeviceInterfaceGUID" })
                {
                    object x = key.GetValue(prop);
                    foreach (string s in x as string[] ?? new[] { x as string })
                    {
                        Guid g;
                        if (Guid.TryParse(s, out g) && !classes.Contains(g))
                            classes.Add(g);
                    }
                }
            }
            return classes;
        }
    }
}
