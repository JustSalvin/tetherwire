using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace Tetherwire
{
    // The tray menu as a native Windows menu, built for each opening: Windows draws it like other tray menus
    // (rounded on Windows 11), in the taskbar's light or dark theme.
    sealed class TrayMenu
    {
        public sealed class Item
        {
            public static readonly Item Separator = new Item();
            public string Text;
            public bool Enabled = true, Checked;
            public Action Click;
            public Item[] Items; // A submenu
            internal int Id;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Point { public int X, Y; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct OsVersion
        {
            public int Size, Major, Minor, Build, Platform;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string ServicePack;
        }

        delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr data);
        delegate int SetPreferredAppMode(int mode);
        delegate void FlushMenuThemes();
        [return: MarshalAs(UnmanagedType.I1)]
        delegate bool AllowDarkModeForWindow(IntPtr hwnd, [MarshalAs(UnmanagedType.I1)] bool allow);

        [DllImport("user32.dll")] static extern IntPtr CreatePopupMenu();
        [DllImport("user32.dll")] static extern bool DestroyMenu(IntPtr menu);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool AppendMenuW(IntPtr menu, uint flags, IntPtr id, string text);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool ModifyMenuW(IntPtr menu, uint position, uint flags, IntPtr id, string text);
        [DllImport("user32.dll")]
        static extern int TrackPopupMenuEx(IntPtr menu, uint flags, int x, int y, IntPtr hwnd, IntPtr options);
        [DllImport("user32.dll")] static extern bool GetCursorPos(out Point p);
        [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hwnd);
        [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint thread, EnumWindowsProc proc, IntPtr data);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetClassNameW(IntPtr hwnd, StringBuilder name, int size);
        [DllImport("user32.dll")] static extern bool InvalidateRect(IntPtr hwnd, IntPtr rect, bool erase);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr LoadLibraryExW(string name, IntPtr file, uint flags);
        [DllImport("kernel32.dll")] static extern IntPtr GetProcAddress(IntPtr module, IntPtr ordinal);
        [DllImport("ntdll.dll")] static extern int RtlGetVersion(ref OsVersion version);

        const uint Grayed = 0x1, Checked = 0x8, Popup = 0x10, Separator = 0x800;
        const uint RightButton = 0x2, RightAlign = 0x8, BottomAlign = 0x20, ReturnCommand = 0x100;

        readonly IntPtr owner;
        IntPtr open;
        SetPreferredAppMode setMode;
        FlushMenuThemes flush;
        bool themeLoaded;

        public TrayMenu(IntPtr owner)
        {
            this.owner = owner;
        }

        // Show the menu at the cursor and run the chosen item once the menu has closed.
        public void Show(Item[] items)
        {
            if (open != IntPtr.Zero)
                return;
            var all = new List<Item>();
            IntPtr menu = Build(items, all);
            Action chosen = null;
            open = menu;
            try
            {
                Theme();
                Point p;
                GetCursorPos(out p);
                uint align = GetSystemMetrics(40) != 0 ? RightAlign : 0; // SM_MENUDROPALIGNMENT
                SetForegroundWindow(owner); // Lets a click elsewhere close the menu.
                int id = TrackPopupMenuEx(menu, RightButton | BottomAlign | ReturnCommand | align, p.X, p.Y, owner,
                                          IntPtr.Zero);
                PostMessageW(owner, 0, IntPtr.Zero, IntPtr.Zero); // WM_NULL, as tray menus require
                if (id > 0 && id <= all.Count)
                    chosen = all[id - 1].Click;
            }
            finally
            {
                open = IntPtr.Zero;
                DestroyMenu(menu); // With its submenus
                foreach (var item in all)
                    item.Id = 0; // An item left out of the next opening must not change the line now at its id.
            }
            if (chosen != null)
                chosen();
        }

        // Change a line while the menu is open. The menu keeps the width it opened with.
        public void SetText(Item item, string text)
        {
            if (item.Text == text)
                return;
            item.Text = text;
            if (open == IntPtr.Zero || item.Id == 0)
                return;
            ModifyMenuW(open, (uint)item.Id, Flags(item), new IntPtr(item.Id), Escape(text));
            var name = new StringBuilder(16);
            EnumThreadWindows(GetCurrentThreadId(), (hwnd, data) =>
            {
                if (GetClassNameW(hwnd, name, name.Capacity) > 0 && name.ToString() == "#32768") // Menu windows
                    InvalidateRect(hwnd, IntPtr.Zero, true);
                return true;
            }, IntPtr.Zero);
        }

        static IntPtr Build(Item[] items, List<Item> all)
        {
            IntPtr menu = CreatePopupMenu();
            foreach (var item in items)
            {
                if (item == Item.Separator)
                    AppendMenuW(menu, Separator, IntPtr.Zero, null);
                else if (item.Items != null)
                    AppendMenuW(menu, Popup | Flags(item), Build(item.Items, all), Escape(item.Text));
                else
                {
                    all.Add(item);
                    item.Id = all.Count;
                    AppendMenuW(menu, Flags(item), new IntPtr(item.Id), Escape(item.Text));
                }
            }
            return menu;
        }

        static uint Flags(Item item)
        {
            return (item.Enabled ? 0 : Grayed) | (item.Checked ? Checked : 0);
        }

        static string Escape(string text)
        {
            return text.Replace("&", "&&"); // A single & would mark a keyboard shortcut.
        }

        // Windows draws menus dark only for apps that opt in, through uxtheme functions it exports by ordinal
        // (as Explorer and other tray apps do) since Windows 10 1903. Without them the menu stays light.
        void Theme()
        {
            if (!themeLoaded)
            {
                themeLoaded = true;
                try
                {
                    var v = new OsVersion { Size = Marshal.SizeOf(typeof(OsVersion)) };
                    IntPtr ux;
                    if (RtlGetVersion(ref v) == 0 && v.Build >= 18362 &&
                        (ux = LoadLibraryExW("uxtheme.dll", IntPtr.Zero, 0x800)) != IntPtr.Zero)
                    {
                        IntPtr allow = GetProcAddress(ux, new IntPtr(133)), mode = GetProcAddress(ux, new IntPtr(135)),
                               menus = GetProcAddress(ux, new IntPtr(136));
                        if (allow != IntPtr.Zero && mode != IntPtr.Zero && menus != IntPtr.Zero)
                        {
                            ((AllowDarkModeForWindow)Marshal.GetDelegateForFunctionPointer(
                                allow, typeof(AllowDarkModeForWindow)))(owner, true);
                            setMode = (SetPreferredAppMode)Marshal.GetDelegateForFunctionPointer(
                                mode, typeof(SetPreferredAppMode));
                            flush = (FlushMenuThemes)Marshal.GetDelegateForFunctionPointer(
                                menus, typeof(FlushMenuThemes));
                        }
                    }
                }
                catch (Exception e)
                {
                    Log.Write("Dark menus unavailable: " + e.Message);
                }
            }
            if (setMode == null)
                return;
            setMode(SystemDark() ? 2 : 3); // Force dark or light, like the taskbar.
            flush();
        }

        // The taskbar and its menus follow the system theme, not the apps' theme. Without the value: light.
        internal static bool SystemDark()
        {
            object v = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                                         "SystemUsesLightTheme", 1);
            return v is int && (int)v == 0;
        }
    }
}
