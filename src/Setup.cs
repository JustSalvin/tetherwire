using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;

namespace Tetherwire
{
    // Extract embedded dependencies to an administrator-controlled directory on demand.
    static class Setup
    {
        public static readonly string Folder =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), App.Title);
        static readonly string OldFolder =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), App.OldName);

        // SHA-256 of the official Wintun 0.14.1 x64 binary.
        const string WintunPin = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";
        // Zadig catalog signing certificate for this device interface.
        const string DriverCertificate = "57CED231E8C7D9A893B3C46B8FD2FA390F227ED9";
        const string Inf = "appleusbethernet_(interface_2).inf";
        static readonly string[] DriverFiles = { Inf,
                                                 "AppleUSBEthernet_(Interface_2).cat",
                                                 "amd64/libusb0.dll",
                                                 "amd64/libusb0_x86.dll",
                                                 "amd64/libusbK.dll",
                                                 "amd64/libusbK.sys",
                                                 "amd64/libusbK_x86.dll" };

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr owner, string hardwareId, string infPath,
                                                              uint flags, out bool reboot);

        static FileStream wintunLock;

        static byte[] Resource(string name)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null)
                    throw new FileNotFoundException("Missing embedded resource: " + name);
                using (var reader = new BinaryReader(s))
                    return reader.ReadBytes(checked((int)s.Length));
            }
        }

        static string Sha256(Stream data)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
        }

        static void WriteIfDifferent(string path, byte[] data)
        {
            if (File.Exists(path))
            {
                var attr = File.GetAttributes(path);
                if ((attr & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Unsafe path: " + path);
                using (var current = File.OpenRead(path))
                using (var next = new MemoryStream(data, false))
                {
                    if (current.Length == data.Length && Sha256(current) == Sha256(next))
                        return;
                }
            }
            File.WriteAllBytes(path, data);
        }

        // %ProgramData%\Tetherwire holds pairing records and logs. Standard users can create folders in
        // %ProgramData%, so the app takes over any folder it finds there: Administrators own it, only
        // Administrators and SYSTEM can change it, and a link to another folder is refused. Users can open it to
        // reach the logs; the pairing folder sets its own permissions without them.
        public static readonly string DataFolder =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), App.Title);

        public static string PrepareDataFolder(string name, bool usersRead)
        {
            string dir = Path.Combine(DataFolder, name);
            Secure(DataFolder, true);
            Secure(dir, usersRead);
            return dir;
        }

        internal static void Secure(string dir, bool usersRead)
        {
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid,
                                        WellKnownSidType.BuiltinUsersSid })
                if (sid != WellKnownSidType.BuiltinUsersSid || usersRead)
                    acl.AddAccessRule(new FileSystemAccessRule(
                        new SecurityIdentifier(sid, null),
                        sid == WellKnownSidType.BuiltinUsersSid ? FileSystemRights.ReadAndExecute
                                                                : FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                        AccessControlType.Allow));
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(dir); // The link itself, even when its target is missing
            }
            catch (FileNotFoundException)
            {
                Directory.CreateDirectory(dir, acl);
                return;
            }
            catch (DirectoryNotFoundException)
            {
                Directory.CreateDirectory(dir, acl);
                return;
            }
            if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) == 0)
                throw new IOException("Refusing to use " + dir + ": it is a link or a file.");
            Directory.SetAccessControl(dir, acl);
        }

        static void PrepareFolder(string dir)
        {
            Directory.CreateDirectory(dir);
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unsafe directory: " + dir);
        }

        // Load Wintun once, on the first successful lease.
        public static void PrepareWintun()
        {
            if (wintunLock != null)
                return;
            PrepareFolder(Folder);
            string path = Path.Combine(Folder, "wintun.dll");
            if (File.Exists(path))
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Unsafe path: " + path);
                if (LoadVerifiedWintun(path))
                    return;
            }
            byte[] data = Resource("wintun.dll");
            using (var embedded = new MemoryStream(data, false))
            {
                if (Sha256(embedded) != WintunPin)
                    throw new IOException("The embedded Wintun library failed verification.");
            }
            WriteIfDifferent(path, data);
            if (!LoadVerifiedWintun(path))
                throw new IOException("Wintun verification failed.");
        }

        static bool LoadVerifiedWintun(string path)
        {
            var file = File.OpenRead(path);
            try
            {
                if (Sha256(file) != WintunPin)
                    return false;
                if (LoadLibraryExW(path, IntPtr.Zero, 0) == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Loading wintun.dll");
                wintunLock = file;
                return true;
            }
            finally
            {
                if (wintunLock == null)
                    file.Dispose();
            }
        }

        // Bind libusbK to the network interface only.
        public static bool InstallDriver(IntPtr owner)
        {
            string dir = Path.Combine(Folder, "driver");
            PrepareFolder(dir);
            PrepareFolder(Path.Combine(dir, "amd64"));
            foreach (string f in DriverFiles)
                WriteIfDifferent(Path.Combine(dir, f.Replace('/', '\\')), Resource("driver/" + f));
            var added = new List<StoreName>();
            bool reboot;
            try
            {
                TrustCertificate(Path.Combine(dir, "AppleUSBEthernet_(Interface_2).cat"), added);
                Log.Write("Installing libusbK for " + Target.HardwareId);
                if (!UpdateDriverForPlugAndPlayDevicesW(owner, Target.HardwareId, Path.Combine(dir, Inf),
                                                        1 /* INSTALLFLAG_FORCE */, out reboot))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Driver installation failed");
            }
            catch
            {
                RemoveOwnedCertificates(added, new StringBuilder());
                throw;
            }
            Log.Write("Driver installed" + (reboot ? ". Restart required" : ""));
            return reboot;
        }

        // Remove the network driver and restore saved USB settings.
        public static string RemoveDriver()
        {
            var infs = new List<string>();
            using (var root = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                       @"SYSTEM\CurrentControlSet\Enum\" + Target.HardwareId))
            {
                if (root != null)
                    foreach (string instance in root.GetSubKeyNames())
                    {
                        using (var node = root.OpenSubKey(instance))
                        {
                            if (node == null || !String.Equals(node.GetValue("Service") as string, "libusbK",
                                                               StringComparison.OrdinalIgnoreCase))
                                continue;
                            string driver = node.GetValue("Driver") as string;
                            if (driver == null)
                                continue;
                            using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                                       @"SYSTEM\CurrentControlSet\Control\Class\" + driver))
                            {
                                string inf = k == null ? null : k.GetValue("InfPath") as string;
                                if (inf != null &&
                                    System.Text.RegularExpressions.Regex.IsMatch(
                                        inf, @"^oem\d+\.inf$",
                                        System.Text.RegularExpressions.RegexOptions.IgnoreCase) &&
                                    !infs.Contains(inf))
                                    infs.Add(inf);
                            }
                        }
                    }
            }
            var report = new StringBuilder();
            bool removed = true;
            string expectedHash;
            using (var embedded = new MemoryStream(Resource("driver/" + Inf), false))
                expectedHash = Sha256(embedded);
            foreach (string inf in infs)
            {
                string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", inf);
                using (var installed = File.OpenRead(path))
                {
                    if (Sha256(installed) != expectedHash)
                    {
                        removed = false;
                        report.AppendLine("Skipped " + inf + " because it belongs to a different driver package.");
                        continue;
                    }
                }
                var info = new System.Diagnostics.ProcessStartInfo(
                    Path.Combine(Environment.SystemDirectory, "pnputil.exe"),
                    "/delete-driver " + inf + " /uninstall")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true
                };
                using (var p = System.Diagnostics.Process.Start(info))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit();
                    if (p.ExitCode != 0 && p.ExitCode != 3010)
                        removed = false;
                    Log.Write("pnputil " + inf + " -> " + p.ExitCode + " | " +
                              output.Replace(Environment.NewLine, " "));
                    report.AppendLine(p.ExitCode == 0 || p.ExitCode == 3010
                                          ? "Driver " + inf + " removed."
                                          : "Driver " + inf + ". PnPUtil returned code " + p.ExitCode + ".");
                }
            }
            if (infs.Count == 0)
                report.AppendLine("No libusbK driver found for the iPhone.");
            if (removed)
                RemoveOwnedCertificates(new[] { StoreName.Root, StoreName.TrustedPublisher }, report);
            if (UsbMode.Reset() > 0)
                report.AppendLine("Restored saved iPhone USB settings.");
            Log.Write("Driver removal: " + report.ToString().Replace(Environment.NewLine, " "));
            return report.ToString();
        }

        static string TrustMarker(StoreName name, string folder = null)
        {
            return Path.Combine(folder ?? Folder, "driver", DriverCertificate + "." + name + ".installed");
        }

        static void RemoveOwnedCertificates(IEnumerable<StoreName> stores, StringBuilder report)
        {
            foreach (var name in stores)
            {
                // A certificate trusted by a version from before the rename has its marker in the old folder.
                string marker = TrustMarker(name), old = TrustMarker(name, OldFolder);
                if (!File.Exists(marker) && !File.Exists(old))
                    continue;
                var store = new X509Store(name, StoreLocation.LocalMachine);
                try
                {
                    store.Open(OpenFlags.ReadWrite);
                    foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint,
                                                              DriverCertificate, false))
                    {
                        store.Remove(c);
                        report.AppendLine("Removed certificate from " + name + ".");
                    }
                    foreach (string m in new[] { marker, old })
                        if (File.Exists(m))
                            File.Delete(m);
                }
                finally
                {
                    store.Close();
                }
            }
        }

        static void TrustCertificate(string catalog, List<StoreName> added)
        {
            var cms = new SignedCms();
            cms.Decode(File.ReadAllBytes(catalog));
            cms.CheckSignature(true); // Verify the signature before checking the pinned certificate.
            if (cms.SignerInfos.Count != 1)
                throw new IOException("Unexpected driver signature.");
            var cert = cms.SignerInfos[0].Certificate;
            if (cert == null ||
                !String.Equals(cert.Thumbprint, DriverCertificate, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Unexpected driver certificate.");
            foreach (var name in new[] { StoreName.Root, StoreName.TrustedPublisher })
            {
                var store = new X509Store(name, StoreLocation.LocalMachine);
                try
                {
                    store.Open(OpenFlags.ReadWrite);
                    if (store.Certificates.Find(X509FindType.FindByThumbprint, DriverCertificate, false)
                            .Count == 0)
                    {
                        store.Add(cert);
                        try
                        {
                            File.WriteAllText(TrustMarker(name), DriverCertificate);
                            added.Add(name);
                        }
                        catch
                        {
                            store.Remove(cert);
                            throw;
                        }
                        Log.Write("Added driver certificate to " + name);
                    }
                }
                finally
                {
                    store.Close();
                }
            }
        }

        // An optional per-user task runs the protected copy at sign-in.
        const string TaskName = App.Title;
        static dynamic Scheduler()
        {
            dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
            s.Connect();
            return s;
        }

        public static bool AutostartEnabled()
        {
            try
            {
                dynamic task = Scheduler().GetFolder(@"\").GetTask(TaskName);
                return task != null;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public static void EnableAutostart()
        {
            PrepareFolder(Folder);
            string target = Path.Combine(Folder, App.Title + ".exe");
            string self = Application.ExecutablePath;
            if (!String.Equals(Path.GetFullPath(self), Path.GetFullPath(target),
                               StringComparison.OrdinalIgnoreCase))
                WriteIfDifferent(target, File.ReadAllBytes(self));
            string sid = WindowsIdentity.GetCurrent().User.Value;
            dynamic scheduler = Scheduler();
            dynamic root = scheduler.GetFolder(@"\");
            dynamic def = scheduler.NewTask(0);
            def.RegistrationInfo.Description = App.Title + ": iPhone USB tethering at sign-in";
            def.Principal.UserId = sid;
            def.Principal.LogonType = 3;
            def.Principal.RunLevel = 1;
            def.Settings.Enabled = true;
            def.Settings.ExecutionTimeLimit = "PT0S";
            def.Settings.DisallowStartIfOnBatteries = false;
            def.Settings.StopIfGoingOnBatteries = false;
            def.Settings.MultipleInstances = 2;
            def.Settings.StartWhenAvailable = true;
            dynamic trigger = def.Triggers.Create(9);
            trigger.UserId = sid;
            trigger.Delay = "PT10S";
            trigger.Enabled = true;
            dynamic action = def.Actions.Create(0);
            action.Path = target;
            action.Arguments = "/login";
            action.WorkingDirectory = Folder;
            root.RegisterTaskDefinition(TaskName, def, 6, sid, null, 3, null);
            Log.Write("Start at sign-in enabled");
        }

        // Before the rename the task was named iPhoneUSB and ran %ProgramFiles%\iPhoneUSB\iPhoneUSB.exe. Replace
        // it with this version's task, so sign-in no longer starts the old copy. Other tasks stay untouched.
        public static void MigrateAutostart()
        {
            dynamic root, old;
            try
            {
                root = Scheduler().GetFolder(@"\");
                old = root.GetTask(App.OldName);
            }
            catch (Exception)
            {
                return; // No task from before the rename
            }
            try
            {
                // Only an enabled task of this user that runs the old copy: a task of another user stays
                // theirs, and the single-instance mutexes keep the two versions apart.
                dynamic actions = old.Definition.Actions;
                if (!(bool)old.Enabled || !SameUser((string)old.Definition.Principal.UserId) ||
                    actions.Count != 1 || !String.Equals((string)actions[1].Path,
                                                         Path.Combine(OldFolder, App.OldName + ".exe"),
                                                         StringComparison.OrdinalIgnoreCase))
                    return;
                EnableAutostart();
                root.DeleteTask(App.OldName, 0);
                Log.Write("Moved start at sign-in from the task of the previous version");
            }
            catch (Exception e)
            {
                Log.Write("Could not move start at sign-in from the previous version: " + DeviceMonitor.Describe(e));
            }
        }

        static bool SameUser(string account)
        {
            try
            {
                var sid = account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)
                              ? new SecurityIdentifier(account)
                              : (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
                return sid == WindowsIdentity.GetCurrent().User;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public static void DisableAutostart()
        {
            Scheduler().GetFolder(@"\").DeleteTask(TaskName, 0);
            Log.Write("Start at sign-in disabled");
        }
    }

    // Rotate the local diagnostic log. Never log packet contents. The log lives in the protected data folder:
    // in the user's profile, any program of that user could redirect the folder and make this elevated
    // process delete or move other files when it rotates the log.
    static class Log
    {
        static readonly object gate = new object();
        public static readonly string Path = System.IO.Path.Combine(Setup.DataFolder, "logs", App.Title + ".log");
        static int folder; // 0 not prepared yet, 1 ready, -1 unusable
        public static void Write(string text)
        {
            try
            {
                lock (gate)
                {
                    if (folder == 0)
                    {
                        folder = -1;
                        Setup.PrepareDataFolder("logs", true);
                        folder = 1;
                    }
                    if (folder < 0)
                        return;
                    var info = new FileInfo(Path);
                    if (info.Exists && info.Length > 1000000)
                    {
                        File.Delete(Path + ".old");
                        File.Move(Path, Path + ".old");
                    }
                    File.AppendAllText(Path,
                                       DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + text +
                                           Environment.NewLine,
                                       Encoding.UTF8);
                }
            }
            catch (Exception)
            {
            }
        }
    }
}
