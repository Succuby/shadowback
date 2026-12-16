using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Shadowback
{
    /// <summary>Every Windows user profile, with its registry hive loaded so all accounts can be scanned.</summary>
    static class Hives
    {
        public class User { public string Sid, Name, Profile, KeyName; public bool LoadedByUs; }
        static List<User> users;
        const string Prefix = "SB_";

        public static List<User> Users => users ?? (users = Load());

        public static void CleanupLeftovers()
        {
            try
            {
                foreach (var n in Registry.Users.GetSubKeyNames().Where(n => n.StartsWith(Prefix)))
                    Util.Run("reg.exe", $"unload \"HKU\\{n}\"", 15000);
            }
            catch { }
        }

        static List<User> Load()
        {
            var list = new List<User>();
            try
            {
                using (var pl = Util.HKLM.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    foreach (var sid in pl.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith(".bak")))
                    {
                        var u = new User { Sid = sid };
                        using (var k = pl.OpenSubKey(sid)) u.Profile = Util.Expand(k?.GetValue("ProfileImagePath") as string ?? "");
                        try { u.Name = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
                        catch { u.Name = Path.GetFileName(u.Profile); }
                        if (!Directory.Exists(u.Profile)) continue;
                        list.Add(u);
                    }
                }
            }
            catch { }
            var loaded = new HashSet<string>(Registry.Users.GetSubKeyNames(), StringComparer.OrdinalIgnoreCase);
            foreach (var u in list)
            {
                if (loaded.Contains(u.Sid)) { u.KeyName = u.Sid; continue; }
                var dat = Path.Combine(u.Profile, "NTUSER.DAT");
                if (!Util.IsAdmin() || !File.Exists(dat)) continue;
                var name = Prefix + u.Sid;
                var r = Util.Run("reg.exe", $"load \"HKU\\{name}\" \"{dat}\"", 20000);
                if (r.code == 0) { u.KeyName = name; u.LoadedByUs = true; }
            }
            return list;
        }

        public static User BySid(string sid) => Users.FirstOrDefault(u => string.Equals(u.Sid, sid, StringComparison.OrdinalIgnoreCase));

        public static RegistryKey Open(User u, string sub, bool write = false)
        {
            if (u?.KeyName == null) return null;
            try { return Registry.Users.OpenSubKey(u.KeyName + "\\" + sub, write); } catch { return null; }
        }

        public static void UnloadAll()
        {
            if (users == null) return;
            GC.Collect(); GC.WaitForPendingFinalizers();
            foreach (var u in users.Where(x => x.LoadedByUs))
            {
                for (int i = 0; i < 3; i++)
                {
                    if (Util.Run("reg.exe", $"unload \"HKU\\{u.KeyName}\"", 15000).code == 0) { u.LoadedByUs = false; break; }
                    GC.Collect(); System.Threading.Thread.Sleep(300);
                }
            }
        }
    }

    class JEntry
    {
        public string Id, Session, Time, Kind, Desc;
        public string[] Args;
        public bool Undone;
    }

    /// <summary>Change log with undo, quarantine and restore point. Lives in C:\ProgramData\Shadowback.</summary>
    static class Journal
    {
        public static readonly string Dir = Path.Combine(Util.ProgramData, "Shadowback");
        public static readonly string QDir = Path.Combine(Dir, "Quarantine");
        public static readonly string BackupDir = Path.Combine(Dir, "Backups");
        public static readonly string ReportDir = Path.Combine(Dir, "Reports");
        static string LogFile => Path.Combine(Dir, "changes.log");
        public static readonly string Session = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        static bool restoreDone;

        static string B(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s ?? ""));
        static string UnB(string s) { try { return Encoding.UTF8.GetString(Convert.FromBase64String(s)); } catch { return ""; } }

        public static void Record(string kind, string desc, params string[] args)
        {
            Directory.CreateDirectory(Dir);
            var line = string.Join("\t", new[] { Guid.NewGuid().ToString("N"), Session, DateTime.Now.ToString("s"), kind, B(desc) }.Concat(args.Select(B)));
            File.AppendAllText(LogFile, line + Environment.NewLine);
        }

        public static List<JEntry> Load()
        {
            var list = new List<JEntry>();
            if (!File.Exists(LogFile)) return list;
            var undone = new HashSet<string>();
            foreach (var line in File.ReadAllLines(LogFile))
            {
                var p = line.Split('\t');
                if (p.Length < 5) continue;
                if (p[3] == "UNDONE") { undone.Add(UnB(p[4])); continue; }
                list.Add(new JEntry { Id = p[0], Session = p[1], Time = p[2], Kind = p[3], Desc = UnB(p[4]), Args = p.Skip(5).Select(UnB).ToArray() });
            }
            foreach (var e in list) e.Undone = undone.Contains(e.Id);
            return list;
        }

        // ---------- restore point ----------
        public static string EnsureRestorePoint()
        {
            if (restoreDone) return null;
            restoreDone = true;
            try
            {
                var cls = new ManagementClass(new ManagementScope(@"\\.\root\default"), new ManagementPath("SystemRestore"), null);
                var inP = cls.GetMethodParameters("CreateRestorePoint");
                inP["Description"] = "Shadowback fixes " + Session;
                inP["RestorePointType"] = 12; // MODIFY_SETTINGS
                inP["EventType"] = 100;       // BEGIN_SYSTEM_CHANGE
                var outP = cls.InvokeMethod("CreateRestorePoint", inP, null);
                var rv = Convert.ToUInt32(outP["ReturnValue"]);
                return rv == 0 ? "Restore point created (Windows skips it if one was made in the last 24 h)."
                               : "Could not create a restore point (System Restore may be off). Undo log still works.";
            }
            catch { return "Could not create a restore point (System Restore may be off). Undo log still works."; }
        }

        // ---------- registry ----------
        // label: "HKLM\path" or "HKU:<sid>\path"
        public static RegistryKey OpenLabel(string label, bool write, bool create = false)
        {
            if (label.StartsWith(@"HKLM\"))
            {
                var sub = label.Substring(5);
                return create ? Util.HKLM.CreateSubKey(sub) : Util.HKLM.OpenSubKey(sub, write);
            }
            if (label.StartsWith("HKU:"))
            {
                int slash = label.IndexOf('\\');
                var sid = label.Substring(4, slash - 4);
                var u = Hives.BySid(sid);
                if (u?.KeyName == null) throw new Exception("That user's registry isn't available (run as administrator).");
                var path = u.KeyName + label.Substring(slash);
                return create ? Registry.Users.CreateSubKey(path) : Registry.Users.OpenSubKey(path, write);
            }
            throw new Exception("bad registry label " + label);
        }

        public static string UserLabel(Hives.User u, string sub) => "HKU:" + u.Sid + "\\" + sub;

        static string[] Snap(RegistryKey k, string name)
        {
            var v = k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (v == null) return new[] { "ABSENT", "" };
            var kind = k.GetValueKind(name);
            string data;
            if (kind == RegistryValueKind.Binary) data = Convert.ToBase64String((byte[])v);
            else if (kind == RegistryValueKind.MultiString) data = string.Join("\0", (string[])v);
            else data = Convert.ToString(v, CultureInfo.InvariantCulture);
            return new[] { kind.ToString(), data };
        }

        static void Apply(RegistryKey k, string name, string kind, string data)
        {
            if (kind == "ABSENT") { k.DeleteValue(name, false); return; }
            var rk = (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), kind);
            object v;
            switch (rk)
            {
                case RegistryValueKind.DWord: v = int.Parse(data, CultureInfo.InvariantCulture); break;
                case RegistryValueKind.QWord: v = long.Parse(data, CultureInfo.InvariantCulture); break;
                case RegistryValueKind.Binary: v = Convert.FromBase64String(data); break;
                case RegistryValueKind.MultiString: v = data.Split('\0'); break;
                default: v = data; break;
            }
            k.SetValue(name, v, rk);
        }

        public static void SetValue(string label, string name, object value, RegistryValueKind kind, string desc)
        {
            using (var k = OpenLabel(label, true, true))
            {
                var old = Snap(k, name);
                Record("REG", desc, label, name, old[0], old[1]);
                k.SetValue(name, value, kind);
            }
        }

        public static void DeleteValue(string label, string name, string desc)
        {
            using (var k = OpenLabel(label, true))
            {
                if (k == null) return;
                var old = Snap(k, name);
                if (old[0] == "ABSENT") return;
                Record("REG", desc, label, name, old[0], old[1]);
                k.DeleteValue(name, false);
            }
        }

        // ---------- quarantine ----------
        public static string Quarantine(string path, string desc)
        {
            if (string.IsNullOrEmpty(path)) throw new Exception("no file to quarantine");
            bool isDir = Directory.Exists(path);
            if (!isDir && !File.Exists(path)) return "file already gone";
            if (Util.UnderWindows(path)) throw new Exception("refusing to quarantine a file inside the Windows folder");
            if (!isDir && Sig.Check(path).Trusted) throw new Exception("refusing to quarantine a validly signed file");

            var qdir = Path.Combine(QDir, Session);
            Directory.CreateDirectory(qdir);
            var q = Path.Combine(qdir, $"{DateTime.Now:HHmmssfff}_{Path.GetFileName(path)}" + (isDir ? "" : ".sbq"));

            if (isDir)
            {
                MoveDir(path, q);
                Record("FILE", desc, path, q);
                return "folder moved to quarantine";
            }

            try { File.SetAttributes(path, FileAttributes.Normal); } catch { }
            int killed = Util.KillByPath(path);
            try
            {
                File.Move(path, q);
                Record("FILE", desc, path, q);
                return (killed > 0 ? $"stopped {killed} running copy, " : "") + "file moved to quarantine";
            }
            catch (Exception) when (Native.MoveFileEx(path, q, Native.MOVEFILE_DELAY_UNTIL_REBOOT))
            {
                Record("FILE", desc + " (moves at next restart)", path, q);
                return "file is locked; it will be moved to quarantine at the next restart";
            }
        }

        static void MoveDir(string from, string to)
        {
            try { Directory.Move(from, to); }
            catch (IOException)
            {
                CopyDir(from, to);
                Directory.Delete(from, true);
            }
        }

        static void CopyDir(string from, string to)
        {
            Directory.CreateDirectory(to);
            foreach (var f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)), true);
            foreach (var d in Directory.GetDirectories(from)) CopyDir(d, Path.Combine(to, Path.GetFileName(d)));
        }

        public static string BackupFile(string path)
        {
            Directory.CreateDirectory(BackupDir);
            var b = Path.Combine(BackupDir, $"{Session}_{Path.GetFileName(path)}.bak");
            File.Copy(path, b, true);
            return b;
        }

        // ---------- undo ----------
        public static string Undo(JEntry e)
        {
            if (e.Undone) return "already undone";
            var a = e.Args;
            switch (e.Kind)
            {
                case "REG":
                    using (var k = OpenLabel(a[0], true, true)) Apply(k, a[1], a[2], a[3]);
                    break;
                case "FILE":
                    if (File.Exists(a[0]) || Directory.Exists(a[0])) throw new Exception("something already exists at " + a[0]);
                    Directory.CreateDirectory(Path.GetDirectoryName(a[0]));
                    if (Directory.Exists(a[1])) MoveDir(a[1], a[0]);
                    else if (File.Exists(a[1])) File.Move(a[1], a[0]);
                    else throw new Exception("quarantined copy not found (it may still be waiting for a restart)");
                    break;
                case "TASK":
                    Util.Ok(Util.Run("schtasks.exe", $"/Change /TN \"{a[0]}\" /Enable"), "task enabled");
                    break;
                case "SVC":
                    Util.Ok(Util.Run("sc.exe", $"config \"{a[0]}\" start= {a[1]}"), "service start type restored");
                    break;
                case "CMD":
                    Util.Ok(Util.Run(a[0], a[1], 600000), "undo command");
                    break;
                case "RESTOREFILE":
                    File.Copy(a[1], a[0], true);
                    break;
                case "NOTE":
                    throw new Exception("this change can't be undone automatically");
                default:
                    throw new Exception("unknown change type " + e.Kind);
            }
            Record("UNDONE", e.Id);
            e.Undone = true;
            return "undone";
        }
    }
}
