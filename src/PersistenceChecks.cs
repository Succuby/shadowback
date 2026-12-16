using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Xml;
using Microsoft.Win32;

namespace Shadowback
{
    /// <summary>Places where keyloggers and trojans make themselves start automatically.</summary>
    static class PersistenceChecks
    {
        static Finding FromAssessment(Assessment a, string area, string what, Func<string> disable, string disableLabel)
        {
            if (a.Missing)
                return new Finding(Severity.Low, area, $"Broken startup entry: {what}")
                {
                    Advice = "Points at a file that no longer exists. Leftover from an uninstall (or from removed malware).",
                    FixLabel = disableLabel, Fix = disable
                }.D("Missing: " + Util.Short(a.Target, 120));
            var sev = a.Sev;
            if (sev == null) return null;
            var f = new Finding(sev.Value, area, $"Suspicious autostart: {what}")
            {
                Advice = "Unknown programs that start by themselves are how keyloggers and trojans stay on a PC.",
                FixLabel = disableLabel + (a.CanQuarantine ? " and move the file to quarantine" : ""),
                Fix = () =>
                {
                    var r = disable();
                    if (a.CanQuarantine) r += "; " + Journal.Quarantine(a.Target, "Quarantined " + what);
                    return r;
                },
                Key = "file:" + a.Target
            };
            f.D("File: " + Util.Short(a.Target, 140));
            f.D("Why: " + a.Describe());
            return f;
        }

        // ================= Run keys, startup folders, Winlogon, IFEO, AppInit =================
        public static IEnumerable<Finding> Startup()
        {
            var runPaths = new[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            };
            var keys = new List<(string label, RegistryKey root, string sub, string who)>();
            foreach (var p in runPaths)
            {
                keys.Add(("HKLM\\" + p, Util.HKLM, p, "all users"));
                var w = p.Replace(@"SOFTWARE\", @"SOFTWARE\WOW6432Node\");
                keys.Add(("HKLM\\" + w, Util.HKLM, w, "all users"));
            }
            foreach (var u in Hives.Users)
                if (u.KeyName != null)
                    foreach (var p in runPaths)
                    {
                        var sub = "Software" + p.Substring(8);
                        keys.Add((Journal.UserLabel(u, sub), Registry.Users, u.KeyName + "\\" + sub, u.Name));
                    }

            int total = 0;
            foreach (var k in keys)
            {
                List<(string name, string cmd)> vals;
                try
                {
                    using (var rk = k.root.OpenSubKey(k.sub))
                    {
                        if (rk == null) continue;
                        vals = rk.GetValueNames().Select(n => (n, rk.GetValue(n) as string)).Where(v => !string.IsNullOrWhiteSpace(v.Item2)).ToList();
                    }
                }
                catch { continue; }
                foreach (var v in vals)
                {
                    total++;
                    var label = k.label; var name = v.name;
                    var f = FromAssessment(Assessment.Of(v.cmd), "Startup", $"'{v.name}' ({k.who})",
                        () => { Journal.DeleteValue(label, name, $"Removed startup entry '{name}'"); return "startup entry removed"; },
                        "Remove this startup entry");
                    if (f != null) { f.D("Command: " + Util.Short(v.cmd, 140)); yield return f; }
                }
            }

            // startup folders
            var folders = new List<(string dir, string who)> { (Path.Combine(Util.ProgramData, @"Microsoft\Windows\Start Menu\Programs\StartUp"), "all users") };
            foreach (var u in Hives.Users)
                folders.Add((Path.Combine(u.Profile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), u.Name));
            foreach (var fo in folders)
            {
                string[] files;
                try { files = Directory.Exists(fo.dir) ? Directory.GetFiles(fo.dir) : new string[0]; } catch { continue; }
                var runnable = new[] { ".lnk", ".exe", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".scr", ".pif", ".url", ".appref-ms" };
                foreach (var file in files.Where(x => runnable.Contains(Path.GetExtension(x).ToLowerInvariant())))
                {
                    total++;
                    string cmd = "\"" + file + "\"";
                    if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var (t, args) = Util.ReadShortcut(file);
                        if (string.IsNullOrEmpty(t)) continue;
                        cmd = "\"" + t + "\" " + args;
                    }
                    var entry = file;
                    var f = FromAssessment(Assessment.Of(cmd), "Startup", $"'{Path.GetFileName(file)}' in startup folder ({fo.who})",
                        () => Journal.Quarantine(entry, "Startup folder item " + entry), "Move this startup item to quarantine");
                    if (f != null) yield return f;
                }
            }

            yield return new Finding(Severity.Info, "Startup", $"{total} programs start automatically across all accounts");

            // Winlogon shell / userinit
            const string wl = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            var shell = (Util.RegGet(Util.HKLM, wl, "Shell") as string ?? "explorer.exe").Trim();
            if (!shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                yield return new Finding(Severity.High, "Startup", "Windows login shell was changed")
                {
                    Advice = "Something runs alongside (or instead of) the desktop at every login.",
                    FixLabel = "Reset Shell to explorer.exe",
                    Fix = () => { Journal.SetValue(@"HKLM\" + wl, "Shell", "explorer.exe", RegistryValueKind.String, "Shell reset"); return "Shell reset"; }
                }.D("Shell = " + shell);
            var ui = (Util.RegGet(Util.HKLM, wl, "Userinit") as string ?? "").Trim().TrimEnd(',');
            var uiDefault = Path.Combine(Util.Sys32, "userinit.exe");
            if (ui.Length > 0 && !ui.Equals(uiDefault, StringComparison.OrdinalIgnoreCase) && !ui.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase))
                yield return new Finding(Severity.High, "Startup", "Windows Userinit login value was changed")
                {
                    FixLabel = "Reset Userinit to the Windows default",
                    Fix = () => { Journal.SetValue(@"HKLM\" + wl, "Userinit", uiDefault + ",", RegistryValueKind.String, "Userinit reset"); return "Userinit reset"; }
                }.D("Userinit = " + ui);
            foreach (var u in Hives.Users)
            {
                var s = Util.RegGet(Registry.Users, (u.KeyName ?? "-") + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell") as string;
                if (!string.IsNullOrWhiteSpace(s) && u.KeyName != null)
                {
                    var label = Journal.UserLabel(u, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
                    yield return new Finding(Severity.High, "Startup", $"Per-user login shell set for {u.Name}")
                    {
                        FixLabel = "Remove the per-user Shell value",
                        Fix = () => { Journal.DeleteValue(label, "Shell", "Per-user shell removed"); return "removed"; }
                    }.D("Shell = " + s);
                }
            }

            // IFEO debugger hijacks
            const string ifeo = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            var loginScreen = new[] { "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe" };
            List<(string exe, string dbg)> hijacks = new List<(string, string)>();
            try
            {
                using (var k = Util.HKLM.OpenSubKey(ifeo))
                    if (k != null)
                        foreach (var sk in k.GetSubKeyNames())
                            using (var s = k.OpenSubKey(sk))
                                if (s?.GetValue("Debugger") is string d && d.Trim().Length > 0) hijacks.Add((sk, d));
            }
            catch { }
            foreach (var h in hijacks)
            {
                bool backdoor = loginScreen.Contains(h.exe.ToLowerInvariant());
                var label = @"HKLM\" + ifeo + "\\" + h.exe;
                yield return new Finding(backdoor ? Severity.Critical : Severity.Medium, "Hijack",
                    backdoor ? $"Login-screen backdoor: {h.exe} is redirected" : $"Program {h.exe} is redirected to another program")
                {
                    Advice = backdoor ? "Lets anyone open an admin window from the login screen without a password." : "Developer tools sometimes do this; malware uses it to block security tools.",
                    FixLabel = "Remove the redirect",
                    Fix = () => { Journal.DeleteValue(label, "Debugger", "IFEO redirect removed for " + h.exe); return "redirect removed"; }
                }.D("Runs instead: " + Util.Short(h.dbg, 140));
            }

            // accessibility binaries replaced
            foreach (var b in new[] { "sethc.exe", "utilman.exe" })
            {
                var p = Path.Combine(Util.Sys32, b);
                if (File.Exists(p) && !Sig.Check(p).Trusted)
                    yield return new Finding(Severity.Critical, "Hijack", $"Windows file {b} has been replaced")
                    {
                        Advice = "Classic login-screen backdoor. System File Checker restores the real file (takes ~10 minutes).",
                        FixLabel = "Run System File Checker (sfc /scannow)",
                        Fix = () => { Util.Run("sfc.exe", "/scannow", 3600000); Journal.Record("NOTE", "sfc /scannow run"); return "System File Checker finished"; }
                    };
            }

            // AppInit_DLLs
            foreach (var wk in new[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
            {
                var dlls = Util.RegGet(Util.HKLM, wk, "AppInit_DLLs") as string;
                if (!string.IsNullOrWhiteSpace(dlls) && Util.RegInt(Util.HKLM, wk, "LoadAppInit_DLLs") == 1)
                {
                    var label = @"HKLM\" + wk;
                    yield return new Finding(Severity.High, "Hijack", "A DLL is injected into every program (AppInit_DLLs)")
                    {
                        Advice = "A common keylogger technique.",
                        FixLabel = "Stop loading AppInit DLLs",
                        Fix = () => { Journal.SetValue(label, "LoadAppInit_DLLs", 0, RegistryValueKind.DWord, "AppInit_DLLs off"); return "AppInit DLLs off"; }
                    }.D("DLLs: " + Util.Short(dlls, 140));
                }
            }
        }

        // ================= Scheduled tasks =================
        public static IEnumerable<Finding> Tasks()
        {
            var root = Path.Combine(Util.Sys32, "Tasks");
            if (!Util.IsAdmin()) { yield return new Finding(Severity.Info, "Tasks", "Scheduled tasks skipped (needs administrator)"); yield break; }
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).ToList(); } catch { yield break; }
            int n = 0;
            foreach (var file in files)
            {
                string cmd = null; bool hidden = false;
                try
                {
                    var doc = new XmlDocument();
                    doc.Load(file);
                    var ns = new XmlNamespaceManager(doc.NameTable);
                    ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                    if (doc.SelectSingleNode("//t:Settings/t:Enabled", ns)?.InnerText == "false") continue;
                    hidden = doc.SelectSingleNode("//t:Settings/t:Hidden", ns)?.InnerText == "true";
                    var exec = doc.SelectSingleNode("//t:Actions/t:Exec", ns);
                    if (exec == null) continue;
                    var c = exec.SelectSingleNode("t:Command", ns)?.InnerText?.Trim();
                    var a = exec.SelectSingleNode("t:Arguments", ns)?.InnerText ?? "";
                    if (string.IsNullOrEmpty(c)) continue;
                    cmd = (c.StartsWith("\"") ? c : "\"" + c + "\"") + " " + a;
                }
                catch { continue; }
                n++;
                var taskName = "\\" + file.Substring(root.Length + 1);
                var asm = Assessment.Of(cmd);
                if (asm.Sev != null && hidden) { asm.Score++; asm.Reasons.Add("task is hidden"); }
                var f = FromAssessment(asm, "Tasks", $"scheduled task {Util.Short(taskName, 60)}",
                    () =>
                    {
                        Util.Ok(Util.Run("schtasks.exe", $"/Change /TN \"{taskName}\" /Disable"), "task disabled");
                        Journal.Record("TASK", "Disabled task " + taskName, taskName);
                        return "task disabled";
                    }, "Disable this task");
                if (f != null) { f.D("Command: " + Util.Short(cmd, 140)); yield return f; }
            }
            yield return new Finding(Severity.Info, "Tasks", $"{n} active scheduled tasks checked");
        }

        // ================= Services =================
        public static IEnumerable<Finding> Services()
        {
            var svcs = Util.Wmi(@"root\cimv2", "SELECT Name, DisplayName, PathName, StartMode FROM Win32_Service");
            foreach (var s in svcs)
            {
                var name = Util.P<string>(s, "Name");
                var mode = Util.P<string>(s, "StartMode");
                var path = Util.P<string>(s, "PathName");
                if (mode == "Disabled" || string.IsNullOrEmpty(path)) continue;
                string cmd = path;
                if (Util.Has(path, "svchost.exe"))
                {
                    var dll = Util.RegGet(Util.HKLM, $@"SYSTEM\CurrentControlSet\Services\{name}\Parameters", "ServiceDll") as string;
                    if (string.IsNullOrEmpty(dll)) continue;
                    cmd = "\"" + Util.Expand(dll) + "\"";
                }
                var f = FromAssessment(Assessment.Of(cmd), "Services", $"service {name} ({Util.P<string>(s, "DisplayName")})",
                    () => SystemChecks.DisableService(name, mode), "Stop and disable this service");
                if (f != null && f.Sev >= Severity.Medium) yield return f;
            }
        }

        // ================= WMI event subscriptions =================
        public static IEnumerable<Finding> WmiPersistence()
        {
            const string ns = @"root\subscription";
            foreach (var c in Util.Wmi(ns, "SELECT * FROM __EventConsumer"))
            {
                var cls = Util.P<string>(c, "__CLASS");
                if (cls != "CommandLineEventConsumer" && cls != "ActiveScriptEventConsumer") continue;
                var name = Util.P<string>(c, "Name");
                var what = cls == "CommandLineEventConsumer"
                    ? (Util.P<string>(c, "CommandLineTemplate") ?? Util.P<string>(c, "ExecutablePath"))
                    : (Util.P<string>(c, "ScriptFileName") ?? Util.P<string>(c, "ScriptText"));
                if (name == "BVTConsumer" && Util.Has(what, "KernCap.vbs")) continue;
                yield return new Finding(Severity.High, "WMI", $"Hidden WMI trigger runs code: '{name}'")
                {
                    Advice = "Fileless malware uses WMI triggers to survive restarts. Legit software rarely does.",
                    FixLabel = "Back up and remove this WMI trigger",
                    Fix = () => RemoveWmiConsumer(ns, cls, name)
                }.D("Runs: " + Util.Short(what, 140));
            }
        }

        static string RemoveWmiConsumer(string ns, string cls, string name)
        {
            var scope = new ManagementScope(ns);
            var mof = new System.Text.StringBuilder("#pragma namespace(\"\\\\\\\\.\\\\root\\\\subscription\")\n");
            var consumer = new ManagementObject(scope, new ManagementPath($"{cls}.Name='{name.Replace("'", "\\'")}'"), null);
            consumer.Get();
            mof.AppendLine(consumer.GetText(TextFormat.Mof));
            var bindings = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")).Get().Cast<ManagementObject>()
                .Where(b => Util.Has(b["Consumer"] as string, name)).ToList();
            foreach (var b in bindings) mof.AppendLine(b.GetText(TextFormat.Mof));
            Directory.CreateDirectory(Journal.BackupDir);
            var file = Path.Combine(Journal.BackupDir, $"{Journal.Session}_wmi_{string.Concat(name.Where(char.IsLetterOrDigit))}.mof");
            File.WriteAllText(file, mof.ToString());
            foreach (var b in bindings) b.Delete();
            consumer.Delete();
            Journal.Record("CMD", "Removed WMI trigger " + name, Path.Combine(Util.Sys32, @"wbem\mofcomp.exe"), "\"" + file + "\"");
            return "WMI trigger removed (backup kept)";
        }
    }
}
