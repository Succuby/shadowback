using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Shadowback
{
    static class SoftwareChecks
    {
        static readonly string[] Spyware = { "keylogger", "key logger", "spyrix", "refog", "kidlogger", "ardamax", "actual spy", "spytech", "spyagent", "realtime-spy", "webwatcher", "hoverwatch", "flexispy", "mspy", "wolfeye", "sniperspy", "pc pandora", "spector pro", "spector 360", "clevguard", "softactivity", "iwantsoft", "best free keylogger", "elite keylogger", "revealer" };
        static readonly string[] RemoteTools = { "anydesk", "teamviewer", "ultraviewer", "rustdesk", "screenconnect", "connectwise control", "splashtop", "ammyy", "radmin", "netsupport", "supremo", "logmein", "atera", "remote utilities", "dwservice", "aeroadmin", "getscreen", "zoho assist", "beyondtrust", "bomgar", "remotepc", "showmypc", "tightvnc", "ultravnc", "realvnc", "tigervnc" };
        static readonly string[] Adware = { "wave browser", "webcompanion", "web companion", "onelaunch", "shift browser", "pc app store", "bytefence", "segurazo", "santivirus", "reimage", "restoro", "driver support", "driversupport", "mindspark", "conduit", "ask toolbar", "mywebsearch", "babylon", "search protect", "opencandy", "pc accelerate", "pc cleaner pro", "advanced pc cleaner", "mypc backup", "clario", "pdfsearch", "searchbar", "wajam", "crossrider", "superfish", "browsefox", "dealply" };

        class App { public string Name, Uninstall, Publisher, Where; }

        static IEnumerable<App> Installed()
        {
            var places = new List<(RegistryKey root, string sub, string who)>
            {
                (Util.HKLM, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "all users"),
                (Util.HKLM, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "all users"),
            };
            foreach (var u in Hives.Users)
                if (u.KeyName != null) places.Add((Registry.Users, u.KeyName + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall", u.Name));
            foreach (var p in places)
            {
                var list = new List<App>();
                try
                {
                    using (var k = p.root.OpenSubKey(p.sub))
                    {
                        if (k == null) continue;
                        foreach (var n in k.GetSubKeyNames())
                            using (var s = k.OpenSubKey(n))
                            {
                                var name = s?.GetValue("DisplayName") as string;
                                if (string.IsNullOrWhiteSpace(name)) continue;
                                list.Add(new App { Name = name, Uninstall = s.GetValue("UninstallString") as string, Publisher = s.GetValue("Publisher") as string, Where = p.who });
                            }
                    }
                }
                catch { }
                foreach (var a in list) yield return a;
            }
        }

        public static IEnumerable<Finding> Software()
        {
            var apps = Installed().GroupBy(a => a.Name).Select(g => g.First()).ToList();
            foreach (var a in apps)
            {
                var n = a.Name.ToLowerInvariant();
                Severity sev; string why;
                if (Spyware.Any(s => Word(n, s))) { sev = Severity.High; why = "Spyware / keylogger. Records keystrokes, screens or messages."; }
                else if (RemoteTools.Any(s => Word(n, s))) { sev = Severity.Medium; why = "Remote-control tool. Scammers install these to take over PCs. Keep it only if YOU installed it and use it."; }
                else if (Adware.Any(s => Word(n, s))) { sev = Severity.Medium; why = "Adware / unwanted program, often bundled with other downloads."; }
                else continue;
                var app = a;
                yield return new Finding(sev, "Software", $"Installed: {a.Name}")
                {
                    Advice = why,
                    FixLabel = "Uninstall it (opens the program's own uninstaller)",
                    Irreversible = true,
                    Fix = () => RunUninstaller(app)
                }.D($"Publisher: {a.Publisher ?? "unknown"} Â· installed for {a.Where}");
            }
            yield return new Finding(Severity.Info, "Software", $"{apps.Count} installed programs checked against spyware, remote-tool and adware lists");
        }

        static bool Word(string text, string term) =>
            System.Text.RegularExpressions.Regex.IsMatch(text, @"(^|[^a-z0-9])" + System.Text.RegularExpressions.Regex.Escape(term) + @"([^a-z0-9]|$)");

        static string RunUninstaller(App a)
        {
            if (string.IsNullOrWhiteSpace(a.Uninstall)) throw new Exception("no uninstaller registered; remove it in Settings > Apps");
            var s = a.Uninstall.Trim();
            string exe, args;
            if (s.StartsWith("MsiExec", StringComparison.OrdinalIgnoreCase))
            {
                exe = "msiexec.exe";
                args = System.Text.RegularExpressions.Regex.Replace(s.Substring(s.IndexOf(' ') + 1), @"/I\{", "/X{", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            else { var sp = Util.SplitCommand(s); exe = sp.exe; args = sp.args; }
            Journal.Record("NOTE", "Uninstall started: " + a.Name);
            using (var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true }))
                p?.WaitForExit(30 * 60 * 1000);
            return "uninstaller finished (reinstall to get it back)";
        }

        // ================= browser extensions =================
        static readonly string[] Browsers = { @"AppData\Local\Google\Chrome\User Data|Chrome|chrome", @"AppData\Local\Microsoft\Edge\User Data|Edge|msedge", @"AppData\Local\BraveSoftware\Brave-Browser\User Data|Brave|brave" };
        static readonly string[] StoreHosts = { "clients2.google.com", "edge.microsoft.com", "go.microsoft.com", "chromewebstore.googleapis.com" };
        static readonly string[] Sensitive = { "webRequest", "cookies", "clipboardRead", "debugger", "nativeMessaging", "proxy", "history" };

        public static IEnumerable<Finding> Extensions()
        {
            var js = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            int total = 0;
            var broad = new List<string>();
            foreach (var u in Hives.Users)
                foreach (var b in Browsers)
                {
                    var parts = b.Split('|');
                    var data = Path.Combine(u.Profile, parts[0]);
                    if (!Directory.Exists(data)) continue;
                    string[] profiles;
                    try { profiles = Directory.GetDirectories(data).Where(d => Directory.Exists(Path.Combine(d, "Extensions"))).ToArray(); } catch { continue; }
                    foreach (var prof in profiles)
                    {
                        string[] ids;
                        try { ids = Directory.GetDirectories(Path.Combine(prof, "Extensions")); } catch { continue; }
                        foreach (var idDir in ids)
                        {
                            var ver = SafeDirs(idDir).OrderByDescending(d => d).FirstOrDefault();
                            if (ver == null) continue;
                            var mf = Path.Combine(ver, "manifest.json");
                            Dictionary<string, object> m;
                            try { m = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(mf)); } catch { continue; }
                            total++;
                            var name = Name(m, ver, js);
                            var update = m.ContainsKey("update_url") ? m["update_url"] as string : null;
                            var perms = Strings(m, "permissions").Concat(Strings(m, "host_permissions")).Concat(Strings(m, "optional_permissions")).ToList();
                            bool allSites = perms.Any(p => p == "<all_urls>" || p.StartsWith("*://*/") || p.StartsWith("http://*/") || p.StartsWith("https://*/"));
                            var sens = perms.Where(p => Sensitive.Contains(p)).ToList();
                            bool offStore = update == null || !StoreHosts.Any(h => update.Contains(h));

                            Severity? sev = null; string why = null;
                            if (offStore && allSites) { sev = Severity.High; why = "Not from the official store and can read every website you visit (including what you type)."; }
                            else if (offStore) { sev = Severity.Medium; why = "Not installed from the official store (side-loaded)."; }
                            else if (allSites && sens.Count > 0) { sev = Severity.Low; why = "Can read and change every website you visit. Fine for ad-blockers / password managers you chose."; }
                            if (sev == null) continue;
                            if (sev == Severity.Low) { if (!broad.Contains(name)) broad.Add(name); continue; }
                            var browser = parts[1]; var procName = parts[2]; var dir = idDir;
                            var f = new Finding(sev.Value, "Browser", $"{browser} extension: {name} ({u.Name})")
                            {
                                Advice = why,
                                FixLabel = $"Close {browser} and move this extension to quarantine",
                                Fix = () =>
                                {
                                    foreach (var p in Process.GetProcessesByName(procName)) { try { p.Kill(); p.WaitForExit(3000); } catch { } }
                                    return Journal.Quarantine(dir, $"{browser} extension {name}");
                                }
                            };
                            f.D("ID: " + Path.GetFileName(idDir) + (sens.Count > 0 ? " Â· permissions: " + string.Join(", ", sens) : ""));
                            yield return f;
                        }
                    }
                }

            // extensions forced on by policy
            var pol = new[] { @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist" };
            foreach (var p in pol)
            {
                List<(string n, string v)> vals;
                try
                {
                    using (var k = Util.HKLM.OpenSubKey(p))
                    {
                        if (k == null) continue;
                        vals = k.GetValueNames().Select(n => (n, k.GetValue(n) as string ?? "")).ToList();
                    }
                }
                catch { continue; }
                foreach (var v in vals)
                {
                    var label = @"HKLM\" + p; var name = v.n;
                    yield return new Finding(Severity.Medium, "Browser", "Extension force-installed by policy: " + Util.Short(v.v, 60))
                    {
                        Advice = "Normal on work/school PCs. On a home PC this is a common browser-hijacker trick.",
                        FixLabel = "Remove this policy entry",
                        Fix = () => { Journal.DeleteValue(label, name, "Removed forced extension policy " + v.v); return "policy entry removed"; }
                    };
                }
            }
            if (broad.Count > 0)
                yield return new Finding(Severity.Low, "Browser", $"{broad.Count} store extension(s) can read everything on every website")
                {
                    Advice = "Normal for ad-blockers, password managers and writing tools. Remove any you don't recognise or no longer use (browser menu > Extensions)."
                }.D(string.Join(", ", broad));
            yield return new Finding(Severity.Info, "Browser", $"{total} browser extensions checked (Chrome, Edge, Brave)");
        }

        static IEnumerable<string> SafeDirs(string d) { try { return Directory.GetDirectories(d); } catch { return new string[0]; } }

        static IEnumerable<string> Strings(Dictionary<string, object> m, string key)
        {
            if (!m.TryGetValue(key, out var v) || !(v is IEnumerable e) || v is string) return new string[0];
            return e.OfType<string>();
        }

        static string Name(Dictionary<string, object> m, string dir, JavaScriptSerializer js)
        {
            var n = m.TryGetValue("name", out var o) ? o as string ?? "?" : "?";
            if (!n.StartsWith("__MSG_")) return n;
            var key = n.Substring(6).TrimEnd('_');
            var loc = m.TryGetValue("default_locale", out var dl) ? dl as string ?? "en" : "en";
            foreach (var l in new[] { loc, "en", "en_US" })
            {
                try
                {
                    var msgs = js.Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(dir, "_locales", l, "messages.json")));
                    var hit = msgs.FirstOrDefault(kv => string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase));
                    if (hit.Value is Dictionary<string, object> d && d.TryGetValue("message", out var msg)) return msg as string ?? n;
                }
                catch { }
            }
            return n;
        }
    }
}

