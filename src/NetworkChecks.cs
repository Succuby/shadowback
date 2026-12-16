using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Shadowback
{
    static class NetworkChecks
    {
        class Conn { public string Local, Remote, State; public int Pid; }

        static List<Conn> Netstat()
        {
            var list = new List<Conn>();
            var r = Util.Run("netstat.exe", "-ano -p TCP", 30000);
            var r6 = Util.Run("netstat.exe", "-ano -p TCPv6", 30000);
            foreach (var line in (r.output + "\n" + r6.output).Split('\n'))
            {
                var p = line.Trim().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length == 5 && p[0].StartsWith("TCP") && int.TryParse(p[4], out var pid))
                    list.Add(new Conn { Local = p[1], Remote = p[2], State = p[3], Pid = pid });
            }
            return list;
        }

        static bool IsExternal(string addr)
        {
            var a = addr.StartsWith("[") ? addr.Substring(1, addr.IndexOf(']') - 1) : addr.Substring(0, addr.LastIndexOf(':'));
            if (a.StartsWith("127.") || a == "::1" || a == "0.0.0.0" || a == "::" || a.StartsWith("10.") || a.StartsWith("192.168.") || a.StartsWith("169.254.") || a.StartsWith("fe80", StringComparison.OrdinalIgnoreCase)) return false;
            var m = Regex.Match(a, @"^172\.(\d+)\.");
            if (m.Success && int.TryParse(m.Groups[1].Value, out var o) && o >= 16 && o <= 31) return false;
            return true;
        }

        static int Port(string addr) { int i = addr.LastIndexOf(':'); return int.TryParse(addr.Substring(i + 1), out var p) ? p : 0; }

        // ================= running programs =================
        public static IEnumerable<Finding> Processes()
        {
            var conns = Netstat();
            var ext = conns.Where(c => c.State == "ESTABLISHED" && IsExternal(c.Remote)).GroupBy(c => c.Pid).ToDictionary(g => g.Key, g => g.Select(c => c.Remote).Distinct().ToList());
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int count = 0;
            foreach (var p in Util.Wmi(@"root\cimv2", "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process"))
            {
                var path = Util.P<string>(p, "ExecutablePath");
                if (string.IsNullOrEmpty(path)) continue;
                count++;
                int pid = (int)Util.P<uint>(p, "ProcessId");
                var cmdline = Util.P<string>(p, "CommandLine");
                var name = Path.GetFileName(path).ToLowerInvariant();
                bool host = name == "powershell.exe" || name == "wscript.exe" || name == "cscript.exe" || name == "mshta.exe" || name == "rundll32.exe" || name == "regsvr32.exe";
                var a = Assessment.Of(host && !string.IsNullOrEmpty(cmdline) ? cmdline : "\"" + path + "\"");
                if (!seen.Add(a.Target ?? path)) continue;
                List<string> remotes = null;
                if (ext.TryGetValue(pid, out remotes) && a.Score >= 2) { a.Score += 1; a.Reasons.Add("connected to the internet"); }
                if (a.Sev == null) continue;
                var target = a.Target;
                var f = new Finding(a.Sev.Value, "Programs", $"Suspicious running program: {Path.GetFileName(target)} (PID {pid})")
                {
                    Advice = "Could be a keylogger or trojan, or just an unsigned tool you installed yourself. If you don't recognise it, quarantine it.",
                    FixLabel = a.CanQuarantine ? "Stop it and move the file to quarantine" : "Stop this program",
                    Fix = () =>
                    {
                        try { System.Diagnostics.Process.GetProcessById(pid).Kill(); } catch { }
                        return a.CanQuarantine ? Journal.Quarantine(target, "Quarantined running program " + target) : "program stopped";
                    },
                    Key = "file:" + target
                };
                f.D("File: " + Util.Short(target, 140));
                f.D("Why: " + a.Describe());
                if (remotes != null) f.D("Talking to: " + string.Join(", ", remotes.Take(4)));
                yield return f;
            }
            yield return new Finding(Severity.Info, "Programs", $"{count} running programs checked, {ext.Count} with internet connections");

            // listening ports
            var listen = conns.Where(c => c.State == "LISTENING" && !c.Local.StartsWith("127.") && !c.Local.StartsWith("[::1]")).ToList();
            var risky = new Dictionary<int, string> { { 21, "FTP server" }, { 23, "Telnet server" }, { 3389, "Remote Desktop" }, { 5900, "VNC remote control" }, { 5901, "VNC remote control" }, { 5938, "TeamViewer" }, { 7070, "AnyDesk" }, { 4899, "Radmin" }, { 5985, "WinRM remote management" }, { 5986, "WinRM remote management" }, { 1080, "SOCKS proxy" }, { 22, "SSH server" } };
            var names = Util.Wmi(@"root\cimv2", "SELECT ProcessId, Name FROM Win32_Process").ToDictionary(x => (int)Util.P<uint>(x, "ProcessId"), x => Util.P<string>(x, "Name"));
            string PName(int pid) => names.TryGetValue(pid, out var n) ? n : "pid " + pid;
            foreach (var g in listen.GroupBy(c => Port(c.Local)).Where(g => risky.ContainsKey(g.Key)))
                yield return new Finding(Severity.Medium, "Open ports", $"Port {g.Key} is open to the network ({risky[g.Key]})")
                { Advice = "Other machines can connect to this. If you don't use it, uninstall or switch it off." }
                    .D("Program: " + PName(g.First().Pid));
            var all = listen.GroupBy(c => Port(c.Local)).OrderBy(g => g.Key).Select(g => $"{g.Key}:{PName(g.First().Pid)}").ToList();
            if (all.Count > 0)
                yield return new Finding(Severity.Info, "Open ports", $"{all.Count} ports listening for connections").D(Util.Short(string.Join(", ", all), 400));
        }

        // ================= hosts file & proxy =================
        static readonly Regex Sensitive = new Regex(@"(microsoft|windowsupdate|windows\.com|google|gstatic|apple|facebook|paypal|amazon|bank|kaspersky|avast|avg\.com|norton|symantec|mcafee|eset|bitdefender|malwarebytes|sophos|virustotal|trendmicro|f-secure|live\.com|outlook|office|yahoo|chase|wellsfargo|hsbc|binance|coinbase|steam|discord|github)", RegexOptions.IgnoreCase);
        static readonly Regex SecurityUpdate = new Regex(@"(windowsupdate|update\.microsoft|wdcp|defender|kaspersky|avast|avg\.com|norton|symantec|mcafee|eset|bitdefender|malwarebytes|sophos|virustotal|trendmicro|f-secure|hitmanpro|emsisoft)", RegexOptions.IgnoreCase);

        public static IEnumerable<Finding> HostsAndProxy()
        {
            var hosts = Path.Combine(Util.Sys32, @"drivers\etc\hosts");
            string[] lines = new string[0];
            try { if (File.Exists(hosts)) lines = File.ReadAllLines(hosts); } catch { }
            var bad = new List<int>();
            int active = 0;
            for (int i = 0; i < lines.Length; i++)
            {
                var l = lines[i].Trim();
                if (l.Length == 0 || l.StartsWith("#")) continue;
                var p = l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 2) continue;
                active++;
                var ip = p[0]; var host = p[1];
                if (host == "localhost") continue;
                bool loop = ip.StartsWith("127.") || ip == "0.0.0.0" || ip == "::1" || ip == "::";
                if ((!loop && Sensitive.IsMatch(host)) || (loop && SecurityUpdate.IsMatch(host))) bad.Add(i);
            }
            if (bad.Count > 0)
            {
                var f = new Finding(Severity.High, "Hosts file", $"Hosts file redirects or blocks {bad.Count} important site(s)")
                {
                    Advice = "Malware edits the hosts file to fake bank/login sites or to block antivirus updates.",
                    FixLabel = "Back up the hosts file and comment out these lines",
                    Fix = () =>
                    {
                        var backup = Journal.BackupFile(hosts);
                        var cur = File.ReadAllLines(hosts);
                        foreach (var i in bad) if (i < cur.Length) cur[i] = "# [Shadowback disabled] " + cur[i];
                        File.WriteAllLines(hosts, cur);
                        Journal.Record("RESTOREFILE", "Hosts file cleaned", hosts, backup);
                        return "hosts file cleaned (backup kept)";
                    }
                };
                foreach (var i in bad.Take(5)) f.D(lines[i].Trim());
                yield return f;
            }
            else if (active > 2)
                yield return new Finding(Severity.Info, "Hosts file", $"Hosts file has {active} custom entries (none redirect important sites)");

            const string inet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            foreach (var u in Hives.Users)
            {
                if (u.KeyName == null) continue;
                var label = Journal.UserLabel(u, inet);
                var full = u.KeyName + "\\" + inet;
                var server = Util.RegGet(Registry.Users, full, "ProxyServer") as string;
                if (Util.RegInt(Registry.Users, full, "ProxyEnable") == 1 && !string.IsNullOrEmpty(server))
                    yield return new Finding(Severity.Medium, "Proxy", $"Web traffic for {u.Name} goes through a proxy: {Util.Short(server, 60)}")
                    {
                        Advice = "Fine at work/school. Otherwise, malware uses proxies to read your web traffic.",
                        FixLabel = "Switch the proxy off",
                        Fix = () => { Journal.SetValue(label, "ProxyEnable", 0, RegistryValueKind.DWord, "Proxy off for " + u.Name); return "proxy off"; }
                    };
                var pac = Util.RegGet(Registry.Users, full, "AutoConfigURL") as string;
                if (!string.IsNullOrEmpty(pac))
                    yield return new Finding(Severity.Medium, "Proxy", $"Web traffic for {u.Name} uses a proxy script: {Util.Short(pac, 60)}")
                    {
                        Advice = "Fine at work/school. Otherwise, malware uses proxy scripts to hijack web traffic.",
                        FixLabel = "Remove the proxy script",
                        Fix = () => { Journal.DeleteValue(label, "AutoConfigURL", "Proxy script removed for " + u.Name); return "proxy script removed"; }
                    };
            }
        }
    }
}
