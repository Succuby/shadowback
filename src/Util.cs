using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Shadowback
{
    enum Severity { Info, Low, Medium, High, Critical }

    class Finding
    {
        public Severity Sev;
        public string Area;
        public string Title;
        public List<string> Details = new List<string>();
        public string Advice;               // what the user should do (always shown)
        public string FixLabel;             // what pressing Y does
        public Func<string> Fix;            // runs the fix, returns a result line; throws on failure
        public bool Irreversible;           // e.g. an uninstall
        public string Key;                  // dedupe key

        public Finding(Severity s, string area, string title) { Sev = s; Area = area; Title = title; }
        public Finding D(string line) { if (!string.IsNullOrEmpty(line)) Details.Add(line); return this; }
    }

    static class Util
    {
        public static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        public static readonly string Sys32 = Path.Combine(Win, "System32");
        public static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        public static readonly string UsersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";

        static bool? admin;
        public static bool IsAdmin()
        {
            if (admin == null)
                admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            return admin.Value;
        }

        public static string ExePath => Assembly.GetExecutingAssembly().Location;

        // ---------- processes ----------
        public static (int code, string output) Run(string exe, string args, int timeoutMs = 120000)
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args)
                {
                    UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true
                };
                using (var p = Process.Start(psi))
                {
                    var so = p.StandardOutput.ReadToEndAsync();
                    var se = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return (-1, "timed out"); }
                    p.WaitForExit();
                    return (p.ExitCode, (so.Result + se.Result).Trim());
                }
            }
            catch (Exception e) { return (-1, e.Message); }
        }

        public static string PsQuote(string s) => "'" + s.Replace("'", "''") + "'";

        public static (int code, string output) PS(string command, int timeoutMs = 120000)
        {
            var ps = Path.Combine(Sys32, @"WindowsPowerShell\v1.0\powershell.exe");
            return Run(ps, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command.Replace("\"", "\\\"") + "\"", timeoutMs);
        }

        public static string Ok((int code, string output) r, string what)
        {
            if (r.code != 0) throw new Exception(what + " failed: " + Short(r.output, 160));
            return what;
        }

        // ---------- WMI ----------
        public static List<ManagementBaseObject> Wmi(string ns, string query)
        {
            try
            {
                var scope = new ManagementScope(ns);
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery(query)))
                    return s.Get().Cast<ManagementBaseObject>().ToList();
            }
            catch { return new List<ManagementBaseObject>(); }
        }

        public static T P<T>(ManagementBaseObject o, string name, T def = default(T))
        {
            try { var v = o[name]; if (v == null) return def; return (T)Convert.ChangeType(v, typeof(T)); }
            catch { return def; }
        }

        public static string[] PA(ManagementBaseObject o, string name)
        {
            try { return o[name] as string[] ?? new string[0]; } catch { return new string[0]; }
        }

        // ---------- registry ----------
        public static RegistryKey HKLM => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

        public static object RegGet(RegistryKey root, string sub, string name)
        {
            try { using (var k = root.OpenSubKey(sub)) return k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames); }
            catch { return null; }
        }

        public static int? RegInt(RegistryKey root, string sub, string name)
        {
            var v = RegGet(root, sub, name);
            if (v is int i) return i;
            if (v != null && int.TryParse(v.ToString(), out var j)) return j;
            return null;
        }

        // ---------- text ----------
        public static string Short(string s, int max)
        {
            if (s == null) return "";
            s = s.Replace("\r", " ").Replace("\n", " ");
            return s.Length <= max ? s : s.Substring(0, Math.Max(0, max - 3)) + "...";
        }

        public static bool Has(string s, string sub) => s != null && s.IndexOf(sub, StringComparison.OrdinalIgnoreCase) >= 0;

        // ---------- paths ----------
        public static string Expand(string s) => string.IsNullOrEmpty(s) ? s : Environment.ExpandEnvironmentVariables(s);

        public static bool UnderWindows(string path) =>
            path != null && path.StartsWith(Win + "\\", StringComparison.OrdinalIgnoreCase);

        public static bool UserWritable(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            var p = path.ToLowerInvariant();
            if (p.StartsWith(UsersRoot.ToLowerInvariant() + "\\")) return true;
            if (p.StartsWith(ProgramData.ToLowerInvariant() + "\\")) return true;
            if (p.StartsWith(Path.Combine(Win, "Temp").ToLowerInvariant() + "\\")) return true;
            if (p.Contains("\\$recycle.bin\\") || p.Contains("\\temp\\") || p.Contains("\\appdata\\")) return true;
            return false;
        }

        static readonly string[] ExeExts = { ".exe", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".dll", ".scr", ".pif", ".msi", ".cpl", ".jar", ".lnk" };

        /// <summary>Split a command line into the program path and the rest.</summary>
        public static (string exe, string args) SplitCommand(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd)) return (null, "");
            var s = Expand(cmd.Trim());
            if (s.StartsWith(@"\??\")) s = s.Substring(4);
            string path, args;
            if (s.StartsWith("\""))
            {
                int q = s.IndexOf('"', 1);
                path = q > 0 ? s.Substring(1, q - 1) : s.Trim('"');
                args = q > 0 ? s.Substring(q + 1).Trim() : "";
            }
            else
            {
                int best = -1, bestLen = 0;
                foreach (var ext in ExeExts)
                {
                    int i = s.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                    while (i >= 0)
                    {
                        int end = i + ext.Length;
                        if (end == s.Length || s[end] == ' ' || s[end] == ',' || s[end] == '"')
                        {
                            if (best < 0 || i < best) { best = i; bestLen = ext.Length; }
                            break;
                        }
                        i = s.IndexOf(ext, i + 1, StringComparison.OrdinalIgnoreCase);
                    }
                }
                if (best >= 0) { path = s.Substring(0, best + bestLen); args = s.Substring(best + bestLen).Trim(); }
                else { int sp = s.IndexOf(' '); path = sp > 0 ? s.Substring(0, sp) : s; args = sp > 0 ? s.Substring(sp + 1) : ""; }
            }
            return (Resolve(path), args);
        }

        public static string Resolve(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            path = path.Trim().Trim('"');
            if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) path = Win + path.Substring(11);
            if (path.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) path = Path.Combine(Win, path);
            try
            {
                if (Path.IsPathRooted(path)) return path;
                var names = Path.HasExtension(path) ? new[] { path } : new[] { path + ".exe", path };
                var dirs = new List<string> { Sys32, Win };
                dirs.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';').Where(d => d.Length > 0));
                foreach (var d in dirs) foreach (var n in names)
                    {
                        try { var f = Path.Combine(Expand(d), n); if (File.Exists(f)) return f; } catch { }
                    }
            }
            catch { }
            return path;
        }

        /// <summary>Find a file path inside the arguments (e.g. the script that wscript runs).</summary>
        public static string PayloadFromArgs(string args)
        {
            if (string.IsNullOrEmpty(args)) return null;
            foreach (var raw in Tokens(args))
            {
                var t = raw.Trim('"', '\'');
                int comma = t.IndexOf(',');
                if (comma > 2) t = t.Substring(0, comma);
                if (t.StartsWith("/") || t.StartsWith("-")) continue;
                if (t.IndexOf(":\\", StringComparison.Ordinal) == 1 || t.StartsWith("%") || t.StartsWith("\\\\"))
                {
                    var f = Expand(t);
                    try { if (File.Exists(f)) return f; } catch { }
                }
            }
            return null;
        }

        public static IEnumerable<string> Tokens(string s)
        {
            var sb = new StringBuilder(); bool q = false;
            foreach (var ch in s)
            {
                if (ch == '"') { q = !q; sb.Append(ch); continue; }
                if (ch == ' ' && !q) { if (sb.Length > 0) { yield return sb.ToString(); sb.Clear(); } continue; }
                sb.Append(ch);
            }
            if (sb.Length > 0) yield return sb.ToString();
        }

        // ---------- shortcuts ----------
        public static (string target, string args) ReadShortcut(string lnk)
        {
            try
            {
                var t = Type.GetTypeFromProgID("WScript.Shell");
                object sh = Activator.CreateInstance(t);
                object l = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                var lt = l.GetType();
                var target = (string)lt.InvokeMember("TargetPath", BindingFlags.GetProperty, null, l, null);
                var args = (string)lt.InvokeMember("Arguments", BindingFlags.GetProperty, null, l, null);
                return (target, args);
            }
            catch { return (null, null); }
        }

        public static void MakeShortcut(string lnk, string target, string desc)
        {
            var t = Type.GetTypeFromProgID("WScript.Shell");
            object sh = Activator.CreateInstance(t);
            object l = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
            var lt = l.GetType();
            lt.InvokeMember("TargetPath", BindingFlags.SetProperty, null, l, new object[] { target });
            lt.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, l, new object[] { Path.GetDirectoryName(target) });
            lt.InvokeMember("Description", BindingFlags.SetProperty, null, l, new object[] { desc });
            lt.InvokeMember("IconLocation", BindingFlags.SetProperty, null, l, new object[] { target + ",0" });
            lt.InvokeMember("Save", BindingFlags.InvokeMethod, null, l, null);
        }

        // ---------- processes holding a file ----------
        public static int KillByPath(string path)
        {
            int n = 0;
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (string.Equals(p.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); n++; }
                }
                catch { }
                finally { p.Dispose(); }
            }
            return n;
        }
    }

    /// <summary>How suspicious is the program a startup entry / task / service / process points at.</summary>
    class Assessment
    {
        public int Score;
        public List<string> Reasons = new List<string>();
        public string Target;     // file that would be quarantined
        public string Program;    // the program that runs
        public bool Missing;
        public SigInfo Signature;

        public Severity? Sev => Score >= 5 ? Severity.High : Score >= 3 ? Severity.Medium : (Severity?)null;
        public bool CanQuarantine => Target != null && File.Exists(Target) && !Util.UnderWindows(Target) && !(Signature?.Trusted ?? false);

        static readonly string[] ScriptHosts = { "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "cmd.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe" };
        static readonly string[] HiddenArgs = { "-w hidden", "-windowstyle hidden", "-win hidden", "-window hidden" };
        static readonly string[] BadArgs = { "-enc ", "-encodedcommand", "-e jab", "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex(", "iex ", "net.webclient", "javascript:", "vbscript:", "/i:http", "scrobj.dll", "-urlcache", "/transfer", "bypass -nop", "start-bitstransfer" };
        static readonly string[] SystemNames = { "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "explorer.exe", "taskhost.exe", "taskhostw.exe", "conhost.exe", "dllhost.exe", "spoolsv.exe", "wininit.exe", "lsm.exe", "rundll32.exe", "dwm.exe", "ctfmon.exe", "sihost.exe" };
        static readonly string[] DoubleExt = { ".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".xls.exe", ".xlsx.exe", ".mp4.exe", ".zip.exe", ".pdf.scr", ".jpg.scr" };

        public static Assessment Of(string commandLine)
        {
            var a = new Assessment();
            var (exe, args) = Util.SplitCommand(commandLine);
            if (string.IsNullOrEmpty(exe)) return a;
            a.Program = exe;
            a.Target = exe;
            var name = Path.GetFileName(exe).ToLowerInvariant();

            if (ScriptHosts.Contains(name))
            {
                var la = " " + (args ?? "").ToLowerInvariant() + " ";
                var bad = BadArgs.FirstOrDefault(b => la.Contains(b));
                if (bad != null) { a.Score += 4; a.Reasons.Add($"{name} started with encoded/download arguments ({bad.Trim()})"); }
                else if (HiddenArgs.Any(h => la.Contains(h))) { a.Score += 1; a.Reasons.Add($"{name} runs with a hidden window"); }
                var payload = Util.PayloadFromArgs(args);
                if (payload != null) a.Target = payload;
                else if (bad == null) return a; // plain system tool, nothing to judge
            }

            var low = (a.Target ?? "").ToLowerInvariant();
            // Microsoft Store apps (signed packages, aliases can't be verified directly) and Shadowback itself
            if (low.Contains(@"\microsoft\windowsapps\") || low.Contains(@"\program files\windowsapps\") ||
                string.Equals(a.Target, Util.ExePath, StringComparison.OrdinalIgnoreCase))
            { a.Score = 0; a.Reasons.Clear(); return a; }

            if (!File.Exists(a.Target))
            {
                a.Missing = true;
                return a;
            }

            var t = a.Target.ToLowerInvariant();
            a.Signature = Sig.Check(a.Target);
            if (Util.UserWritable(a.Target)) { a.Score += 2; a.Reasons.Add("runs from a user-writable folder"); }
            if (a.Signature.State == SigState.Unsigned) { a.Score += 2; a.Reasons.Add("not digitally signed"); }
            else if (a.Signature.State == SigState.Invalid) { a.Score += 3; a.Reasons.Add("digital signature is INVALID (tampered or forged)"); }
            else if (a.Signature.State == SigState.Signed) { a.Score -= 2; }

            var tn = Path.GetFileName(t);
            if (SystemNames.Contains(tn) && !Util.UnderWindows(a.Target))
            { a.Score += 4; a.Reasons.Add($"pretends to be the Windows file {tn} but lives outside Windows"); }
            if (DoubleExt.Any(d => t.EndsWith(d))) { a.Score += 4; a.Reasons.Add("double file extension (disguised program)"); }
            if ((t.EndsWith(".vbs") || t.EndsWith(".js") || t.EndsWith(".jse") || t.EndsWith(".vbe") || t.EndsWith(".hta") || t.EndsWith(".ps1")) && Util.UserWritable(a.Target))
            { a.Score += 1; a.Reasons.Add("script file started automatically"); }
            return a;
        }

        public string Describe()
        {
            var sig = Signature == null ? "" : Signature.State == SigState.Signed ? "signed by " + Signature.Signer : Signature.State.ToString().ToLowerInvariant();
            return string.Join("; ", Reasons) + (sig.Length > 0 ? " [" + sig + "]" : "");
        }
    }
}

