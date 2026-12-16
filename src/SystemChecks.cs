using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace Shadowback
{
    static class SystemChecks
    {
        const string DefNs = @"root\Microsoft\Windows\Defender";
        static string MpCmd => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");

        // ================= Antivirus & Defender =================
        public static IEnumerable<Finding> Antivirus()
        {
            var avs = Util.Wmi(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
            var enabled = avs.Where(a => ((Util.P<uint>(a, "productState") >> 12) & 0xF) == 1).Select(a => Util.P<string>(a, "displayName")).ToList();
            var status = Util.Wmi(DefNs, "SELECT * FROM MSFT_MpComputerStatus").FirstOrDefault();
            bool defenderActive = status != null && string.Equals(Util.P<string>(status, "AMRunningMode"), "Normal", StringComparison.OrdinalIgnoreCase);

            if (avs.Count > 0 && enabled.Count == 0)
            {
                yield return new Finding(Severity.Critical, "Antivirus", "No antivirus is switched on")
                {
                    Advice = "Without real-time protection, keyloggers and trojans run unchecked.",
                    FixLabel = "Turn Microsoft Defender real-time protection back on",
                    Fix = TurnOnRealtime
                }.D("Installed: " + string.Join(", ", avs.Select(a => Util.P<string>(a, "displayName"))));
            }

            if (status != null && defenderActive)
            {
                if (!Util.P<bool>(status, "RealTimeProtectionEnabled", true) && enabled.Count <= 1)
                    yield return new Finding(Severity.High, "Antivirus", "Defender real-time protection is OFF")
                    { FixLabel = "Turn real-time protection on", Fix = TurnOnRealtime };

                int age = Util.P<int>(status, "AntivirusSignatureAge", 0);
                if (age > 3)
                    yield return new Finding(Severity.Medium, "Antivirus", $"Defender virus definitions are {age} days old")
                    { FixLabel = "Download the latest definitions", Fix = () => Util.Ok(Util.Run(MpCmd, "-SignatureUpdate", 600000), "definitions updated") };

                if (!Util.P<bool>(status, "IsTamperProtected", true))
                    yield return new Finding(Severity.Low, "Antivirus", "Defender Tamper Protection is off")
                    { Advice = "Turn it on in Windows Security > Virus & threat protection > Manage settings. Malware can switch Defender off when it's off." };

                var pref = Util.Wmi(DefNs, "SELECT * FROM MSFT_MpPreference").FirstOrDefault();
                if (pref != null)
                {
                    foreach (var f in Exclusions(pref, "ExclusionPath", "-ExclusionPath")) yield return f;
                    foreach (var f in Exclusions(pref, "ExclusionProcess", "-ExclusionProcess")) yield return f;
                    foreach (var f in Exclusions(pref, "ExclusionExtension", "-ExclusionExtension")) yield return f;
                    if (Util.P<int>(pref, "PUAProtection", 1) == 0)
                        yield return new Finding(Severity.Low, "Antivirus", "Blocking of unwanted apps (PUA protection) is off")
                        {
                            FixLabel = "Turn on PUA protection",
                            Fix = () =>
                            {
                                var r = Util.Ok(Util.PS("Set-MpPreference -PUAProtection Enabled"), "PUA protection on");
                                Journal.Record("CMD", "PUA protection turned on", Path.Combine(Util.Sys32, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -Command Set-MpPreference -PUAProtection Disabled");
                                return r;
                            }
                        };
                }
            }

            // threats Defender knows about
            foreach (var t in Util.Wmi(DefNs, "SELECT * FROM MSFT_MpThreat"))
            {
                var name = Util.P<string>(t, "ThreatName");
                var res = Util.PA(t, "Resources").Take(3).Select(r => Util.Short(r, 110));
                if (Util.P<bool>(t, "IsActive"))
                {
                    var f = new Finding(Severity.Critical, "Defender", "Active threat: " + name)
                    {
                        Advice = "Defender detected this and it is not cleaned yet.",
                        FixLabel = "Let Defender remove all active threats",
                        Fix = () => { var r = Util.Ok(Util.PS("Remove-MpThreat", 600000), "Defender removed the threats"); Journal.Record("NOTE", "Defender removed active threats"); return r; },
                        Key = "threat-active"
                    };
                    foreach (var r in res) f.D(r);
                    yield return f;
                }
                else if (Util.P<bool>(t, "DidThreatExecute"))
                {
                    var f = new Finding(Severity.Medium, "Defender", "A threat RAN before Defender stopped it: " + name)
                    { Advice = "Change passwords you typed on this PC since then, starting with email and banking." };
                    foreach (var r in res) f.D(r);
                    yield return f;
                }
            }
            var hist = Util.Wmi(DefNs, "SELECT * FROM MSFT_MpThreatDetection");
            if (hist.Count > 0)
                yield return new Finding(Severity.Info, "Defender", $"Defender has {hist.Count} past detection(s) on record")
                    .D("See Windows Security > Protection history for details.");
        }

        static string TurnOnRealtime()
        {
            var r = Util.PS("Set-MpPreference -DisableRealtimeMonitoring $false");
            if (r.code != 0) throw new Exception("Windows refused (Tamper Protection or another antivirus may control this). Turn it on in Windows Security.");
            Journal.Record("NOTE", "Defender real-time protection turned on");
            return "real-time protection on";
        }

        static readonly string[] RiskyExt = { "exe", ".exe", "dll", ".dll", "ps1", ".ps1", "vbs", ".vbs", "js", ".js", "bat", ".bat", "scr", ".scr" };

        static IEnumerable<Finding> Exclusions(System.Management.ManagementBaseObject pref, string prop, string flag)
        {
            foreach (var x in Util.PA(pref, prop))
            {
                if (string.IsNullOrWhiteSpace(x) || x.StartsWith("N/A")) continue;
                var ex = Util.Expand(x);
                bool risky = prop == "ExclusionExtension" ? RiskyExt.Contains(ex.ToLowerInvariant())
                           : Util.UserWritable(ex) || ex.TrimEnd('\\').Length <= 2 || ex == "*";
                var kind = prop.Replace("Exclusion", "").ToLowerInvariant();
                yield return new Finding(risky ? Severity.High : Severity.Low, "Antivirus", $"Defender is told to ignore {kind}: {x}")
                {
                    Advice = risky ? "Malware often adds exclusions like this so Defender never scans it." : "Remove it if you don't know why it's there.",
                    FixLabel = "Remove this exclusion",
                    Fix = () =>
                    {
                        Util.Ok(Util.PS($"Remove-MpPreference {flag} {Util.PsQuote(x)}"), "removed");
                        Journal.Record("CMD", "Removed Defender exclusion " + x, Path.Combine(Util.Sys32, @"WindowsPowerShell\v1.0\powershell.exe"),
                            $"-NoProfile -Command \"Add-MpPreference {flag} {Util.PsQuote(x)}\"");
                        return "exclusion removed";
                    }
                };
            }
        }

        public static string QuickScan()
        {
            if (!File.Exists(MpCmd)) return "Microsoft Defender isn't available on this PC.";
            var psi = new System.Diagnostics.ProcessStartInfo(MpCmd, "-Scan -ScanType 1") { UseShellExecute = false };
            using (var p = System.Diagnostics.Process.Start(psi)) p.WaitForExit();
            return "Quick scan finished.";
        }

        // ================= Firewall & hardening =================
        public static IEnumerable<Finding> Hardening()
        {
            var hklm = Util.HKLM;
            // firewall
            var thirdPartyFw = Util.Wmi(@"root\SecurityCenter2", "SELECT displayName, productState FROM FirewallProduct")
                .Any(a => ((Util.P<uint>(a, "productState") >> 12) & 0xF) == 1);
            if (!thirdPartyFw)
            {
                var off = new List<(string reg, string netsh)>();
                foreach (var p in new[] { ("DomainProfile", "domainprofile"), ("StandardProfile", "privateprofile"), ("PublicProfile", "publicprofile") })
                    if (Util.RegInt(hklm, @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + p.Item1, "EnableFirewall") == 0) off.Add(p);
                if (off.Count > 0)
                    yield return new Finding(off.Any(o => o.netsh == "publicprofile") ? Severity.High : Severity.Medium, "Firewall",
                        "Windows Firewall is OFF for: " + string.Join(", ", off.Select(o => o.netsh.Replace("profile", ""))))
                    {
                        FixLabel = "Turn the firewall on for all networks",
                        Fix = () =>
                        {
                            Util.Ok(Util.Run("netsh.exe", "advfirewall set allprofiles state on"), "firewall on");
                            foreach (var o in off) Journal.Record("CMD", "Firewall turned on (" + o.netsh + ")", "netsh.exe", $"advfirewall set {o.netsh} state off");
                            return "firewall is on";
                        }
                    };
            }

            // UAC
            const string pol = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            if (Util.RegInt(hklm, pol, "EnableLUA") == 0)
                yield return new Finding(Severity.High, "UAC", "User Account Control is disabled")
                {
                    Advice = "Every program gets full admin rights silently. Needs a restart after fixing.",
                    FixLabel = "Turn UAC back on (restart needed)",
                    Fix = () => { Journal.SetValue(@"HKLM\" + pol, "EnableLUA", 1, RegistryValueKind.DWord, "UAC turned on"); return "UAC on after restart"; }
                };
            else if (Util.RegInt(hklm, pol, "ConsentPromptBehaviorAdmin") == 0)
                yield return new Finding(Severity.Medium, "UAC", "Admin programs elevate without asking")
                {
                    FixLabel = "Make Windows ask again (default setting)",
                    Fix = () => { Journal.SetValue(@"HKLM\" + pol, "ConsentPromptBehaviorAdmin", 5, RegistryValueKind.DWord, "UAC prompt restored"); return "UAC prompts restored"; }
                };

            // WDigest plain-text passwords
            const string wd = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
            if (Util.RegInt(hklm, wd, "UseLogonCredential") == 1)
                yield return new Finding(Severity.High, "Credentials", "Windows keeps login passwords in memory as plain text (WDigest)")
                {
                    Advice = "Attackers switch this on to steal passwords.",
                    FixLabel = "Switch WDigest plain-text storage off",
                    Fix = () => { Journal.SetValue(@"HKLM\" + wd, "UseLogonCredential", 0, RegistryValueKind.DWord, "WDigest off"); return "WDigest off"; }
                };

            // SMBv1
            var smb1 = Util.Wmi(@"root\cimv2", "SELECT InstallState FROM Win32_OptionalFeature WHERE Name='SMB1Protocol'").FirstOrDefault();
            if (smb1 != null && Util.P<uint>(smb1, "InstallState") == 1)
                yield return new Finding(Severity.High, "Network", "Old SMBv1 file sharing is installed (used by WannaCry)")
                {
                    FixLabel = "Remove SMBv1 (takes effect after restart)",
                    Fix = () =>
                    {
                        Util.Ok(Util.Run("dism.exe", "/Online /Disable-Feature /FeatureName:SMB1Protocol /NoRestart", 900000), "SMBv1 removed");
                        Journal.Record("CMD", "SMBv1 removed", "dism.exe", "/Online /Enable-Feature /FeatureName:SMB1Protocol /All /NoRestart");
                        return "SMBv1 removed (restart to finish)";
                    }
                };

            // Remote Desktop
            const string ts = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
            if (Util.RegInt(hklm, ts, "fDenyTSConnections") == 0)
            {
                bool noNla = Util.RegInt(hklm, ts + @"\WinStations\RDP-Tcp", "UserAuthentication") == 0;
                yield return new Finding(noNla ? Severity.High : Severity.Medium, "Remote access",
                    "Remote Desktop is ON" + (noNla ? " without network-level login checks" : ""))
                {
                    Advice = "If you don't connect to this PC remotely, switch it off.",
                    FixLabel = "Switch Remote Desktop off",
                    Fix = () => { Journal.SetValue(@"HKLM\" + ts, "fDenyTSConnections", 1, RegistryValueKind.DWord, "Remote Desktop off"); return "Remote Desktop off"; }
                };
            }
            const string ra = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
            if (Util.RegInt(hklm, ra, "fAllowToGetHelp") == 1)
                yield return new Finding(Severity.Low, "Remote access", "Remote Assistance invitations are allowed")
                {
                    FixLabel = "Switch Remote Assistance off",
                    Fix = () => { Journal.SetValue(@"HKLM\" + ra, "fAllowToGetHelp", 0, RegistryValueKind.DWord, "Remote Assistance off"); return "Remote Assistance off"; }
                };

            var rr = Util.Wmi(@"root\cimv2", "SELECT StartMode, State FROM Win32_Service WHERE Name='RemoteRegistry'").FirstOrDefault();
            if (rr != null && (Util.P<string>(rr, "State") == "Running" || Util.P<string>(rr, "StartMode") == "Auto"))
                yield return new Finding(Severity.Medium, "Remote access", "Remote Registry service is running")
                {
                    FixLabel = "Stop and disable Remote Registry",
                    Fix = () => DisableService("RemoteRegistry", Util.P<string>(rr, "StartMode"))
                };

            // Windows Update service
            var wu = Util.Wmi(@"root\cimv2", "SELECT StartMode FROM Win32_Service WHERE Name='wuauserv'").FirstOrDefault();
            if (wu != null && Util.P<string>(wu, "StartMode") == "Disabled")
                yield return new Finding(Severity.High, "Updates", "The Windows Update service is disabled")
                {
                    Advice = "Malware disables updates to keep holes open.",
                    FixLabel = "Re-enable Windows Update",
                    Fix = () =>
                    {
                        Util.Ok(Util.Run("sc.exe", "config wuauserv start= demand"), "enabled");
                        Journal.Record("SVC", "Windows Update re-enabled", "wuauserv", "disabled");
                        return "Windows Update enabled";
                    }
                };

            // disk encryption & secure boot (advice only)
            var vol = Util.Wmi(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter='C:'").FirstOrDefault();
            if (vol != null && Util.P<uint>(vol, "ProtectionStatus") == 0)
                yield return new Finding(Severity.Low, "Encryption", "Drive C: is not encrypted")
                { Advice = "If the PC is stolen, all files can be read. Turn on Device encryption / BitLocker in Settings > Privacy & security." };
            if (Util.RegInt(hklm, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") == 0)
                yield return new Finding(Severity.Low, "Boot", "Secure Boot is off")
                { Advice = "Secure Boot blocks boot-level rootkits. Turn it on in the PC's UEFI/BIOS setup." };
        }

        public static string DisableService(string name, string oldMode)
        {
            var old = MapStart(oldMode);
            Util.Run("sc.exe", $"stop \"{name}\"", 30000);
            Util.Ok(Util.Run("sc.exe", $"config \"{name}\" start= disabled"), "disable");
            Journal.Record("SVC", "Service disabled: " + name, name, old);
            return "service stopped and disabled";
        }

        public static string MapStart(string mode)
        {
            switch ((mode ?? "").ToLowerInvariant())
            {
                case "auto": return "auto";
                case "boot": return "boot";
                case "system": return "system";
                case "disabled": return "disabled";
                default: return "demand";
            }
        }

        // ================= Accounts =================
        public static IEnumerable<Finding> Accounts()
        {
            var accts = Util.Wmi(@"root\cimv2", "SELECT Name, SID, Disabled, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount=True");
            var hidden = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var k = Util.HKLM.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"))
                    if (k != null) foreach (var n in k.GetValueNames()) if (k.GetValue(n) is int v && v == 0) hidden.Add(n);
            }
            catch { }
            var builtin = new[] { "DefaultAccount", "WDAGUtilityAccount", "defaultuser0", "defaultuser100000" };

            foreach (var a in accts)
            {
                var name = Util.P<string>(a, "Name");
                var sid = Util.P<string>(a, "SID") ?? "";
                bool disabled = Util.P<bool>(a, "Disabled");
                if (disabled || builtin.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;

                if (sid.EndsWith("-501"))
                    yield return AccountOff(Severity.Medium, name, "The Guest account is enabled", "Anyone can log in without a password.");
                else if (sid.EndsWith("-500"))
                    yield return AccountOff(Severity.Medium, name, "The built-in Administrator account is enabled", "It is a common target for password guessing.");
                else if (hidden.Contains(name))
                    yield return AccountOff(Severity.High, name, $"Account '{name}' is hidden from the login screen", "Attackers hide backdoor accounts this way. Disable it if you didn't create it.");

                if (!Util.P<bool>(a, "PasswordRequired", true) && !sid.EndsWith("-501"))
                    yield return new Finding(Severity.Medium, "Accounts", $"Account '{name}' is allowed to have no password")
                    {
                        Advice = "Make sure it has a strong password (Settings > Accounts > Sign-in options).",
                        FixLabel = "Require a password for this account",
                        Fix = () =>
                        {
                            Util.Ok(Util.Run("net.exe", $"user \"{name}\" /passwordreq:yes"), "password required");
                            Journal.Record("CMD", "Password required for " + name, "net.exe", $"user \"{name}\" /passwordreq:no");
                            return "password now required";
                        }
                    };
            }

            var admins = Util.Wmi(@"root\cimv2", "SELECT Name FROM Win32_Group WHERE SID='S-1-5-32-544'").FirstOrDefault();
            if (admins != null)
            {
                var gname = Util.P<string>(admins, "Name");
                var members = Util.Wmi(@"root\cimv2", $"SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent=\"Win32_Group.Domain='{Environment.MachineName}',Name='{gname}'\"")
                    .Select(m => Util.P<string>(m, "PartComponent") ?? "")
                    .Select(pc => { int i = pc.IndexOf("Name=\"", StringComparison.Ordinal); return i < 0 ? pc : pc.Substring(i + 6).TrimEnd('"'); })
                    .ToList();
                if (members.Count > 0)
                    yield return new Finding(members.Count > 3 ? Severity.Low : Severity.Info, "Accounts", $"{members.Count} account(s) have admin rights")
                        .D(string.Join(", ", members))
                        .D("Day-to-day use of a standard account stops most malware from installing itself.");
            }
        }

        static Finding AccountOff(Severity s, string name, string title, string advice) => new Finding(s, "Accounts", title)
        {
            Advice = advice,
            FixLabel = $"Disable account '{name}'",
            Fix = () =>
            {
                Util.Ok(Util.Run("net.exe", $"user \"{name}\" /active:no"), "disabled");
                Journal.Record("CMD", "Account disabled: " + name, "net.exe", $"user \"{name}\" /active:yes");
                return "account disabled";
            }
        };

        // ================= Updates =================
        public static IEnumerable<Finding> Updates()
        {
            DateTime last = DateTime.MinValue;
            foreach (var q in Util.Wmi(@"root\cimv2", "SELECT InstalledOn FROM Win32_QuickFixEngineering"))
            {
                var s = Util.P<string>(q, "InstalledOn");
                if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ||
                    DateTime.TryParse(s, CultureInfo.CurrentCulture, DateTimeStyles.None, out d))
                    if (d > last && d <= DateTime.Now.AddDays(1)) last = d;
            }
            if (last == DateTime.MinValue) yield break;
            int days = (int)(DateTime.Now - last).TotalDays;
            if (days > 45)
                yield return new Finding(days > 90 ? Severity.High : Severity.Medium, "Updates", $"No Windows update installed for {days} days")
                {
                    Advice = "Security holes stay open until updates are installed.",
                    FixLabel = "Open Windows Update",
                    Fix = () => { System.Diagnostics.Process.Start("ms-settings:windowsupdate"); return "Windows Update opened"; }
                };
            else
                yield return new Finding(Severity.Info, "Updates", $"Last Windows update: {last:yyyy-MM-dd} ({days} days ago)");
        }
    }
}
