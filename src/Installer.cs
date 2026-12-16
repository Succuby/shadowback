using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace Shadowback
{
    /// <summary>The exe is its own installer: copies itself to Program Files, adds shortcuts and an Apps &amp; features entry.</summary>
    static class Installer
    {
        static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Shadowback");
        static string InstalledExe => Path.Combine(InstallDir, "Shadowback.exe");
        const string UninstKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Shadowback";
        static string StartLnk => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Shadowback.lnk");
        static string DesktopLnk => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "Shadowback.lnk");
        static string NoAskFlag => Path.Combine(Journal.Dir, "no-install-prompt");

        public static bool IsInstalled => File.Exists(InstalledExe);
        public static bool RunningInstalled => string.Equals(Path.GetFullPath(Util.ExePath), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase);

        public static void OfferOnStart()
        {
            if (!Util.IsAdmin() || RunningInstalled) return;
            if (IsInstalled)
            {
                var mine = FileVersionInfo.GetVersionInfo(Util.ExePath).FileVersion;
                var theirs = FileVersionInfo.GetVersionInfo(InstalledExe).FileVersion;
                if (mine != theirs && Ui.AskY($"Shadowback {theirs} is installed. Replace it with this version ({mine})?")) Install();
                return;
            }
            if (File.Exists(NoAskFlag)) return;
            Ui.Note("Shadowback is running from " + Path.GetDirectoryName(Util.ExePath));
            if (Ui.AskY("Install it on this PC (Start menu + desktop shortcut, uninstall from Apps)?")) Install();
            else { try { Directory.CreateDirectory(Journal.Dir); File.WriteAllText(NoAskFlag, "x"); } catch { } Ui.Note("OK, running without installing. Install any time from the menu."); }
        }

        public static void Install()
        {
            try
            {
                Directory.CreateDirectory(InstallDir);
                if (!RunningInstalled) File.Copy(Util.ExePath, InstalledExe, true);
                Util.MakeShortcut(StartLnk, InstalledExe, "Shadowback security scanner");
                Util.MakeShortcut(DesktopLnk, InstalledExe, "Shadowback security scanner");
                using (var k = Util.HKLM.CreateSubKey(UninstKey))
                {
                    k.SetValue("DisplayName", "Shadowback");
                    k.SetValue("DisplayVersion", Ui.Version);
                    k.SetValue("Publisher", "Shadowback");
                    k.SetValue("DisplayIcon", InstalledExe);
                    k.SetValue("InstallLocation", InstallDir);
                    k.SetValue("UninstallString", "\"" + InstalledExe + "\" --uninstall");
                    k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    k.SetValue("EstimatedSize", (int)(new FileInfo(InstalledExe).Length / 1024) + 1, RegistryValueKind.DWord);
                }
                Ui.Ok("Installed to " + InstallDir + " (Start menu + desktop shortcut added)");
            }
            catch (Exception e) { Ui.Fail("Install failed: " + e.Message); }
        }

        public static void Uninstall()
        {
            Ui.Header("Uninstall Shadowback");
            if (!Ui.AskY("Remove Shadowback from this PC?")) return;
            bool data = Ui.AskY("Also delete its quarantine, backups and undo log? (quarantined files are deleted for good)");
            try { File.Delete(StartLnk); } catch { }
            try { File.Delete(DesktopLnk); } catch { }
            try { Util.HKLM.DeleteSubKeyTree(UninstKey, false); } catch { }
            if (data) { try { Directory.Delete(Journal.Dir, true); } catch (Exception e) { Ui.Fail("Could not delete " + Journal.Dir + ": " + e.Message); } }
            // the running exe can't delete itself: let cmd do it after we exit
            var cmd = $"/c timeout /t 2 /nobreak >nul & rmdir /s /q \"{InstallDir}\"";
            Process.Start(new ProcessStartInfo("cmd.exe", cmd) { CreateNoWindow = true, UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
            Ui.Ok("Shadowback removed." + (data ? "" : " Quarantine kept in " + Journal.QDir));
        }
    }
}
