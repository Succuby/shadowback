using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace Shadowback
{
    static class Program
    {
        static readonly (string name, Func<IEnumerable<Finding>> run)[] Modules =
        {
            ("Antivirus & Defender",            SystemChecks.Antivirus),
            ("Firewall, UAC & remote access",   SystemChecks.Hardening),
            ("User accounts",                   SystemChecks.Accounts),
            ("Windows updates",                 SystemChecks.Updates),
            ("Startup entries (all accounts)",  PersistenceChecks.Startup),
            ("Scheduled tasks",                 PersistenceChecks.Tasks),
            ("Services",                        PersistenceChecks.Services),
            ("Hidden WMI triggers",             PersistenceChecks.WmiPersistence),
            ("Running programs & network",      NetworkChecks.Processes),
            ("Hosts file & proxy",              NetworkChecks.HostsAndProxy),
            ("Installed software",              SoftwareChecks.Software),
            ("Browser extensions",              SoftwareChecks.Extensions),
        };

        [STAThread]
        static int Main(string[] args)
        {
            Ui.Init();
            AppDomain.CurrentDomain.ProcessExit += (s, e) => Hives.UnloadAll();
            Console.CancelKeyPress += (s, e) => { Hives.UnloadAll(); Console.Write("\x1b[0m"); };
            try
            {
                if (args.Contains("--uninstall")) { Installer.Uninstall(); Ui.Pause(); return 0; }
                Hives.CleanupLeftovers();

                if (args.Contains("--scan"))   // non-interactive: scan, print, exit (no changes)
                {
                    Ui.Plain = true;
                    Ui.Banner();
                    var f = Scan();
                    Show(f);
                    SaveReport(f);
                    return 0;
                }

                Ui.Rain();
                Ui.Banner();
                if (!Util.IsAdmin())
                    Ui.L("  " + Ui.A + "Not running as administrator: other accounts, tasks and fixes are limited. Right-click > Run as administrator.");
                Installer.OfferOnStart();
                Menu();
                return 0;
            }
            catch (Exception e)
            {
                Ui.Fail("Unexpected error: " + e.Message);
                Ui.Pause();
                return 1;
            }
            finally
            {
                Hives.UnloadAll();
                Console.Write("\x1b[0m");
            }
        }

        static void Menu()
        {
            while (true)
            {
                Ui.Header("Main menu");
                Ui.L("   " + Ui.B + "1" + Ui.G + "  Full scan + fixes");
                Ui.L("   " + Ui.B + "2" + Ui.G + "  Data-breach check (emails & passwords)");
                Ui.L("   " + Ui.B + "3" + Ui.G + "  Microsoft Defender quick scan");
                Ui.L("   " + Ui.B + "4" + Ui.G + "  Undo changes");
                Ui.L("   " + Ui.B + "5" + Ui.G + "  Quarantine");
                Ui.L("   " + Ui.B + "6" + Ui.G + (Installer.IsInstalled ? "  Uninstall Shadowback" : "  Install Shadowback on this PC"));
                Ui.L("   " + Ui.B + "Q" + Ui.G + "  Quit");
                switch (Ui.Key("choose:"))
                {
                    case '1': FullScan(); break;
                    case '2': Breach.Run(); Ui.Pause(); break;
                    case '3':
                        Ui.Header("Defender quick scan");
                        Ui.Note("This takes a few minutes...");
                        Ui.Note(SystemChecks.QuickScan());
                        var threats = SystemChecks.Antivirus().Where(x => x.Area == "Defender" && x.Sev >= Severity.Medium).ToList();
                        if (threats.Count == 0) Ui.Ok("No active threats.");
                        else Review(threats);
                        Ui.Pause();
                        break;
                    case '4': UndoMenu(); break;
                    case '5': QuarantineMenu(); break;
                    case '6': if (Installer.IsInstalled) { Installer.Uninstall(); if (!Installer.IsInstalled) return; } else Installer.Install(); break;
                    case 'q': case '\u001b': return;
                }
            }
        }

        // ================= scan =================
        static List<Finding> Scan()
        {
            Ui.Header("Scanning");
            var all = new List<Finding>();
            var keys = new HashSet<string>();
            var sw = Stopwatch.StartNew();
            foreach (var m in Modules)
            {
                Ui.W("  " + Ui.D + "> " + Ui.G + m.name.PadRight(34, '.') + " ");
                var t = Stopwatch.StartNew();
                List<Finding> found;
                try { found = m.run().ToList(); }
                catch (Exception e) { Ui.L(Ui.R + "error: " + Util.Short(e.Message, 60)); continue; }
                found = found.Where(f => f.Key == null || keys.Add(f.Key)).ToList();
                all.AddRange(found);
                var issues = found.Count(f => f.Sev >= Severity.Low);
                var worst = found.Count == 0 ? Severity.Info : found.Max(f => f.Sev);
                var color = worst >= Severity.High ? Ui.A : issues > 0 ? Ui.B : Ui.G;
                Ui.L((issues == 0 ? Ui.G + "clean" : color + issues + " issue" + (issues == 1 ? "" : "s")) + Ui.D + $"  ({t.Elapsed.TotalSeconds:0.0}s)");
            }
            Ui.Note($"Scan took {sw.Elapsed.TotalSeconds:0}s.");
            return all.OrderByDescending(f => f.Sev).ToList();
        }

        static void Show(List<Finding> all)
        {
            var issues = all.Where(f => f.Sev >= Severity.Low).ToList();
            Ui.Header("Findings");
            if (issues.Count == 0) Ui.Ok("No problems found.");
            int i = 0;
            foreach (var f in issues)
            {
                i++;
                Ui.L($"  {Ui.D}[{i:00}] {Ui.Tag(f.Sev)} {Ui.D}{f.Area.PadRight(14)}{Ui.B}{f.Title}");
                foreach (var d in f.Details) Ui.Wrap(d, 29, Ui.D);
            }
            var info = all.Where(f => f.Sev == Severity.Info).ToList();
            if (info.Count > 0)
            {
                Ui.Header("Info");
                foreach (var f in info)
                {
                    Ui.L("  " + Ui.D + "· " + Ui.G + f.Title);
                    foreach (var d in f.Details) Ui.Wrap(d, 6, Ui.D);
                }
            }
            Ui.L();
            var counts = Enum.GetValues(typeof(Severity)).Cast<Severity>().Reverse().Where(s => s > Severity.Info)
                .Select(s => Ui.Tag(s).TrimEnd() + Ui.G + ": " + issues.Count(f => f.Sev == s));
            Ui.L("  " + string.Join(Ui.D + "   ", counts));
        }

        static void FullScan()
        {
            var all = Scan();
            Show(all);
            var report = SaveReport(all);
            if (report != null) Ui.Note("Report saved: " + report);

            var fixable = all.Where(f => f.Fix != null && f.Sev >= Severity.Medium).ToList();
            var adviceOnly = all.Where(f => f.Fix == null && f.Sev >= Severity.Low && f.Advice != null).ToList();
            if (fixable.Count > 0)
            {
                Ui.L();
                if (Ui.AskY($"Go through the {fixable.Count} fix(es) one by one now?")) Review(fixable);
            }
            var low = all.Where(f => f.Fix != null && f.Sev == Severity.Low).ToList();
            if (low.Count > 0 && Ui.AskY($"Also review {low.Count} low-risk item(s)?")) Review(low);
            if (adviceOnly.Count > 0)
            {
                Ui.Header("Things only you can do");
                foreach (var f in adviceOnly) { Ui.L("  " + Ui.Tag(f.Sev) + " " + Ui.B + f.Title); Ui.Wrap(f.Advice, 11, Ui.D); }
            }
            Ui.L();
            if (Ui.AskY("Run the data-breach check too?")) Breach.Run();
            Ui.Pause();
        }

        static void Review(List<Finding> list)
        {
            if (!Util.IsAdmin()) Ui.L("  " + Ui.A + "Most fixes need administrator rights. Restart Shadowback as administrator.");
            int n = 0, applied = 0;
            foreach (var f in list)
            {
                n++;
                Ui.Header($"Fix {n} of {list.Count}");
                Ui.L("  " + Ui.Tag(f.Sev) + " " + Ui.B + f.Title);
                foreach (var d in f.Details) Ui.Wrap(d, 11, Ui.D);
                if (f.Advice != null) Ui.Wrap(f.Advice, 11, Ui.G);
                Ui.L("  " + Ui.D + "Fix: " + Ui.G + f.FixLabel + (f.Irreversible ? Ui.A + "  (cannot be undone by Shadowback)" : Ui.D + "  (can be undone)"));
                if (!Ui.AskY("Apply this fix?")) continue;
                var rp = Journal.EnsureRestorePoint();
                if (rp != null) Ui.Note(rp);
                try { Ui.Ok(f.Fix()); applied++; }
                catch (Exception e) { Ui.Fail(e.Message); }
            }
            Ui.L();
            Ui.Note($"{applied} fix(es) applied. Undo any of them from the main menu (4).");
        }

        static string SaveReport(List<Finding> all)
        {
            try
            {
                Directory.CreateDirectory(Journal.ReportDir);
                var path = Path.Combine(Journal.ReportDir, $"scan-{Journal.Session}.txt");
                var sb = new StringBuilder();
                sb.AppendLine($"Shadowback {Ui.Version} scan of {Environment.MachineName} at {DateTime.Now}");
                sb.AppendLine(Util.IsAdmin() ? "Ran as administrator." : "Ran WITHOUT administrator rights (partial scan).");
                sb.AppendLine();
                foreach (var f in all)
                {
                    sb.AppendLine($"[{f.Sev}] {f.Area}: {f.Title}");
                    foreach (var d in f.Details) sb.AppendLine("    " + d);
                    if (f.Advice != null) sb.AppendLine("    Advice: " + f.Advice);
                    if (f.FixLabel != null) sb.AppendLine("    Fix: " + f.FixLabel);
                }
                File.WriteAllText(path, sb.ToString());
                return path;
            }
            catch { return null; }
        }

        // ================= undo & quarantine =================
        static void UndoMenu()
        {
            Ui.Header("Undo changes");
            var entries = Journal.Load().Where(e => !e.Undone && e.Kind != "NOTE").ToList();
            if (entries.Count == 0) { Ui.Note("Nothing to undo."); return; }
            var sessions = entries.GroupBy(e => e.Session).OrderByDescending(g => g.Key).Take(9).ToList();
            int i = 0;
            foreach (var s in sessions)
            {
                i++;
                Ui.L($"   {Ui.B}{i}{Ui.G}  session {s.Key}  {Ui.D}({s.Count()} change(s))");
                foreach (var e in s) Ui.L("        " + Ui.D + "- " + Util.Short(e.Desc, 90));
            }
            var k = Ui.Key("session number to undo (any other key = back):");
            if (k < '1' || k > '0' + sessions.Count) return;
            var chosen = sessions[k - '1'].Reverse().ToList();
            if (!Ui.AskY($"Undo all {chosen.Count} change(s) from session {sessions[k - '1'].Key}?")) return;
            foreach (var e in chosen)
            {
                try { Journal.Undo(e); Ui.Ok("undone: " + e.Desc); }
                catch (Exception ex) { Ui.Fail(e.Desc + " - " + ex.Message); }
            }
        }

        static void QuarantineMenu()
        {
            Ui.Header("Quarantine");
            Ui.Note("Quarantined files are renamed and moved to " + Journal.QDir + ". They can't run from there.");
            var items = Journal.Load().Where(e => e.Kind == "FILE" && !e.Undone).ToList();
            if (items.Count == 0) { Ui.Note("Quarantine is empty."); return; }
            for (int i = 0; i < items.Count; i++)
                Ui.L($"   {Ui.B}{i + 1,2}{Ui.G}  {Util.Short(items[i].Args[0], 90)}  {Ui.D}{items[i].Time}");
            var s = Ui.Ask("Number to RESTORE to its original place (Enter = back):");
            if (!int.TryParse(s, out var n) || n < 1 || n > items.Count) return;
            if (!Ui.AskY("Restore " + items[n - 1].Args[0] + "? It will be able to run again.")) return;
            try { Journal.Undo(items[n - 1]); Ui.Ok("restored"); }
            catch (Exception e) { Ui.Fail(e.Message); }
        }
    }
}
