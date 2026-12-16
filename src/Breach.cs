using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Shadowback
{
    /// <summary>Free breach checks: XposedOrNot (emails) and Pwned Passwords (k-anonymity, only 5 hash chars leave the PC).</summary>
    static class Breach
    {
        static Breach() { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; }

        public static List<string> FindEmails()
        {
            var set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var u in Hives.Users)
            {
                if (u.KeyName == null) continue;
                try
                {
                    using (var k = Registry.Users.OpenSubKey(u.KeyName + @"\Software\Microsoft\IdentityCRL\UserExtendedProperties"))
                        if (k != null) foreach (var n in k.GetSubKeyNames()) Add(set, n);
                    using (var k = Registry.Users.OpenSubKey(u.KeyName + @"\Software\Microsoft\OneDrive\Accounts"))
                        if (k != null) foreach (var n in k.GetSubKeyNames()) using (var s = k.OpenSubKey(n)) Add(set, s?.GetValue("UserEmail") as string);
                    using (var k = Registry.Users.OpenSubKey(u.KeyName + @"\Software\Microsoft\Office\16.0\Common\Identity\Identities"))
                        if (k != null) foreach (var n in k.GetSubKeyNames()) using (var s = k.OpenSubKey(n)) Add(set, s?.GetValue("EmailAddress") as string);
                }
                catch { }
            }
            return set.ToList();
        }

        static void Add(ISet<string> set, string s)
        {
            if (!string.IsNullOrWhiteSpace(s) && s.Contains("@") && s.IndexOf(' ') < 0 && s.Length < 120) set.Add(s.Trim().ToLowerInvariant());
        }

        static string Get(string url, params string[] headers)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.UserAgent = "Shadowback/" + Ui.Version;
            req.Timeout = 20000;
            for (int i = 0; i + 1 < headers.Length; i += 2) req.Headers[headers[i]] = headers[i + 1];
            try
            {
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream())) return sr.ReadToEnd();
            }
            catch (WebException we) when (we.Response is HttpWebResponse r && r.StatusCode == HttpStatusCode.NotFound) { return null; }
        }

        /// <summary>Returns breach names, empty if none. Throws if the service can't be reached.</summary>
        public static List<string> CheckEmail(string email)
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var body = Get("https://api.xposedornot.com/v1/check-email/" + Uri.EscapeDataString(email));
                    if (body == null) return new List<string>();
                    var o = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(body);
                    if (!o.TryGetValue("breaches", out var b)) return new List<string>();
                    return Flatten(b).Distinct().ToList();
                }
                catch (WebException we) when (attempt < 2 && we.Response is HttpWebResponse r && (int)r.StatusCode == 429)
                {
                    System.Threading.Thread.Sleep(1500);
                }
            }
        }

        static IEnumerable<string> Flatten(object o)
        {
            if (o is string s) { yield return s; yield break; }
            if (o is System.Collections.IEnumerable e) foreach (var x in e) foreach (var y in Flatten(x)) yield return y;
        }

        /// <summary>How many times this password appears in known breaches.</summary>
        public static int CheckPassword(string password)
        {
            string hash;
            using (var sha = SHA1.Create())
                hash = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(password))).Replace("-", "");
            var body = Get("https://api.pwnedpasswords.com/range/" + hash.Substring(0, 5), "Add-Padding", "true") ?? "";
            var suffix = hash.Substring(5);
            foreach (var line in body.Split('\n'))
            {
                var p = line.Trim().Split(':');
                if (p.Length == 2 && p[0].Equals(suffix, StringComparison.OrdinalIgnoreCase) && int.TryParse(p[1], out var n)) return n;
            }
            return 0;
        }

        // ---------- interactive ----------
        public static void Run()
        {
            Ui.Header("Breach check");
            var emails = FindEmails();
            if (emails.Count > 0)
            {
                Ui.Note("Email addresses signed in on this PC:");
                foreach (var e in emails) Ui.L("     " + Ui.B + e);
            }
            else Ui.Note("No email addresses found in Windows/Office/OneDrive sign-ins.");
            while (true)
            {
                var extra = Ui.Ask("Add another email to check (or press Enter to continue):");
                if (extra.Length == 0) break;
                if (extra.Contains("@") && extra.IndexOf(' ') < 0 && !emails.Contains(extra.ToLowerInvariant())) emails.Add(extra.ToLowerInvariant());
                else Ui.Note("That doesn't look like an email address.");
            }
            if (emails.Count > 0)
            {
                Ui.Note("Only the email address is sent to the free XposedOrNot breach database (xposedornot.com).");
                if (Ui.AskY($"Check {emails.Count} email address(es) now?"))
                {
                    foreach (var e in emails)
                    {
                        try
                        {
                            var hits = CheckEmail(e);
                            if (hits.Count == 0) Ui.Ok(e + " - not found in known breaches");
                            else
                            {
                                Ui.L("  " + Ui.A + "[LEAK] " + Ui.B + e + Ui.A + $" found in {hits.Count} breach(es)");
                                Ui.Wrap(string.Join(", ", hits), 9, Ui.D);
                            }
                        }
                        catch (Exception ex) { Ui.Fail(e + " - could not reach the breach database (" + Util.Short(ex.Message, 60) + ")"); }
                        System.Threading.Thread.Sleep(1100); // be gentle with the free API
                    }
                    Ui.Note("If an email leaked: change that account's password, never reuse it elsewhere, and turn on 2-step verification.");
                }
            }

            Ui.L();
            Ui.Note("Password check: your password never leaves this PC. Only the first 5 characters of its SHA-1 hash are sent");
            Ui.Note("to the free Pwned Passwords service, which returns hundreds of matches that are compared here.");
            while (Ui.AskY("Check a password?"))
            {
                var pw = Ui.AskSecret("Password (hidden):");
                if (pw.Length == 0) break;
                try
                {
                    int n = CheckPassword(pw);
                    if (n == 0) Ui.Ok("Not found in any known breach.");
                    else Ui.L("  " + Ui.R + $"[LEAK] This password appears {n:N0} times in breaches. Stop using it everywhere.");
                }
                catch (Exception ex) { Ui.Fail("Could not reach Pwned Passwords (" + Util.Short(ex.Message, 60) + ")"); }
                pw = null;
            }
        }
    }
}
