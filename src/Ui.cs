using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;

namespace Shadowback
{
    /// <summary>Green-on-black terminal UI.</summary>
    static class Ui
    {
        const string E = "\x1b[";
        public static string G = E + "38;2;0;255;65m";      // matrix green
        public static string D = E + "38;2;0;130;35m";      // dim green
        public static string B = E + "38;2;200;255;210m";   // bright
        public static string R = E + "38;2;255;60;60m";     // red
        public static string A = E + "38;2;255;190;0m";     // amber
        const string Bg = E + "48;2;0;0;0m";
        static bool vt;
        public static bool Plain;   // no animation (test mode)

        public static void Init()
        {
            vt = Native.EnableVT();
            if (!vt) { G = D = B = R = A = ""; }
            Console.OutputEncoding = Encoding.UTF8;
            try { Console.Title = "Shadowback"; } catch { }
            Clear();
        }

        public static void Clear()
        {
            if (Console.IsOutputRedirected) return;
            if (vt) Console.Write(Bg + G + E + "2J" + E + "3J" + E + "H");
            else try { Console.Clear(); } catch { }
        }

        public static void W(string s) => Console.Write(Bg + s + G);
        public static void L(string s = "") => Console.WriteLine(Bg + s + G);

        static int Width { get { try { return Math.Max(60, Console.WindowWidth - 1); } catch { return 100; } } }

        // ---------- digital rain ----------
        public static void Rain(int ms = 2200)
        {
            if (!vt || Plain || Console.IsOutputRedirected) return;
            int w, h;
            try { w = Console.WindowWidth - 1; h = Console.WindowHeight - 1; } catch { return; }
            bool kata = Environment.GetEnvironmentVariable("WT_SESSION") != null;
            var glyphs = kata
                ? Enumerable.Range(0xFF66, 0xFF9D - 0xFF66 + 1).Select(c => (char)c).Concat("0123456789Z:.=*+-<>".ToCharArray()).ToArray()
                : "0123456789ABCDEFZ:.=*+-<>|$#@%&".ToCharArray();
            var rnd = new Random();
            var y = new int[w];
            var speed = new int[w];
            for (int x = 0; x < w; x++) { y[x] = -rnd.Next(h * 2); speed[x] = 1 + rnd.Next(2); }
            Console.Write(E + "?25l");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            int frame = 0;
            while (sw.ElapsedMilliseconds < ms)
            {
                if (Console.KeyAvailable) { Console.ReadKey(true); break; }
                var sb = new StringBuilder(Bg);
                for (int x = 0; x < w; x += 2)
                {
                    if (frame % speed[x] != 0) continue;
                    int row = y[x];
                    if (row >= 0 && row < h) sb.Append(E).Append(row + 1).Append(';').Append(x + 1).Append('H').Append(B).Append(glyphs[rnd.Next(glyphs.Length)]);
                    if (row - 1 >= 0 && row - 1 < h) sb.Append(E).Append(row).Append(';').Append(x + 1).Append('H').Append(G).Append(glyphs[rnd.Next(glyphs.Length)]);
                    int tail = row - 6 - rnd.Next(10);
                    if (tail >= 0 && tail < h) sb.Append(E).Append(tail + 1).Append(';').Append(x + 1).Append('H').Append(D).Append(glyphs[rnd.Next(glyphs.Length)]);
                    int erase = row - 18;
                    if (erase >= 0 && erase < h) sb.Append(E).Append(erase + 1).Append(';').Append(x + 1).Append("H ");
                    y[x]++;
                    if (erase > h) y[x] = -rnd.Next(h);
                }
                Console.Write(sb.ToString());
                frame++;
                Thread.Sleep(28);
            }
            Console.Write(E + "?25h");
            Clear();
        }

        public static void Banner()
        {
            string[] art =
            {
                @" ____  _               _               _                _    ",
                @"/ ___|| |__   __ _  __| | _____      _| |__   __ _  ___| | __",
                @"\___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / / '_ \ / _` |/ __| |/ /",
                @" ___) | | | | (_| | (_| | (_) \ V  V /| |_) | (_| | (__|   < ",
                @"|____/|_| |_|\__,_|\__,_|\___/ \_/\_/ |_.__/ \__,_|\___|_|\_\",
            };
            L();
            foreach (var line in art) L("  " + G + line);
            L();
            Type(D + "  :: tracing the shadows on this machine ::  v" + Version, 6);
            L();
        }

        public static string Version => typeof(Ui).Assembly.GetName().Version.ToString(3);

        public static void Type(string s, int delay = 12)
        {
            if (Plain || !vt) { L(s); return; }
            int i = 0;
            Console.Write(Bg);
            while (i < s.Length)
            {
                if (s[i] == '\x1b') { int m = s.IndexOf('m', i); Console.Write(s.Substring(i, m - i + 1)); i = m + 1; continue; }
                Console.Write(s[i++]);
                if (!Console.KeyAvailable) Thread.Sleep(delay);
            }
            L();
        }

        public static void Header(string title)
        {
            L();
            var t = "── " + title.ToUpperInvariant() + " ";
            L(B + t + D + new string('─', Math.Max(4, Math.Min(Width, 100) - t.Length)));
        }

        public static string Tag(Severity s)
        {
            switch (s)
            {
                case Severity.Critical: return R + "CRITICAL";
                case Severity.High: return A + "HIGH    ";
                case Severity.Medium: return B + "MEDIUM  ";
                case Severity.Low: return G + "LOW     ";
                default: return D + "INFO    ";
            }
        }

        public static void Wrap(string text, int indent, string color)
        {
            int width = Math.Min(Width, 110) - indent;
            var pad = new string(' ', indent);
            var words = (text ?? "").Split(' ');
            var line = new StringBuilder();
            foreach (var w in words)
            {
                if (line.Length + w.Length + 1 > width && line.Length > 0) { L(pad + color + line); line.Clear(); }
                if (line.Length > 0) line.Append(' ');
                line.Append(w);
            }
            if (line.Length > 0) L(pad + color + line);
        }

        /// <summary>Only Y means yes.</summary>
        public static bool AskY(string question)
        {
            W("  " + B + ">> " + G + question + D + "  [Y = yes, any other key = no] ");
            if (Console.IsInputRedirected) { L(D + "no"); return false; }
            var k = Console.ReadKey(true);
            bool yes = k.Key == ConsoleKey.Y;
            L(yes ? B + "Y" : D + "no");
            return yes;
        }

        public static char Key(string prompt)
        {
            W("  " + B + ">> " + G + prompt + " ");
            if (Console.IsInputRedirected) return 'q';
            var k = Console.ReadKey(true);
            L(B + k.KeyChar.ToString().ToUpperInvariant());
            return char.ToLowerInvariant(k.KeyChar);
        }

        public static string Ask(string prompt)
        {
            W("  " + B + ">> " + G + prompt + " " + B);
            var s = Console.ReadLine();
            Console.Write(G);
            return (s ?? "").Trim();
        }

        public static string AskSecret(string prompt)
        {
            W("  " + B + ">> " + G + prompt + " " + B);
            var sb = new StringBuilder();
            while (true)
            {
                var k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); } continue; }
                if (k.KeyChar >= ' ') { sb.Append(k.KeyChar); Console.Write('*'); }
            }
            L();
            return sb.ToString();
        }

        public static void Ok(string s) => L("  " + G + "[ OK ] " + s);
        public static void Fail(string s) => L("  " + R + "[FAIL] " + s);
        public static void Note(string s) => L("  " + D + s);

        public static void Pause()
        {
            if (Console.IsInputRedirected) return;
            W("  " + D + "press any key to continue...");
            Console.ReadKey(true);
            L();
        }
    }
}
