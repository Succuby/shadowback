using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace Shadowback
{
    static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int n);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetConsoleMode(IntPtr h, out uint m);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleMode(IntPtr h, uint m);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool MoveFileEx(string from, string to, int flags);
        public const int MOVEFILE_DELAY_UNTIL_REBOOT = 4;

        public static bool EnableVT()
        {
            var h = GetStdHandle(-11);
            if (!GetConsoleMode(h, out var m)) return false;
            return SetConsoleMode(h, m | 0x0004 | 0x0001);
        }
    }

    enum SigState { Signed, Unsigned, Invalid, Missing }

    class SigInfo
    {
        public SigState State;
        public string Signer = "";
        public bool Trusted => State == SigState.Signed;
    }

    /// <summary>Authenticode check: embedded signature first, then the Windows catalog.</summary>
    static class Sig
    {
        static readonly Dictionary<string, SigInfo> cache = new Dictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        static readonly Guid GenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        class WINTRUST_FILE_INFO
        {
            public uint cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
            public string pcwszFilePath;
            public IntPtr hFile = IntPtr.Zero;
            public IntPtr pgKnownSubject = IntPtr.Zero;
        }

        [StructLayout(LayoutKind.Sequential)]
        class WINTRUST_DATA
        {
            public uint cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
            public IntPtr pPolicyCallbackData = IntPtr.Zero;
            public IntPtr pSIPClientData = IntPtr.Zero;
            public uint dwUIChoice = 2;          // WTD_UI_NONE
            public uint fdwRevocationChecks = 0;
            public uint dwUnionChoice = 1;       // WTD_CHOICE_FILE
            public IntPtr pFile;
            public uint dwStateAction = 0;
            public IntPtr hWVTStateData = IntPtr.Zero;
            public IntPtr pwszURLReference = IntPtr.Zero;
            public uint dwProvFlags = 0x10 | 0x1000; // no revocation, cache-only URL retrieval
            public uint dwUIContext = 0;
            public IntPtr pSignatureSettings = IntPtr.Zero;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, WINTRUST_DATA data);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminAcquireContext2(out IntPtr h, IntPtr sub, [MarshalAs(UnmanagedType.LPWStr)] string alg, IntPtr policy, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr h, IntPtr hFile, ref uint cb, byte[] hash, uint flags);
        [DllImport("wintrust.dll", SetLastError = true)]
        static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr h, byte[] hash, uint cb, uint flags, IntPtr prev);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr h, IntPtr info, uint flags);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr h, uint flags);

        public static SigInfo Check(string path)
        {
            if (string.IsNullOrEmpty(path)) return new SigInfo { State = SigState.Missing };
            if (cache.TryGetValue(path, out var c)) return c;
            var info = new SigInfo();
            try
            {
                if (!File.Exists(path)) info.State = SigState.Missing;
                else
                {
                    uint r = Verify(path);
                    if (r == 0) { info.State = SigState.Signed; info.Signer = Signer(path); }
                    else if (InCatalog(path)) { info.State = SigState.Signed; info.Signer = "Microsoft Windows (catalog)"; }
                    else if (r == 0x800B0100 || r == 0x800B0003 || r == 0x800B0001) info.State = SigState.Unsigned;
                    else info.State = SigState.Invalid;
                }
            }
            catch { info.State = SigState.Unsigned; }
            cache[path] = info;
            return info;
        }

        static uint Verify(string path)
        {
            var fi = new WINTRUST_FILE_INFO { pcwszFilePath = path };
            IntPtr pFi = Marshal.AllocHGlobal(Marshal.SizeOf(fi));
            try
            {
                Marshal.StructureToPtr(fi, pFi, false);
                var data = new WINTRUST_DATA { pFile = pFi };
                return WinVerifyTrust(new IntPtr(-1), GenericVerifyV2, data);
            }
            finally { Marshal.FreeHGlobal(pFi); }
        }

        static bool InCatalog(string path)
        {
            foreach (var alg in new[] { "SHA256", "SHA1" })
            {
                if (!CryptCATAdminAcquireContext2(out var h, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
                try
                {
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        uint cb = 0;
                        var hf = fs.SafeFileHandle.DangerousGetHandle();
                        CryptCATAdminCalcHashFromFileHandle2(h, hf, ref cb, null, 0);
                        if (cb == 0) continue;
                        var hash = new byte[cb];
                        if (!CryptCATAdminCalcHashFromFileHandle2(h, hf, ref cb, hash, 0)) continue;
                        var cat = CryptCATAdminEnumCatalogFromHash(h, hash, cb, 0, IntPtr.Zero);
                        if (cat != IntPtr.Zero) { CryptCATAdminReleaseCatalogContext(h, cat, 0); return true; }
                    }
                }
                catch { }
                finally { CryptCATAdminReleaseContext(h, 0); }
            }
            return false;
        }

        static string Signer(string path)
        {
            try
            {
                var subj = X509Certificate.CreateFromSignedFile(path).Subject;
                int i = subj.IndexOf("CN=", StringComparison.Ordinal);
                if (i < 0) return subj;
                var rest = subj.Substring(i + 3);
                if (rest.StartsWith("\"")) { int q = rest.IndexOf('"', 1); return q > 0 ? rest.Substring(1, q - 1) : rest; }
                int comma = rest.IndexOf(',');
                return comma > 0 ? rest.Substring(0, comma) : rest;
            }
            catch { return "signed"; }
        }
    }
}
