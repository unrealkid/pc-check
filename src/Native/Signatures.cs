using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using PcCheck.Model;

namespace PcCheck.Native
{
    /// <summary>
    /// Проверка цифровой подписи: сначала внутри файла, затем в каталогах Windows,
    /// где подписана большая часть системных файлов. В сеть за списками отзыва не ходит.
    /// </summary>
    internal static class Signatures
    {
        private static readonly Guid GenericVerify = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint TrustNoSignature = 0x800B0100;
        private const uint TrustFormUnknown = 0x800B0003;
        private const uint TrustProviderUnknown = 0x800B0001;
        private const uint TrustBadDigest = 0x80096010;
        private const uint FileUnreadable = 0x80092003;

        public static Signature Verify(string path, out string signer)
        {
            signer = null;
            uint code = VerifyEmbedded(path);
            if (code == 0)
            {
                signer = SignerName(path);
                return Signature.Valid;
            }

            if (code == TrustNoSignature || code == TrustFormUnknown || code == TrustProviderUnknown)
                return VerifyByCatalog(path, out signer);

            if (code == TrustBadDigest)
            {
                // Системный файл с устаревшей встроенной подписью может быть подтверждён каталогом.
                if (VerifyByCatalog(path, out signer) == Signature.Valid) return Signature.Valid;
                signer = SignerName(path);
                return Signature.Changed;
            }

            if (code == FileUnreadable) return Signature.Unknown;
            signer = SignerName(path);
            return Signature.Untrusted;
        }

        private static uint VerifyEmbedded(string path)
        {
            var file = new FileInfoData { Size = (uint)Marshal.SizeOf(typeof(FileInfoData)), Path = path };
            IntPtr info = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FileInfoData)));
            try
            {
                Marshal.StructureToPtr(file, info, false);
                return RunVerify(1, info);
            }
            finally
            {
                Marshal.DestroyStructure(info, typeof(FileInfoData));
                Marshal.FreeHGlobal(info);
            }
        }

        private static Signature VerifyByCatalog(string path, out string signer)
        {
            signer = null;
            using (SafeFileHandle file = OpenForRead(path))
            {
                if (file.IsInvalid) return Signature.Unknown;
                foreach (string algorithm in new[] { "SHA256", "SHA1" })
                {
                    if (!CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) continue;
                    try
                    {
                        string catalog = FindCatalog(admin, file, out byte[] hash);
                        if (catalog == null) continue;
                        uint code = VerifyMember(admin, catalog, path, file, hash);
                        if (code != 0) continue;
                        signer = SignerName(catalog);
                        return Signature.Valid;
                    }
                    finally
                    {
                        CryptCATAdminReleaseContext(admin, 0);
                    }
                }
            }
            return Signature.NotSigned;
        }

        private static string FindCatalog(IntPtr admin, SafeFileHandle file, out byte[] hash)
        {
            uint length = 0;
            hash = null;
            CryptCATAdminCalcHashFromFileHandle2(admin, file, ref length, null, 0);
            if (length == 0) return null;
            hash = new byte[length];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref length, hash, 0)) return null;

            IntPtr previous = IntPtr.Zero;
            IntPtr found = CryptCATAdminEnumCatalogFromHash(admin, hash, length, 0, ref previous);
            if (found == IntPtr.Zero) return null;
            try
            {
                var info = new CatalogInfo { Size = (uint)Marshal.SizeOf(typeof(CatalogInfo)) };
                return CryptCATCatalogInfoFromContext(found, ref info, 0) ? info.Path : null;
            }
            finally
            {
                CryptCATAdminReleaseCatalogContext(admin, found, 0);
            }
        }

        private static uint VerifyMember(IntPtr admin, string catalog, string path, SafeFileHandle file, byte[] hash)
        {
            IntPtr hashPointer = Marshal.AllocHGlobal(hash.Length);
            IntPtr info = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(CatalogMember)));
            try
            {
                Marshal.Copy(hash, 0, hashPointer, hash.Length);
                var member = new CatalogMember
                {
                    Size = (uint)Marshal.SizeOf(typeof(CatalogMember)),
                    CatalogPath = catalog,
                    MemberTag = BitConverter.ToString(hash).Replace("-", ""),
                    MemberPath = path,
                    MemberFile = file.DangerousGetHandle(),
                    Hash = hashPointer,
                    HashLength = (uint)hash.Length,
                    Admin = admin,
                };
                Marshal.StructureToPtr(member, info, false);
                return RunVerify(2, info);
            }
            finally
            {
                Marshal.DestroyStructure(info, typeof(CatalogMember));
                Marshal.FreeHGlobal(info);
                Marshal.FreeHGlobal(hashPointer);
            }
        }

        private static uint RunVerify(uint choice, IntPtr info)
        {
            var data = new TrustData
            {
                Size = (uint)Marshal.SizeOf(typeof(TrustData)),
                UiChoice = 2,
                RevocationChecks = 0,
                UnionChoice = choice,
                Info = info,
                StateAction = 1,
                ProviderFlags = 0x1000 | 0x10,
            };
            Guid action = GenericVerify;
            uint result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            data.StateAction = 2;
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            return result;
        }

        private static string SignerName(string path)
        {
            try
            {
                using (var certificate = new X509Certificate2(path))
                    return certificate.GetNameInfo(X509NameType.SimpleName, false);
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                return null;
            }
        }

        private static SafeFileHandle OpenForRead(string path) =>
            CreateFile(path, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FileInfoData
        {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr File;
            public IntPtr KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CatalogMember
        {
            public uint Size;
            public uint CatalogVersion;
            [MarshalAs(UnmanagedType.LPWStr)] public string CatalogPath;
            [MarshalAs(UnmanagedType.LPWStr)] public string MemberTag;
            [MarshalAs(UnmanagedType.LPWStr)] public string MemberPath;
            public IntPtr MemberFile;
            public IntPtr Hash;
            public uint HashLength;
            public IntPtr CatalogContext;
            public IntPtr Admin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            public uint Size;
            public IntPtr PolicyCallback;
            public IntPtr SipClient;
            public uint UiChoice;
            public uint RevocationChecks;
            public uint UnionChoice;
            public IntPtr Info;
            public uint StateAction;
            public IntPtr StateData;
            public IntPtr UrlReference;
            public uint ProviderFlags;
            public uint UiContext;
            public IntPtr SignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CatalogInfo
        {
            public uint Size;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
        }

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref uint length, byte[] hash, uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint length, uint flags, ref IntPtr previous);

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CatalogInfo info, uint flags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    }
}
