using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PcCheck.Native
{
    /// <summary>Программы из пакетов Windows (Microsoft Store): подписан весь пакет, а не каждый файл.</summary>
    internal static class StorePackages
    {
        public const string SignatureFile = "AppxSignature.p7x";

        private const uint AliasTag = 0x8000001B;

        /// <summary>Папка пакета. Только защищённое место: в свою папку WindowsApps вирус мог бы положить чужую подпись.</summary>
        public static string RootOf(string path)
        {
            string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + "\\";
            if (!path.StartsWith(home, StringComparison.OrdinalIgnoreCase)) return null;
            int end = path.IndexOf('\\', home.Length);
            return end < 0 ? null : path.Substring(0, end);
        }

        /// <summary>Настоящий файл за псевдонимом из AppData\Local\Microsoft\WindowsApps. null: это не псевдоним.</summary>
        public static string AliasTarget(string path)
        {
            using (SafeFileHandle file = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
            {
                if (file.IsInvalid) return null;
                var data = new byte[16384];
                if (!DeviceIoControl(file, 0x000900A8, IntPtr.Zero, 0, data, data.Length, out int length, IntPtr.Zero)) return null;
                if (length < 12 || BitConverter.ToUInt32(data, 0) != AliasTag) return null;
                string[] parts = Encoding.Unicode.GetString(data, 12, length - 12).Split('\0');
                return parts.Length > 2 && parts[2].IndexOf(":\\", StringComparison.Ordinal) == 1 ? parts[2] : null;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateFileW", SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle file, uint code, IntPtr input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);
    }
}
