using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace PcCheck.Native
{
    /// <summary>
    /// Какой код лежит в памяти чужого процесса: файлы и куски без файла.
    /// Читается только карта памяти, не её содержимое, поэтому прав нужно меньше, чем диспетчеру задач.
    /// </summary>
    internal sealed class ProcessMemory
    {
        private const uint QueryInformation = 0x400;
        private const uint Committed = 0x1000, Image = 0x1000000;
        private const uint Executable = 0xF0, Guard = 0x100;

        /// <summary>Обновление на ходу переименовывает файл работающей программы: explorer.exe.old, $$DeleteMe.explorer.exe.01dc.0, C:\Config.Msi\1a2b.rbf. Файлы .mui хранят только надписи.</summary>
        private static readonly Regex ProgramFile = new Regex(@"\.exe(?!\.mui$)([.~][^\\]*)?$|\\Config\.Msi\\[^\\]+\.rbf$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private ProcessMemory() { }

        /// <summary>Все исполняемые файлы, которые загружены в процесс.</summary>
        public List<string> Images { get; } = new List<string>();

        /// <summary>Есть ли в памяти файл самой программы. Если его выгрузили, под её именем работает другой код.</summary>
        public bool HasOwnImage { get; private set; }

        /// <summary>Сколько байт кода не принадлежит ни одному файлу.</summary>
        public long LooseCode { get; private set; }

        /// <summary>null: Windows не дала посмотреть, или процесс уже закрылся.</summary>
        public static ProcessMemory Read(int processId)
        {
            IntPtr process = OpenProcess(QueryInformation, false, processId);
            if (process == IntPtr.Zero) return null;
            try
            {
                var result = new ProcessMemory();
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                IntPtr address = IntPtr.Zero, lastImage = new IntPtr(-1);
                var size = new IntPtr(Marshal.SizeOf(typeof(Region)));
                while (VirtualQueryEx(process, address, out Region region, size) != IntPtr.Zero)
                {
                    if (region.State == Committed && region.Type == Image && region.Allocation != lastImage)
                    {
                        lastImage = region.Allocation;
                        var text = new StringBuilder(4096);
                        if (GetMappedFileName(process, region.Base, text, text.Capacity) != 0) names.Add(text.ToString());
                    }
                    else if (region.State == Committed && region.Type != Image && (region.Protect & Executable) != 0 && (region.Protect & Guard) == 0)
                        result.LooseCode += region.Size.ToInt64();

                    long next = region.Base.ToInt64() + region.Size.ToInt64();
                    if (next <= address.ToInt64()) break;
                    address = new IntPtr(next);
                }
                if (names.Count == 0) return null;

                result.Images.AddRange(names.Select(Readable));
                result.HasOwnImage = names.Any(IsProgramFile)
                    || result.Images.Contains(Long(ProcessTables.Path(processId)), StringComparer.OrdinalIgnoreCase);
                return result;
            }
            finally
            {
                CloseHandle(process);
            }
        }

        internal static bool IsProgramFile(string path) => ProgramFile.IsMatch(path);

        /// <summary>Обычный путь вместо внутреннего. Короткие имена вида DOWNLO~1 раскрываются: иначе не видно, что это за папка.</summary>
        private static string Readable(string native)
        {
            const string network = @"\Device\Mup\";
            if (native.StartsWith(network, StringComparison.OrdinalIgnoreCase)) return @"\\" + native.Substring(network.Length);
            return Long(ProcessTables.FromDevice(native) ?? native);
        }

        private static string Long(string path)
        {
            if (path == null || path.IndexOf('~') < 0) return path;
            var text = new StringBuilder(32768);
            return GetLongPathName(path, text, text.Capacity) == 0 ? path : text.ToString();
        }

        /// <summary>Процесс, который Windows сама закрывает от всех, даже от администратора: антивирус, вход в систему.</summary>
        public static bool IsProtected(int processId)
        {
            IntPtr process = OpenProcess(0x1000, false, processId);
            if (process == IntPtr.Zero) return false;
            try
            {
                return NtQueryInformationProcess(process, 61, out byte level, 1, IntPtr.Zero) == 0 && level != 0;
            }
            finally
            {
                CloseHandle(process);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Region
        {
            public IntPtr Base;
            public IntPtr Allocation;
            public uint AllocationProtect;
            public IntPtr Size;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address, out Region region, IntPtr size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "K32GetMappedFileNameW", SetLastError = true)]
        private static extern int GetMappedFileName(IntPtr process, IntPtr address, StringBuilder text, int size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetLongPathNameW", SetLastError = true)]
        private static extern int GetLongPathName(string path, StringBuilder text, int size);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr process, int what, out byte level, int size, IntPtr needed);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
