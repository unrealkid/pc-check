using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace PcCheck.Native
{
    /// <summary>Пути, процессорное время и загрузка видеокарты по процессам.</summary>
    internal static class ProcessTables
    {
        private const int LengthMismatch = unchecked((int)0xC0000004);

        /// <summary>Тактов в миллисекунду, или 0, когда Windows не назвала частоту.</summary>
        private static readonly long CyclesPerMillisecond = 1000L * (Registry.GetValue(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "~MHz", 0) as int? ?? 0);

        private static Dictionary<string, string> _drives = new Dictionary<string, string>();

        public static string Path(int processId) => PathByHandle(processId) ?? PathByNumber(processId);

        private static string PathByHandle(int processId)
        {
            IntPtr process = OpenProcess(0x1000, false, processId);
            if (process == IntPtr.Zero) return null;
            try
            {
                var text = new StringBuilder(32768);
                int length = text.Capacity;
                return QueryFullProcessImageName(process, 0, text, ref length) ? PathForm.FromKernel(text.ToString()) : null;
            }
            finally
            {
                CloseHandle(process);
            }
        }

        /// <summary>Работает и без прав администратора: Windows отдаёт путь чужого процесса по одному номеру.</summary>
        private static string PathByNumber(int processId)
        {
            const int capacity = 32766;
            IntPtr text = Marshal.AllocHGlobal(capacity);
            try
            {
                var request = new ProcessImageRequest { ProcessId = new IntPtr(processId), MaximumLength = capacity, Buffer = text };
                if (NtQueryImage(88, ref request, Marshal.SizeOf(typeof(ProcessImageRequest)), IntPtr.Zero) != 0 || request.Length == 0) return null;
                return FromDevice(Marshal.PtrToStringUni(text, request.Length / 2));
            }
            finally
            {
                Marshal.FreeHGlobal(text);
            }
        }

        /// <summary>Команда, которой запущен процесс. null: Windows не дала прочитать или процесс уже закрылся.</summary>
        public static string CommandLine(int processId)
        {
            const int commandLine = 60;
            IntPtr process = OpenProcess(0x1000, false, processId);
            if (process == IntPtr.Zero) return null;
            try
            {
                NtQueryInformationProcess(process, commandLine, IntPtr.Zero, 0, out int size);
                if (size <= 0) return null;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (NtQueryInformationProcess(process, commandLine, buffer, size, out _) != 0) return null;
                    int length = (ushort)Marshal.ReadInt16(buffer);
                    return length == 0 ? null : Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, IntPtr.Size), length / 2);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                CloseHandle(process);
            }
        }

        /// <summary>Внутреннее имя диска вида \Device\HarddiskVolume3 меняет на букву.</summary>
        public static string FromDevice(string native)
        {
            // Диска могло не быть при прошлом чтении: наблюдение работает неделями, а флешку вставили сейчас.
            return Translate(native, _drives) ?? Translate(native, _drives = ReadDrives());
        }

        private static string Translate(string native, Dictionary<string, string> drives)
        {
            string device = drives.Keys.FirstOrDefault(d => native.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase));
            return device == null ? null : PathForm.FromKernel(drives[device] + native.Substring(device.Length));
        }

        private static Dictionary<string, string> ReadDrives()
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string drive in Environment.GetLogicalDrives().Select(d => d.TrimEnd('\\')))
            {
                var target = new StringBuilder(1024);
                if (QueryDosDevice(drive, target, target.Capacity) != 0) result[target.ToString()] = drive;
            }
            return result;
        }

        /// <summary>
        /// Сколько процессорного времени набрал каждый процесс, в долях по 100 нс. Считается по тактам:
        /// время Windows начисляет по щелчкам таймера, и занятая программа получает иногда вдвое меньше, чем отработала.
        /// </summary>
        public static Dictionary<int, long> Times()
        {
            int size = 1 << 20;
            while (true)
            {
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    int code = NtQuerySystemInformation(5, buffer, size, out int needed);
                    if (code == LengthMismatch)
                    {
                        size = Math.Max(size * 2, needed + 65536);
                        continue;
                    }
                    if (code != 0) throw new Win32Exception(RtlNtStatusToDosError(code));
                    return ReadTimes(buffer);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        private static Dictionary<int, long> ReadTimes(IntPtr row)
        {
            const int cycles = 24, userTime = 40, kernelTime = 48;
            int processId = IntPtr.Size == 8 ? 80 : 68;
            var result = new Dictionary<int, long>();
            while (true)
            {
                result[Marshal.ReadIntPtr(row, processId).ToInt32()] = CyclesPerMillisecond > 0
                    ? (long)(Marshal.ReadInt64(row, cycles) * (10000.0 / CyclesPerMillisecond))
                    : Marshal.ReadInt64(row, userTime) + Marshal.ReadInt64(row, kernelTime);
                int next = Marshal.ReadInt32(row);
                if (next == 0) return result;
                row = IntPtr.Add(row, next);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessImageRequest
        {
            public IntPtr ProcessId;
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [DllImport("ntdll.dll", EntryPoint = "NtQuerySystemInformation")]
        private static extern int NtQueryImage(int what, ref ProcessImageRequest request, int size, IntPtr needed);

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int what, IntPtr buffer, int size, out int needed);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr process, int what, IntPtr buffer, int size, out int needed);

        [DllImport("ntdll.dll")]
        private static extern int RtlNtStatusToDosError(int status);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryDosDeviceW", SetLastError = true)]
        private static extern int QueryDosDevice(string name, StringBuilder target, int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder text, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
