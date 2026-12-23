using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Native
{
    /// <summary>Таблицы TCP, сеансы входа и недавние адреса из функций Windows.</summary>
    internal static class SystemTables
    {
        public static List<ConnectionFact> Tcp()
        {
            var result = new List<ConnectionFact>();
            ReadTcp(2, 24, result);
            ReadTcp(23, 56, result);
            return result;
        }

        private static void ReadTcp(int family, int rowSize, List<ConnectionFact> result)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 5, 0);
            for (int attempt = 0; attempt < 5; attempt++)
            {
                size += 4096;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint code = GetExtendedTcpTable(buffer, ref size, false, family, 5, 0);
                    if (code == 122) continue;
                    if (code != 0) throw new Win32Exception((int)code);
                    int count = Marshal.ReadInt32(buffer);
                    for (int i = 0; i < count; i++)
                        AddRow(IntPtr.Add(buffer, 4 + i * rowSize), family == 2, result);
                    return;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            throw new InvalidOperationException(T("Таблица соединений меняется быстрее, чем читается"));
        }

        private static void AddRow(IntPtr row, bool v4, List<ConnectionFact> result)
        {
            int state = Marshal.ReadInt32(row, v4 ? 0 : 48);
            if (state != 2 && state != 5) return;
            result.Add(new ConnectionFact
            {
                Listening = state == 2,
                LocalAddress = ReadAddress(row, v4 ? 4 : 0, v4),
                LocalPort = ReadPort(row, v4 ? 8 : 20),
                RemoteAddress = ReadAddress(row, v4 ? 12 : 24, v4),
                RemotePort = ReadPort(row, v4 ? 16 : 44),
                ProcessId = Marshal.ReadInt32(row, v4 ? 20 : 52),
            });
        }

        private static string ReadAddress(IntPtr row, int offset, bool v4)
        {
            var bytes = new byte[v4 ? 4 : 16];
            Marshal.Copy(IntPtr.Add(row, offset), bytes, 0, bytes.Length);
            var address = new IPAddress(bytes);
            return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
        }

        private static int ReadPort(IntPtr row, int offset) =>
            (Marshal.ReadByte(row, offset) << 8) | Marshal.ReadByte(row, offset + 1);

        public static List<SessionFact> Sessions()
        {
            var result = new List<SessionFact>();
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out IntPtr list, out int count))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                int size = Marshal.SizeOf(typeof(SessionInfo));
                for (int i = 0; i < count; i++)
                {
                    var info = (SessionInfo)Marshal.PtrToStructure(IntPtr.Add(list, i * size), typeof(SessionInfo));
                    string user = QueryText(info.Id, 5);
                    bool active = info.State == 0, remote = QueryShort(info.Id, 16) == 2;
                    // Без имени живут служебные сеансы. Работающий удалённый терять нельзя, даже если имени Windows не назвала.
                    if (string.IsNullOrEmpty(user) && !(active && remote)) continue;
                    result.Add(new SessionFact
                    {
                        Id = info.Id,
                        User = string.IsNullOrEmpty(user) ? T("имя неизвестно") : user,
                        Active = active,
                        Remote = remote,
                        ClientName = QueryText(info.Id, 10),
                        ClientAddress = QueryAddress(info.Id),
                    });
                }
            }
            finally
            {
                WTSFreeMemory(list);
            }
            return result;
        }

        private static string QueryText(int session, int what)
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, what, out IntPtr buffer, out _)) return null;
            try { return Marshal.PtrToStringUni(buffer); }
            finally { WTSFreeMemory(buffer); }
        }

        private static int QueryShort(int session, int what)
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, what, out IntPtr buffer, out _)) return -1;
            try { return Marshal.ReadInt16(buffer); }
            finally { WTSFreeMemory(buffer); }
        }

        private static string QueryAddress(int session)
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, 14, out IntPtr buffer, out int length)) return null;
            try
            {
                if (length < 24 || Marshal.ReadInt32(buffer) != (int)AddressFamily.InterNetwork) return null;
                var bytes = new byte[4];
                Marshal.Copy(IntPtr.Add(buffer, 6), bytes, 0, 4);
                return new IPAddress(bytes).ToString();
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }

        /// <summary>Имена сайтов, которые компьютер недавно запрашивал: то же, что показывает ipconfig /displaydns.</summary>
        public static List<string> DnsNames()
        {
            if (!DnsGetCacheDataTable(out IntPtr entry)) throw new InvalidOperationException(T("Windows не отдала список недавних адресов"));
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (entry != IntPtr.Zero)
            {
                IntPtr next = Marshal.ReadIntPtr(entry), name = Marshal.ReadIntPtr(entry, IntPtr.Size);
                if (name != IntPtr.Zero) names.Add(Marshal.PtrToStringUni(name));
                DnsFree(name, 0);
                DnsFree(entry, 0);
                entry = next;
            }
            return new List<string>(names);
        }

        /// <summary>Не даёт подсунуть чужую DLL рядом с программой, запущенной от администратора.</summary>
        public static void LoadLibrariesFromSystemOnly() => SetDefaultDllDirectories(0x800);

        [StructLayout(LayoutKind.Sequential)]
        private struct SessionInfo
        {
            public int Id;
            public IntPtr Station;
            public int State;
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int what, out IntPtr buffer, out int length);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [DllImport("dnsapi.dll")]
        private static extern bool DnsGetCacheDataTable(out IntPtr first);

        [DllImport("dnsapi.dll")]
        private static extern void DnsFree(IntPtr data, int kind);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetDefaultDllDirectories(uint flags);
    }
}
