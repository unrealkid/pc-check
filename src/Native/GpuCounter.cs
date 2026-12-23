using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace PcCheck.Native
{
    /// <summary>Загрузка видеокарты по процессам между двумя замерами, из счётчиков Windows.</summary>
    internal sealed class GpuCounter : IDisposable
    {
        private const uint MoreData = 0x800007D2;
        private const int RowSize = 24;

        private static readonly Regex Owner = new Regex(@"^pid_(\d+)_");

        private readonly IntPtr _query;
        private readonly IntPtr _counter;
        private readonly bool _ready;

        public GpuCounter()
        {
            if (PdhOpenQuery(null, IntPtr.Zero, out _query) != 0) return;
            _ready = PdhAddEnglishCounter(_query, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out _counter) == 0
                && PdhCollectQueryData(_query) == 0;
        }

        /// <summary>Средняя загрузка с момента создания. null: у Windows нет таких счётчиков.</summary>
        public Dictionary<int, double> Read()
        {
            if (!_ready || PdhCollectQueryData(_query) != 0) return null;
            uint size = 0;
            if (PdhGetFormattedCounterArray(_counter, 0x200, ref size, out _, IntPtr.Zero) != MoreData) return null;
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                if (PdhGetFormattedCounterArray(_counter, 0x200, ref size, out uint count, buffer) != 0) return null;
                var result = new Dictionary<int, double>();
                for (int i = 0; i < count; i++)
                {
                    IntPtr row = IntPtr.Add(buffer, i * RowSize);
                    Match owner = Owner.Match(Marshal.PtrToStringUni(Marshal.ReadIntPtr(row)) ?? "");
                    uint status = (uint)Marshal.ReadInt32(row, 8);
                    if (!owner.Success || status > 1) continue;
                    int id = int.Parse(owner.Groups[1].Value);
                    double value = BitConverter.Int64BitsToDouble(Marshal.ReadInt64(row, 16));
                    if (!result.TryGetValue(id, out double known) || value > known) result[id] = value;
                }
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        public void Dispose()
        {
            if (_query != IntPtr.Zero) PdhCloseQuery(_query);
        }

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhOpenQueryW")]
        private static extern uint PdhOpenQuery(string source, IntPtr user, out IntPtr query);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhAddEnglishCounterW")]
        private static extern uint PdhAddEnglishCounter(IntPtr query, string path, IntPtr user, out IntPtr counter);

        [DllImport("pdh.dll")]
        private static extern uint PdhCollectQueryData(IntPtr query);

        [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhGetFormattedCounterArrayW")]
        private static extern uint PdhGetFormattedCounterArray(IntPtr counter, uint format, ref uint size, out uint count, IntPtr buffer);

        [DllImport("pdh.dll")]
        private static extern uint PdhCloseQuery(IntPtr query);
    }
}
