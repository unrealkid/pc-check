using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;

namespace PcCheck.Watch
{
    /// <summary>Что видно на компьютере в одно мгновение.</summary>
    internal sealed class WatchSample
    {
        public DateTime When { get; set; }

        /// <summary>Сколько времени никто не трогал мышь и клавиатуру.</summary>
        public TimeSpan Idle { get; set; }

        /// <summary>Номер процесса, чьё окно сейчас впереди.</summary>
        public int Front { get; set; }

        /// <summary>Номера работающих процессов и файлы их программ.</summary>
        public Dictionary<int, string> Programs { get; set; } = new Dictionary<int, string>();

        /// <summary>Номера, которых в прошлый раз не было.</summary>
        public HashSet<int> Fresh { get; set; } = new HashSet<int>();

        public List<ConnectionFact> Connections { get; set; } = new List<ConnectionFact>();

        /// <summary>Имена сайтов, которые недавно спрашивали программы. null: в этот раз не смотрели.</summary>
        public List<string> DnsNames { get; set; }

        /// <summary>Экран заблокирован.</summary>
        public bool Locked { get; set; }

        public List<SessionFact> Sessions { get; set; } = new List<SessionFact>();

        /// <summary>Нагрузка в процентах от всего компьютера. null: в этот раз не измеряли.</summary>
        public Dictionary<int, double> Cpu { get; set; }

        /// <summary>null и тогда, когда Windows не отдала данные о видеокарте.</summary>
        public Dictionary<int, double> Gpu { get; set; }

        /// <summary>Чего в этих показаниях не хватает: готовая фраза. null: всё на месте.</summary>
        public string Problem { get; set; }
    }

    /// <summary>Снимает показания с Windows. Нагрузка меряется реже остального: на это уходит больше сил.</summary>
    internal sealed class WatchSampler : IDisposable
    {
        private const int SamplesPerLoad = 5;

        private readonly Dictionary<int, string> _paths = new Dictionary<int, string>();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private Dictionary<int, long> _last = new Dictionary<int, long>();
        private Dictionary<int, long> _loadStart;
        private GpuCounter _gpu;
        private int _turn;

        public WatchSample Take()
        {
            Dictionary<int, long> times = ProcessTables.Times();
            var sample = new WatchSample { When = DateTime.Now, Idle = Idle(), Front = Front(), Locked = ScreenLock.IsLocked(), Connections = SystemTables.Tcp(), Sessions = SystemTables.Sessions() };

            foreach (int gone in _paths.Keys.Where(id => !times.ContainsKey(id)).ToList()) _paths.Remove(gone);
            foreach (int id in times.Keys.Where(i => i > 4))
            {
                // Время процессора не убывает. Стало меньше: номер достался уже другой программе.
                bool reborn = _last.TryGetValue(id, out long before) && times[id] < before;
                if (!reborn && _paths.TryGetValue(id, out string known) && known != null) continue;
                // Путь не отдался сразу: спросим ещё раз при следующем замере. Совсем без пути живут только части ядра.
                if ((_paths[id] = ProcessTables.Path(id)) != null) sample.Fresh.Add(id);
            }
            foreach (int id in _paths.Keys.Where(i => _paths[i] != null && !OwnProgram.Is(_paths[i]))) sample.Programs[id] = _paths[id];
            _last = times;

            if (_turn++ % SamplesPerLoad == 0)
            {
                MeasureLoad(sample, times);
                try
                {
                    sample.DnsNames = SystemTables.DnsNames();
                }
                catch (InvalidOperationException error)
                {
                    // Службу «DNS-клиент» отключают и твики, и вирусы. Остальные показания от неё не зависят.
                    sample.Problem = error.Message;
                }
            }
            return sample;
        }

        private void MeasureLoad(WatchSample sample, Dictionary<int, long> times)
        {
            if (_loadStart != null)
            {
                double available = Math.Max(1, _clock.Elapsed.TotalSeconds * 1e7 * Environment.ProcessorCount);
                sample.Cpu = times.Keys.Where(_loadStart.ContainsKey).ToDictionary(id => id, id => Math.Min(100, Math.Max(0, times[id] - _loadStart[id]) / available * 100));
                sample.Gpu = _gpu.Read();
            }
            _gpu?.Dispose();
            _gpu = new GpuCounter();
            _loadStart = times;
            _clock.Restart();
        }

        private static TimeSpan Idle()
        {
            var input = new LastInput { Size = Marshal.SizeOf(typeof(LastInput)) };
            if (!GetLastInputInfo(ref input)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - input.Time));
        }

        private static int Front()
        {
            GetWindowThreadProcessId(GetForegroundWindow(), out int id);
            return id;
        }

        public void Dispose() => _gpu?.Dispose();

        [StructLayout(LayoutKind.Sequential)]
        private struct LastInput
        {
            public int Size;
            public uint Time;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool GetLastInputInfo(ref LastInput input);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern int GetWindowThreadProcessId(IntPtr window, out int processId);
    }
}
