using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using Microsoft.Win32;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class ProcessCollector
    {
        private const int SampleSeconds = 6;

        /// <summary>Части ядра Windows: файла у них нет, поэтому и показывать нечего.</summary>
        private static readonly HashSet<string> Kernel = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Registry", "Memory Compression", "MemCompression", "Secure System", "vmmem", "vmmemWSL" };

        public static void Processes(Snapshot snapshot, FileInspector files)
        {
            var rows = new List<Tuple<ManagementBaseObject, string>>();
            var unseen = new Dictionary<int, string>();
            foreach (ManagementBaseObject row in Wmi.Query("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process"))
            {
                int id = Convert.ToInt32(row["ProcessId"]);
                if (id == 0 || id == 4) continue;
                // Первым спрашиваем ядро: свой путь в памяти, откуда его берёт WMI, программа может переписать.
                string path = ProcessTables.Path(id) ?? PathForm.Plain(row["ExecutablePath"] as string);
                if (OwnProgram.Is(path)) continue;
                string name = row["Name"] as string ?? "";
                if (path == null && !Kernel.Contains(name)) unseen[id] = name;
                rows.Add(Tuple.Create(row, path));
            }
            // Программа могла закрыться, пока читали список: её путь уже не узнать, и скрытой она не была.
            Dictionary<int, long> alive = unseen.Count == 0 ? null : ProcessTables.Times();
            List<string> hidden = unseen.Where(u => alive.ContainsKey(u.Key)).Select(u => u.Value).Distinct().ToList();

            List<string> payloads = rows.Select(r =>
            {
                CommandLines.Split(r.Item1["CommandLine"] as string, LocalFiles.Exists, out _, out string arguments);
                return CommandLines.Payload(r.Item1["Name"] as string, arguments);
            }).ToList();
            files.Warm(rows.Select(r => r.Item2).Concat(payloads));
            snapshot.Processes = rows.Select((r, i) => new ProcessFact
            {
                Payload = files.Get(payloads[i]),
                Id = Convert.ToInt32(r.Item1["ProcessId"]),
                ParentId = Convert.ToInt32(r.Item1["ParentProcessId"]),
                Name = r.Item1["Name"] as string ?? "",
                CommandLine = r.Item1["CommandLine"] as string,
                Started = Wmi.Date(r.Item1["CreationDate"]),
                File = files.Get(r.Item2),
            }).ToList();
            foreach (ProcessFact process in snapshot.Processes) MinerWords.Look(process.File);

            if (hidden.Count > 0)
                snapshot.Note("processes", F($"Windows не показала, откуда запущены: {Checks.Words.List(hidden)}"));
        }

        public static void Hidden(Snapshot snapshot, FileInspector files)
        {
            List<int> found = HiddenProcesses.Find(() => ProcessTables.Times().Keys, out List<int> closed);
            snapshot.HiddenProcesses = found.Select(id =>
            {
                FileFacts file = files.Get(ProcessTables.Path(id));
                return new ProcessFact { Id = id, Name = file == null ? null : Checks.Judgement.FileName(file.Path), File = file };
            }).ToList();
            if (closed.Count > 0)
            {
                string names = Checks.Words.List(closed.Select(id => ProcessTables.Path(id) is string path ? Checks.Judgement.FileName(path) : F($"номер {id}")).Distinct().ToList());
                snapshot.Note("hidden", F($"Не из общего списка, а рассмотреть Windows не дала: {names}. Чаще всего это уже закрытые программы"));
            }

            // Невидимка r77 вычёркивает свои записи из списков реестра, но по точному имени они открываются.
            const string software = @"SOFTWARE\", settings = "$77config", loader = "$77stager";
            foreach (bool view32 in new[] { false, true })
            {
                // Закрытый раздел с таким именем тоже улика: открыть его не дали, но он есть.
                bool locked = false;
                using (RegistryKey key = Hives.OpenMachine(software + settings, view32, _ => locked = true))
                    if (key != null || locked) snapshot.RootkitTraces.Add(F($@"Раздел реестра: HKLM\{software + settings}"));
                locked = false;
                using (RegistryKey key = Hives.OpenMachine(software + loader, view32, _ => locked = true))
                using (RegistryKey parent = Hives.OpenMachine("SOFTWARE", view32))
                    if (key != null || locked || parent?.GetValue(loader) != null) snapshot.RootkitTraces.Add(F($@"Запись реестра: HKLM\{software + loader}"));
            }
        }

        public static void Network(Snapshot snapshot) => snapshot.Connections = SystemTables.Tcp();

        /// <summary>Свои адреса IPv6. Без них соседнее устройство с таким адресом выглядит чужим, поэтому сбой здесь только добавляет осторожности.</summary>
        public static List<string> OwnAddresses()
        {
            try
            {
                return NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().UnicastAddresses)
                    .Where(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6).Select(a => a.Address.ToString()).ToList();
            }
            catch (NetworkInformationException error)
            {
                Console.Error.WriteLine(error);
                return new List<string>();
            }
        }

        /// <summary>Отдельный шаг: без службы DNS список сайтов не прочитать, а соединения видны и без неё.</summary>
        public static void Sites(Snapshot snapshot) => snapshot.DnsNames = SystemTables.DnsNames();

        /// <summary>Средняя нагрузка за несколько секунд: разовый всплеск не должен выглядеть как майнер.</summary>
        public static void Load(Snapshot snapshot)
        {
            using (var counter = new GpuCounter())
            {
                var clock = Stopwatch.StartNew();
                Dictionary<int, long> before = ProcessTables.Times();
                Thread.Sleep(SampleSeconds * 1000);
                Dictionary<int, long> after = ProcessTables.Times();
                double available = clock.Elapsed.TotalSeconds * 1e7 * Environment.ProcessorCount;
                Dictionary<int, double> gpu = counter.Read();

                snapshot.GpuMeasured = gpu != null;
                if (gpu == null) snapshot.Note("load", T("Windows не отдала данные о загрузке видеокарты"));
                snapshot.Load = after.Keys.Where(id => id != 0).Select(id => new LoadFact
                {
                    ProcessId = id,
                    Cpu = before.TryGetValue(id, out long old) ? Math.Min(100, Math.Max(0, after[id] - old) / available * 100) : 0,
                    Gpu = gpu != null && gpu.TryGetValue(id, out double busy) ? Math.Min(100, busy) : 0,
                }).Where(l => l.Cpu >= 1 || l.Gpu >= 1).ToList();
                foreach (LoadFact load in snapshot.Load) load.Path = ProcessTables.Path(load.ProcessId);
                snapshot.Load.RemoveAll(l => OwnProgram.Is(l.Path));
            }
        }
    }
}
