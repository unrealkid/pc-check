using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>Какие файлы и какой код загружены внутрь работающих программ.</summary>
    internal static class MemoryCollector
    {
        public static void Memory(Snapshot snapshot, FileInspector files)
        {
            if (snapshot.Elevated) SeeSystemPrograms();

            var seen = new List<Tuple<int, string, ProcessMemory>>();
            var closed = new List<Tuple<int, string>>();
            foreach (int id in ProcessTables.Times().Keys.Where(i => i > 4))
            {
                // Без файла живут только части ядра Windows, загрузить в них нечего.
                string path = ProcessTables.Path(id);
                if (path == null || OwnProgram.Is(path)) continue;
                ProcessMemory memory = ProcessMemory.Read(id);
                if (memory != null) seen.Add(Tuple.Create(id, path, memory));
                else if (ProcessMemory.IsProtected(id)) snapshot.GuardedPrograms++;
                else closed.Add(Tuple.Create(id, path));
            }

            files.Warm(seen.SelectMany(p => p.Item3.Images.Concat(new[] { p.Item2 })));
            snapshot.Memory = seen.Select(p => new MemoryFact
            {
                ProcessId = p.Item1,
                Program = files.Get(p.Item2),
                Replaced = !p.Item3.HasOwnImage,
                LooseCode = p.Item3.LooseCode,
                Compiler = p.Item3.Images.Select(Judgement.FileName).FirstOrDefault(n => Catalog.Compiler.IsMatch(n)),
                Libraries = p.Item3.Images.Where(i => !i.Equals(p.Item2, StringComparison.OrdinalIgnoreCase)).Select(files.Get).Where(f => !f.Trusted).ToList(),
            }).ToList();

            Dictionary<int, long> alive = ProcessTables.Times();
            List<string> hidden = closed.Where(c => alive.ContainsKey(c.Item1)).Select(c => Judgement.FileName(c.Item2)).ToList();
            if (hidden.Count == 0) return;
            snapshot.Note("memory", snapshot.Elevated
                ? F($"Windows не дала заглянуть внутрь: {Words.List(hidden.Distinct().ToList())}")
                : F($"Без прав администратора не видно, что внутри у части программ. Таких программ: {hidden.Count}"));
        }

        /// <summary>Администратор видит службы Windows только после того, как попросит об этом отдельно.</summary>
        private static void SeeSystemPrograms()
        {
            try
            {
                Process.EnterDebugMode();
            }
            catch (Win32Exception)
            {
                // Право отобрано настройками компьютера. Закрытые программы попадут в пробелы по именам.
            }
        }
    }
}
