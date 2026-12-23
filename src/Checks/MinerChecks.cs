using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    internal static class MinerChecks
    {
        private const string Remove = "Если вы не майните сами, проверьте компьютер полной проверкой антивируса и удалите найденный файл";

        public static void Programs(Snapshot s, CheckResult r)
        {
            foreach (var group in s.Processes.Where(IsMiner).GroupBy(p => (p.Path ?? p.Name).ToLowerInvariant()))
            {
                ProcessFact process = group.First();
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Майнер работает сейчас: " + process.Name,
                    Why = process.CommandLine != null && Catalog.MinerCommand.IsMatch(process.CommandLine)
                        ? "В команде запуска указаны настройки добычи криптовалюты"
                        : "Имя программы совпадает с известным майнером",
                    Advice = Remove,
                    FilePath = process.Path,
                }.With(process.Path == null ? null : "Файл: " + process.Path, "Команда: " + Judgement.Short(process.CommandLine, 300), Judgement.SignatureText(process.File)));
            }

            foreach (AutostartFact entry in s.RunEntries.Concat(s.Tasks).Concat(s.Services).Where(a => Catalog.MinerCommand.IsMatch(a.Command ?? "") || Catalog.MinerName.IsMatch(Judgement.FileName(a.File?.Path))))
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Майнер в автозапуске: " + entry.Name,
                    Why = "Он будет запускаться снова после каждой перезагрузки",
                    Advice = Remove,
                    FilePath = entry.File?.Path,
                }.With("Где записан: " + entry.Location, "Команда: " + Judgement.Short(entry.Command, 300)));

            Judgement.NoteHiddenCommands(s, r);
            r.Summary = "Среди " + Words.Count(s.Processes.Count, "процесса", "процессов", "процессов") + " и в автозапуске майнеров нет";
        }

        private static bool IsMiner(ProcessFact p) =>
            Catalog.MinerName.IsMatch(p.Name) ||
            (p.File?.OriginalName != null && Catalog.MinerName.IsMatch(p.File.OriginalName)) ||
            (p.CommandLine != null && Catalog.MinerCommand.IsMatch(p.CommandLine));

        public static void Network(Snapshot s, CheckResult r)
        {
            List<string> pools = s.DnsNames.Where(n => Catalog.MiningPool.IsMatch(n.TrimEnd('.'))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (pools.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Компьютер обращался к сайтам для майнинга",
                    Why = "Эти адреса недавно запрашивала какая-то программа или браузер",
                    Advice = "Если вы не открывали эти сайты сами, на компьютере может быть скрытый майнер",
                }.With(pools.Take(10).ToArray()));

            foreach (var group in s.Connections.Where(c => !c.Listening && Catalog.MiningPorts.Contains(c.RemotePort) && Judgement.IsPublic(c.RemoteAddress)).GroupBy(c => c.ProcessId))
            {
                ProcessFact owner = s.Processes.FirstOrDefault(p => p.Id == group.First().ProcessId);
                if (owner?.File != null && owner.File.Trusted) continue;
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = (owner?.Name ?? "Неизвестная программа") + " подключена к порту, который любят майнеры",
                    Why = "Порт сам по себе ничего не доказывает, но у программы нет подтверждённой подписи издателя",
                    Advice = "Проверьте файл на VirusTotal",
                    FilePath = owner?.Path,
                }.With(group.Select(c => "Адрес: " + c.RemoteAddress + ":" + c.RemotePort).Distinct().Take(5).ToArray()).With(owner?.Path == null ? null : "Файл: " + owner.Path));
            }
            r.Summary = "Соединений с пулами для майнинга не видно";
        }

        public static void Load(Snapshot s, CheckResult r)
        {
            foreach (LoadFact load in s.Load.Where(l => l.Cpu >= 20 || l.Gpu >= 30).OrderByDescending(l => Math.Max(l.Cpu, l.Gpu)))
            {
                ProcessFact process = s.Processes.FirstOrDefault(p => p.Id == load.ProcessId);
                if (process == null)
                {
                    AddClosed(s, r, load);
                    continue;
                }
                bool idle = Catalog.IdleSystemNames.Contains(process.Name);
                bool suspicious = process.File != null && process.File.Unsigned && Judgement.ZoneOf(process.Path) != Zone.Normal;
                r.Findings.Add(new Finding
                {
                    Level = idle || suspicious ? Level.Warning : Level.Info,
                    Title = process.Name + " сильно грузит компьютер",
                    Why = idle ? "Эта системная программа обычно почти ничего не делает. Долгая нагрузка бывает, когда внутри неё прячется майнер"
                        : suspicious ? "У программы нет подписи издателя, она " + Judgement.ZoneText(process.Path)
                        : "Для игр, монтажа и браузера с видео это нормально",
                    Advice = idle || suspicious ? "Закройте все программы, подождите пару минут и повторите проверку. Если нагрузка осталась, запустите полную проверку антивируса" : "Если вы ничего тяжёлого не запускали, проверьте, что это за программа",
                    FilePath = process.Path,
                }.With("Процессор: " + Math.Round(load.Cpu) + " %, видеокарта: " + (s.GpuMeasured ? Math.Round(load.Gpu) + " %" : "не измерена"), process.Path == null ? null : "Файл: " + process.Path, Judgement.SignatureText(process.File)));
            }
            double total = Math.Min(100, s.Load.Sum(l => l.Cpu));
            if (r.Findings.Count == 0 && total >= 50)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Процессор занят на " + Math.Round(total) + " %, работает много программ сразу",
                    Why = "Ни одна из них не выделяется. Но майнер в такой нагрузке легко не заметить",
                    Advice = "Закройте все программы, подождите пару минут и повторите проверку",
                }.With(s.Load.OrderByDescending(l => l.Cpu).Take(6).Select(l => Math.Round(l.Cpu) + " %: " + (l.Path ?? "номер " + l.ProcessId)).ToArray()));
            r.Summary = "Скрытой нагрузки нет, процессор занят на " + Math.Round(total) + " %. Майнер может включаться, только когда вы отошли";
        }

        /// <summary>Осторожный майнер закрывается, едва заметив проверку. Замер нагрузки идёт первым и успевает его застать.</summary>
        private static void AddClosed(Snapshot s, CheckResult r, LoadFact load)
        {
            string name = load.Path == null ? "Программа с номером " + load.ProcessId : Judgement.FileName(load.Path);
            bool unusual = Judgement.ZoneOf(load.Path) == Zone.Unusual;
            r.Findings.Add(new Finding
            {
                Level = unusual ? Level.Warning : Level.Info,
                Title = name + " грузила компьютер и закрылась во время проверки",
                Why = unusual ? "Она " + Judgement.ZoneText(load.Path) + ". Так ведут себя майнеры, которые прячутся от проверок"
                    : "Чаще всего программа просто закончила работу. Но так поступают и майнеры, которые прячутся от проверок",
                Advice = "Повторите проверку, когда компьютер ничем не занят. Если это повторится, запустите автономную проверку Защитника Windows",
                FilePath = load.Path,
            }.With("Процессор: " + Math.Round(load.Cpu) + " %, видеокарта: " + (s.GpuMeasured ? Math.Round(load.Gpu) + " %" : "не измерена"), load.Path == null ? null : "Файл: " + load.Path));
        }

        private static Identity OfFile(FileFacts file) => file.Exists && !file.Remote ? new Identity(file.Path) { Files = new[] { file.Path } } : null;

        public static void Drivers(Snapshot s, CheckResult r)
        {
            foreach (DriverFact driver in s.Drivers.Where(d => d.File != null))
            {
                if (Catalog.HardwareDriver.IsMatch(driver.Name ?? "") || Catalog.HardwareDriver.IsMatch(Judgement.FileName(driver.File.Path)))
                    r.Findings.Add(new Finding
                    {
                        Level = Judgement.ZoneOf(driver.File.Path) == Zone.Unusual ? Level.Warning : Level.Info,
                        Title = "Драйвер с полным доступом к железу: " + driver.Name,
                        Why = "Его ставят программы для разгона, подсветки и температуры. Майнеры берут с собой такой же",
                        Advice = "Если у вас есть MSI Afterburner, OpenRGB или похожая программа, это она",
                        FilePath = driver.File.Path,
                        Identity = OfFile(driver.File),
                    }.With("Файл: " + driver.File.Path, Judgement.SignatureText(driver.File)));
                else if (driver.File.Unsigned)
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Warning,
                        Title = "Драйвер без подтверждённой подписи: " + driver.Name,
                        Why = "Windows обычно не загружает такие драйверы. Драйвер работает с полными правами и может прятать другие программы",
                        Advice = "Проверьте файл на VirusTotal",
                        FilePath = driver.File.Path,
                        Identity = OfFile(driver.File),
                    }.With("Файл: " + driver.File.Path, Judgement.SignatureText(driver.File)));
            }
            List<DriverFact> missing = s.Drivers.Where(d => d.File != null && !d.File.Exists && !d.File.Unverified && !d.File.Remote).ToList();
            if (missing.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Драйвер работает, а файла на диске нет: " + missing.Count,
                    Why = "Так бывает после удаления или обновления программы, пока компьютер не перезагрузили. Но так прячут и чужие драйверы",
                    Advice = "Перезагрузите компьютер и повторите проверку. Если драйвер останется в списке, запустите автономную проверку Защитника Windows",
                }.With(missing.Take(15).Select(d => d.Name + ": " + d.File.Path).ToArray()));
            Judgement.NoteUnverified(r, s.Drivers.Select(d => d.File));
            r.Summary = "Проверено драйверов: " + s.Drivers.Count + ", подозрительных нет";
        }
    }
}
