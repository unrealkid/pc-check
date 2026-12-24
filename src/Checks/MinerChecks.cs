using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    internal static class MinerChecks
    {
        /// <summary>Так ядро Windows подписано в Диспетчере задач на любом языке.</summary>
        private const string KernelName = "System";

        private static string Remove => T("Если вы не майните сами, проверьте компьютер полной проверкой антивируса и удалите найденный файл");

        public static void Programs(Snapshot s, CheckResult r)
        {
            foreach (var group in s.Processes.Where(IsMiner).GroupBy(p => (p.Path ?? p.Name).ToLowerInvariant()))
            {
                ProcessFact process = group.First();
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = F($"Майнер работает сейчас: {process.Name}"),
                    Why = process.CommandLine != null && Catalog.MinerCommand.IsMatch(process.CommandLine)
                        ? T("В команде запуска указаны настройки добычи криптовалюты")
                        : T("Имя программы совпадает с известным майнером"),
                    Advice = Remove,
                    FilePath = process.Path,
                }.With(process.Path == null ? null : F($"Файл: {process.Path}"), F($"Команда: {Secrets.Short(process.CommandLine, 300)}"), Judgement.SignatureText(process.File)));
            }

            foreach (ProcessFact process in s.Processes.Where(p => !IsMiner(p) && p.File?.MinerInside == true).GroupBy(p => p.File.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First()))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = Traits.Title(Trait.MinerInside, process.Name),
                    Why = Traits.Why(Trait.MinerInside),
                    Advice = T("Проверьте файл на VirusTotal. Если это программа для майнинга, которую вы ставили сами, отметьте её знакомой"),
                    FilePath = process.File.Path,
                    Identity = OfFile(process.File),
                }.With(F($"Файл: {process.File.Path}"), Judgement.SignatureText(process.File)));

            foreach (AutostartFact entry in s.RunEntries.Where(e => !e.Disabled).Concat(s.Tasks).Concat(s.Services).Where(a => Catalog.MinerCommand.IsMatch(a.Command ?? "") || Catalog.MinerName.IsMatch(Judgement.FileName(a.File?.Path))))
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = F($"Майнер в автозапуске: {StoredText.Shown(entry.Name)}"),
                    Why = T("Он будет запускаться снова после каждой перезагрузки"),
                    Advice = Remove,
                    FilePath = entry.File?.Path,
                }.With(F($"Где записан: {StoredText.Shown(entry.Location)}"), F($"Команда: {Secrets.Short(entry.Command, 300)}")));

            Judgement.NoteUnverified(r, s.Processes.Where(p => p.File?.SearchedPartly == true).Select(p => p.Name));
            Judgement.NoteHiddenCommands(s, r);
            r.Summary = F($"Майнеров нет. Проверено процессов: {s.Processes.Count}, просмотрен автозапуск");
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
                    Title = T("Компьютер обращался к сайтам для майнинга"),
                    Why = T("Эти адреса недавно запрашивала какая-то программа или браузер"),
                    Advice = T("Если вы не открывали эти сайты сами, на компьютере может быть скрытый майнер"),
                }.With(pools.Take(10).ToArray()));

            foreach (var group in s.Connections.Where(c => !c.Listening && Catalog.MiningPorts.Contains(c.RemotePort) && Judgement.IsPublic(c.RemoteAddress)).GroupBy(c => c.ProcessId))
            {
                ProcessFact owner = s.Processes.FirstOrDefault(p => p.Id == group.First().ProcessId);
                if (owner?.File != null && owner.File.Trusted) continue;
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = owner?.Name == null ? T("Неизвестная программа подключена к порту, который любят майнеры") : F($"{owner.Name} подключена к порту, который любят майнеры"),
                    Why = T("Порт сам по себе ничего не доказывает, но у программы нет подтверждённой подписи издателя"),
                    Advice = T("Проверьте файл на VirusTotal"),
                    FilePath = owner?.Path,
                }.With(group.Select(c => F($"Адрес: {c.RemoteAddress}:{c.RemotePort}")).Distinct().Take(5).ToArray()).With(owner?.Path == null ? null : F($"Файл: {owner.Path}")));
            }
            r.Summary = T("Соединений с пулами для майнинга не видно");
        }

        public static void Load(Snapshot s, CheckResult r)
        {
            foreach (LoadFact load in s.Load.Where(l => l.Cpu >= 20 || l.Gpu >= 30).OrderByDescending(l => Math.Max(l.Cpu, l.Gpu)))
            {
                ProcessFact process = s.Processes.FirstOrDefault(p => p.Id == load.ProcessId);
                if (process == null)
                {
                    if (load.ProcessId == Judgement.Kernel) AddKernel(s, r, load);
                    else if (s.Failed.ContainsKey("processes")) AddUnknown(s, r, load);
                    else AddClosed(s, r, load);
                    continue;
                }
                bool idle = Catalog.IdleSystemNames.Contains(process.Name);
                bool suspicious = process.File != null && process.File.Unsigned && Judgement.ZoneOf(process.Path) != Zone.Normal;
                r.Findings.Add(new Finding
                {
                    Level = idle || suspicious ? Level.Warning : Level.Info,
                    Title = F($"{process.Name} сильно грузит компьютер"),
                    Why = idle ? T("Эта системная программа обычно почти ничего не делает. Долгая нагрузка бывает, когда внутри неё прячется майнер")
                        : !suspicious ? T("Для игр, монтажа и браузера с видео это нормально")
                        : Judgement.ZoneOf(process.Path) == Zone.Unusual ? T("У программы нет подписи издателя, она лежит в необычном для программ месте")
                        : T("У программы нет подписи издателя, она лежит в папке пользователя, куда программа может записаться без разрешения"),
                    Advice = idle || suspicious ? T("Закройте все программы, подождите пару минут и повторите проверку. Если нагрузка осталась, запустите полную проверку антивируса") : T("Если вы ничего тяжёлого не запускали, проверьте, что это за программа"),
                    FilePath = process.Path,
                }.With(Usage(s, load), process.Path == null ? null : F($"Файл: {process.Path}"), Judgement.SignatureText(process.File)));
            }
            double total = Math.Min(100, s.Load.Sum(l => l.Cpu));
            if (r.Findings.Count == 0 && total >= 50)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Процессор занят на {Math.Round(total)} %, работает много программ сразу"),
                    Why = T("Ни одна из них не выделяется. Но майнер в такой нагрузке легко не заметить"),
                    Advice = T("Закройте все программы, подождите пару минут и повторите проверку"),
                }.With(s.Load.OrderByDescending(l => l.Cpu).Take(6).Select(l => l.ProcessId == Judgement.Kernel || l.Path != null ? Math.Round(l.Cpu) + " %: " + (l.Path ?? KernelName) : F($"{Math.Round(l.Cpu)} %: номер {l.ProcessId}")).ToArray()));
            r.Summary = F($"Скрытой нагрузки нет, процессор занят на {Math.Round(total)} %. Майнер может включаться, только когда вы отошли");
        }

        private static string Usage(Snapshot s, LoadFact load) => s.GpuMeasured
            ? F($"Процессор: {Math.Round(load.Cpu)} %, видеокарта: {Math.Round(load.Gpu)} %")
            : F($"Процессор: {Math.Round(load.Cpu)} %, видеокарта: не измерена");

        private static void AddKernel(Snapshot s, CheckResult r, LoadFact load) => r.Findings.Add(new Finding
        {
            Level = Level.Info,
            Title = F($"{KernelName} сильно грузит компьютер"),
            Why = T("Это сама Windows и её драйверы. Так бывает при обновлении, проверке антивирусом и копировании файлов"),
            Advice = T("Закройте все программы, подождите пару минут и повторите проверку"),
        }.With(Usage(s, load)));

        /// <summary>Список процессов не прочитался: работает ли программа до сих пор и кто её издатель, сказать нельзя.</summary>
        private static void AddUnknown(Snapshot s, CheckResult r, LoadFact load) => r.Findings.Add(new Finding
        {
            Level = Level.Info,
            Title = load.Path == null ? F($"Программа с номером {load.ProcessId} сильно грузит компьютер") : F($"{Judgement.FileName(load.Path)} сильно грузит компьютер"),
            Why = T("Подпись программы проверить не удалось"),
            Advice = T("Если вы ничего тяжёлого не запускали, проверьте, что это за программа"),
            FilePath = load.Path,
        }.With(Usage(s, load), load.Path == null ? null : F($"Файл: {load.Path}")));

        /// <summary>Осторожный майнер закрывается, едва заметив проверку. Замер нагрузки идёт первым и успевает его застать.</summary>
        private static void AddClosed(Snapshot s, CheckResult r, LoadFact load)
        {
            bool unusual = Judgement.ZoneOf(load.Path) == Zone.Unusual;
            r.Findings.Add(new Finding
            {
                Level = unusual ? Level.Warning : Level.Info,
                Title = load.Path == null
                    ? F($"Программа с номером {load.ProcessId} грузила компьютер и закрылась во время проверки")
                    : F($"{Judgement.FileName(load.Path)} грузила компьютер и закрылась во время проверки"),
                Why = unusual ? T("Она лежит в необычном для программ месте. Так ведут себя майнеры, которые прячутся от проверок")
                    : T("Чаще всего программа просто закончила работу. Но так поступают и майнеры, которые прячутся от проверок"),
                Advice = T("Повторите проверку, когда компьютер ничем не занят. Если это повторится, запустите автономную проверку Защитника Windows"),
                FilePath = load.Path,
            }.With(Usage(s, load), load.Path == null ? null : F($"Файл: {load.Path}")));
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
                        Title = F($"Драйвер с полным доступом к железу: {driver.Name}"),
                        Why = T("Его ставят программы для разгона, подсветки и температуры. Майнеры берут с собой такой же"),
                        Advice = T("Если у вас есть MSI Afterburner, OpenRGB или похожая программа, это она"),
                        FilePath = driver.File.Path,
                        Identity = OfFile(driver.File),
                    }.With(F($"Файл: {driver.File.Path}"), Judgement.SignatureText(driver.File)));
                else if (driver.File.Unsigned)
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Warning,
                        Title = F($"Драйвер без подтверждённой подписи: {driver.Name}"),
                        Why = T("Windows обычно не загружает такие драйверы. Драйвер работает с полными правами и может прятать другие программы"),
                        Advice = T("Проверьте файл на VirusTotal"),
                        FilePath = driver.File.Path,
                        Identity = OfFile(driver.File),
                    }.With(F($"Файл: {driver.File.Path}"), Judgement.SignatureText(driver.File)));
            }
            List<DriverFact> missing = s.Drivers.Where(d => d.File != null && !d.File.Exists && !d.File.Unverified && !d.File.Remote).ToList();
            if (missing.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Драйвер работает, а файла на диске нет: {missing.Count}"),
                    Why = T("Так бывает после удаления или обновления программы, пока компьютер не перезагрузили. Но так прячут и чужие драйверы"),
                    Advice = T("Перезагрузите компьютер и повторите проверку. Если драйвер останется в списке, запустите автономную проверку Защитника Windows"),
                }.With(missing.Take(15).Select(d => d.Name + ": " + d.File.Path).ToArray()));
            Judgement.NoteUnverified(r, s.Drivers.Select(d => d.File));
            r.Summary = F($"Проверено драйверов: {s.Drivers.Count}, подозрительных нет");
        }
    }
}
