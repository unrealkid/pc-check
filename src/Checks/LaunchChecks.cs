using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>Программы, которых не видно в обычном списке: спрятанные и уже закрывшиеся.</summary>
    internal static class LaunchChecks
    {
        private const string Offline = "Отключите интернет и запустите автономную проверку Защитника: она работает до загрузки Windows, и спрятаться от неё труднее";

        private static readonly Regex WindowsFolder = new Regex(@"^[a-z]:\\(windows|windows\.old|\$windows\.~\w+)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void Hidden(Snapshot s, CheckResult r)
        {
            foreach (ProcessFact p in s.HiddenProcesses)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Программа прячется от Windows: " + (p.Name ?? "номер " + p.Id),
                    Why = "Она работает, но её нет в общем списке процессов. Диспетчер задач и антивирус её тоже не видят",
                    Advice = Offline,
                    FilePath = p.Path,
                }.With("Номер процесса: " + p.Id, p.Path == null ? null : "Файл: " + p.Path, Judgement.SignatureText(p.File)));

            if (s.RootkitTraces.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Найден след программы-невидимки r77",
                    Why = "Она прячет файлы, процессы и записи автозапуска. С ней часто ходят скрытые майнеры",
                    Advice = Offline,
                }.With(s.RootkitTraces.ToArray()));
            r.Summary = "Все работающие процессы есть в общем списке Windows";
        }

        /// <summary>Стоит ли ради этого запуска открывать файл и проверять подпись.</summary>
        public static bool IsDoubtful(LaunchFact launch) =>
            Judgement.ZoneOf(launch.Path) == Zone.Unusual || Catalog.TrojanName.IsMatch(launch.Name) || ProgramChecks.DoubleExtension.IsMatch(launch.Name) || IsFakeSystem(launch);

        private static bool IsFakeSystem(LaunchFact launch) =>
            launch.Path != null && Catalog.SystemNames.Contains(launch.Name) && !WindowsFolder.IsMatch(launch.Path);

        public static void Recent(Snapshot s, CheckResult r)
        {
            DateTime month = s.TakenAt.AddDays(-30);
            var unsigned = new List<LaunchFact>();
            var gone = new List<LaunchFact>();
            foreach (var group in s.Launches.GroupBy(l => l.Name.ToLowerInvariant()))
            {
                LaunchFact launch = group.OrderByDescending(Trust).ThenByDescending(l => l.When ?? DateTime.MinValue).First();
                bool vouched = launch.File != null && launch.File.Trusted;
                string danger = Catalog.MinerName.IsMatch(launch.Name) ? "Имя программы совпадает с известным майнером"
                    : vouched ? null
                    : Catalog.TrojanName.IsMatch(launch.Name) ? "Имя совпадает с известным трояном"
                    : ProgramChecks.DoubleExtension.IsMatch(launch.Name) ? "Программа прикидывается документом или картинкой: у файла два расширения"
                    : IsFakeSystem(launch) ? "Имя как у программы Windows, но запускали её из другого места"
                    : null;
                if (danger != null)
                {
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Danger,
                        Title = "Запускалась опасная программа: " + launch.Name,
                        Why = danger + ". Сейчас она может быть закрыта",
                        Advice = "Если вы не запускали её сами, проверьте компьютер полной проверкой антивируса",
                        FilePath = launch.Path,
                    }.With(Where(launch), "Откуда известно: " + launch.Source, Judgement.SignatureText(launch.File)));
                    continue;
                }

                AddRemoteTool(s, r, launch, month);
                foreach (LaunchFact item in group.Where(l => l.File != null && Judgement.ZoneOf(l.Path) == Zone.Unusual))
                    if (item.File.Unsigned && (item.When ?? item.File.Created) > month) unsigned.Add(item);
                    else if (!item.File.Exists && !item.File.Unreadable && item.When > month) gone.Add(item);
            }

            if (unsigned.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Недавно запускались программы без подписи из необычных мест: " + unsigned.Count,
                    Why = "Временные и общие папки: любимое место вирусов, но так работают и некоторые установщики",
                    Advice = "Незнакомый файл проверьте на VirusTotal",
                    FilePath = unsigned[0].Path,
                }.With(Listed(unsigned)));
            if (gone.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Запускались из временных папок и уже удалены: " + gone.Count,
                    Why = "Обычно это установщики и обновления: они убирают за собой. Вирусы стирают себя так же",
                    Advice = "Сверьте даты с тем, что вы устанавливали",
                }.With(Listed(gone)));
            r.Summary = "Просмотрено программ, которые запускали раньше: " + s.Launches.Count + ", опасных нет";
        }

        /// <summary>Из одноимённых файлов первым рассматривается самый сомнительный.</summary>
        private static int Trust(LaunchFact launch) => IsFakeSystem(launch) ? launch.File != null && launch.File.Trusted ? 1 : 2 : 0;

        private static void AddRemoteTool(Snapshot s, CheckResult r, LaunchFact launch, DateTime month)
        {
            KnownTool tool = Catalog.RemoteTools.FirstOrDefault(t => Judgement.Matches(t, launch.Name));
            if (tool == null || s.Processes.Any(p => Judgement.Matches(tool, p.Name, p.File?.OriginalName))) return;
            bool recent = launch.When > month;
            // Программы самой Windows попадают в списки названий и без запуска.
            if (!recent && launch.Path != null && WindowsFolder.IsMatch(launch.Path)) return;
            r.Findings.Add(new Finding
            {
                Level = recent ? Level.Warning : Level.Info,
                Title = "Раньше запускалась программа удалённого доступа: " + tool.Name,
                Why = "Сейчас она закрыта. Через неё другой человек мог видеть экран и двигать мышь",
                Advice = "Вспомните, вы ли её открывали и кому давали код для подключения",
                FilePath = launch.Path,
            }.With(Where(launch), launch.When == null ? "Когда: Windows не записала" : "Последний запуск: " + Words.Date(launch.When.Value)));
        }

        private static string Where(LaunchFact launch) => launch.Path == null ? "Имя файла: " + launch.Name : "Файл: " + launch.Path;

        private static string[] Listed(List<LaunchFact> launches) =>
            launches.OrderByDescending(l => l.When ?? DateTime.MinValue).Take(20).Select(l => (l.When == null ? "" : Words.Date(l.When.Value) + ", ") + l.Path)
                .Concat(launches.Count > 20 ? new[] { "И ещё " + (launches.Count - 20) } : new string[0]).ToArray();
    }
}
