using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>Программы, которых не видно в обычном списке: спрятанные и уже закрывшиеся.</summary>
    internal static class LaunchChecks
    {
        private static string Offline => T("Отключите интернет и запустите автономную проверку Защитника: она работает до загрузки Windows, и спрятаться от неё труднее");

        private static readonly Regex WindowsFolder = new Regex(@"^[a-z]:\\(windows|windows\.old|\$windows\.~\w+)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void Hidden(Snapshot s, CheckResult r)
        {
            foreach (ProcessFact p in s.HiddenProcesses)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = p.Name == null ? F($"Программа прячется от Windows: номер {p.Id}") : F($"Программа прячется от Windows: {p.Name}"),
                    Why = T("Она работает, но её нет в общем списке процессов. Диспетчер задач и антивирус её тоже не видят"),
                    Advice = Offline,
                    FilePath = p.Path,
                }.With(F($"Номер процесса: {p.Id}"), p.Path == null ? null : F($"Файл: {p.Path}"), Judgement.SignatureText(p.File)));

            if (s.RootkitTraces.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = T("Найден след программы-невидимки r77"),
                    Why = T("Она прячет файлы, процессы и записи автозапуска. С ней часто ходят скрытые майнеры"),
                    Advice = Offline,
                }.With(s.RootkitTraces.ToArray()));
            r.Summary = T("Все работающие процессы есть в общем списке Windows");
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
                LaunchFact launch = group.OrderByDescending(Doubt).ThenByDescending(l => l.When ?? DateTime.MinValue).First();
                bool vouched = launch.File != null && launch.File.Trusted;
                string danger = Catalog.MinerName.IsMatch(launch.Name) ? T("Имя программы совпадает с известным майнером")
                    : vouched ? null
                    : Catalog.TrojanName.IsMatch(launch.Name) ? T("Имя совпадает с известным трояном")
                    : ProgramChecks.DoubleExtension.IsMatch(launch.Name) ? T("Программа прикидывается документом или картинкой: у файла два расширения")
                    : IsFakeSystem(launch) ? T("Имя как у программы Windows, но запускали её из другого места")
                    : null;
                if (danger != null)
                {
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Danger,
                        Title = F($"Запускалась опасная программа: {launch.Name}"),
                        Why = danger + ". " + T("Сейчас она может быть закрыта"),
                        Advice = T("Если вы не запускали её сами, проверьте компьютер полной проверкой антивируса"),
                        FilePath = launch.Path,
                    }.With(Where(launch), F($"Откуда известно: {launch.Source}"), Judgement.SignatureText(launch.File)));
                    continue;
                }

                AddRemoteTool(s, r, group.OrderByDescending(l => l.When ?? DateTime.MinValue).First(), month);
                foreach (LaunchFact item in group.Where(l => l.File != null && Judgement.ZoneOf(l.Path) == Zone.Unusual))
                    if (item.File.Unsigned && (item.When ?? item.File.Created) > month) unsigned.Add(item);
                    else if (!item.File.Exists && !item.File.Unreadable && item.When > month) gone.Add(item);
            }

            if (unsigned.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = F($"Недавно запускались программы без подписи из необычных мест: {unsigned.Count}"),
                    Why = T("Временные и общие папки: любимое место вирусов, но так работают и некоторые установщики"),
                    Advice = T("Незнакомый файл проверьте на VirusTotal"),
                    FilePath = unsigned[0].Path,
                }.With(Listed(unsigned)));
            if (gone.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Запускались из временных папок и уже удалены: {gone.Count}"),
                    Why = T("Обычно это установщики и обновления: они убирают за собой. Вирусы стирают себя так же"),
                    Advice = T("Сверьте даты с тем, что вы устанавливали"),
                }.With(Listed(gone)));
            r.Summary = F($"Просмотрено программ, которые запускали раньше: {s.Launches.Count}, опасных нет");
        }

        /// <summary>Из одноимённых файлов первым рассматривается самый сомнительный.</summary>
        private static int Doubt(LaunchFact launch)
        {
            // О запуске из Prefetch известно только имя. Если рядом есть сам файл, судить нужно по нему.
            bool vouched = launch.File != null && launch.File.Trusted;
            return IsFakeSystem(launch) ? (vouched ? 1 : 3) : launch.File == null ? 0 : vouched ? 1 : 2;
        }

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
                Title = F($"Раньше запускалась программа удалённого доступа: {tool.Title}"),
                Why = s.Failed.ContainsKey("processes") ? T("Через неё можно видеть экран и управлять мышью") : T("Сейчас она закрыта. Через неё другой человек мог видеть экран и двигать мышь"),
                Advice = T("Вспомните, вы ли её открывали и кому давали код для подключения"),
                FilePath = launch.Path,
            }.With(Where(launch), launch.When == null ? T("Когда: Windows не записала") : F($"Последний запуск: {Words.Date(launch.When.Value)}")));
        }

        private static string Where(LaunchFact launch) => launch.Path == null ? F($"Имя файла: {launch.Name}") : F($"Файл: {launch.Path}");

        private static string[] Listed(List<LaunchFact> launches) =>
            launches.OrderByDescending(l => l.When ?? DateTime.MinValue).Take(20).Select(l => (l.When == null ? "" : Words.Date(l.When.Value) + ", ") + l.Path)
                .Concat(launches.Count > 20 ? new[] { F($"И ещё {launches.Count - 20}") } : new string[0]).ToArray();
    }
}
