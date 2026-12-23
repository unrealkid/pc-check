using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>Что попалось наблюдению, пока шла обычная работа или никого не было.</summary>
    public static class WatchChecks
    {
        private const int Listed = 15;
        private static readonly TimeSpan Enough = TimeSpan.FromHours(1);

        /// <summary>Журнал пополняется раз в минуту. Дольше этого без записей работающее наблюдение молчать не должно.</summary>
        public static readonly TimeSpan Silence = TimeSpan.FromMinutes(5);

        public static void Seen(Snapshot s, CheckResult r)
        {
            if (s.Failed.ContainsKey("watch")) return;
            List<WatchDay> days = s.Watch.Days;
            if (days.Count == 0)
            {
                if (s.Watch.Running) r.Note(T("Журнал наблюдения пока пуст или принадлежит другому пользователю"));
                else
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Info,
                        Title = T("Наблюдение выключено"),
                        Why = T("Проверка видит только то, что работает сейчас. Майнер, который включается без вас, и короткое чужое подключение она может не застать"),
                        Advice = T("Нажмите «Наблюдение» слева внизу и включите его на несколько дней, потом повторите проверку"),
                    });
                return;
            }

            var ordinary = new List<string>();
            foreach (var group in days.SelectMany(d => d.Episodes).GroupBy(e => e.Kind + "|" + Judge(e).Title))
            {
                List<Episode> same = group.OrderByDescending(e => e.From).ToList();
                Episode worst = same.OrderByDescending(e => Judge(e).Level).First();
                Finding finding = Judge(worst);
                if (finding.Level == Level.Info)
                {
                    ordinary.Add(finding.Title + ". " + When(same[0]) + (same.Count > 1 ? ", " + F($"всего раз: {same.Count}") : ""));
                    continue;
                }
                r.Findings.Add(finding.With(same.Take(Listed).Select(When).ToArray()).With(More(same.Count)));
            }
            AddPrograms(days, r);
            if (ordinary.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Замечено при наблюдении, похоже на обычную работу: {ordinary.Count}"),
                    Why = T("Игры, раздачи и обслуживание Windows ведут себя так же. Просмотрите список: всё ли вам знакомо"),
                    Advice = T("Подробности есть в журнале наблюдения: кнопка «Наблюдение» слева внизу"),
                }.With(ordinary.Take(Listed).ToArray()).With(More(ordinary.Count)));

            foreach (var same in days.SelectMany(d => d.Problems.Select(p => new { Text = p, d.Date })).GroupBy(p => p.Text))
                r.Note(F($"Журнал за {Words.List(same.Select(p => Words.Day(p.Date)).ToList())}: {same.Key}"));
            DateTime? saved = days.Max(d => d.SavedAt);
            if (s.Watch.Running && !(saved >= s.TakenAt - Silence))
                r.Note((saved == null ? T("Наблюдение включено, но свежих записей в журнале нет") : F($"Наблюдение включено, но свежих записей в журнале нет, последняя сделана {Words.Date(saved.Value)}"))
                    + ". " + T("Если вы включили его только что, повторите проверку через несколько минут"));
            TimeSpan watched = TimeSpan.FromSeconds(days.Sum(d => d.Watched.TotalSeconds));
            if (watched < Enough) r.Note(F($"Наблюдение шло всего {Length(watched)}, для вывода этого мало"));
            r.Summary = F($"Подозрительного нет. Дней наблюдения: {days.Count}, время: {Length(watched)}") + (s.Watch.Running ? "" : ". " + T("Сейчас наблюдение выключено"));
        }

        private static string More(int count) => count > Listed ? F($"И ещё {count - Listed}") : null;

        private static void AddPrograms(List<WatchDay> days, CheckResult r)
        {
            List<WatchedProgram> seen = days.SelectMany(d => d.Programs).Where(p => p.Starts > 0 || p.OnlineAway).ToList();
            List<WatchedProgram> unsigned = Latest(seen.Where(p => p.Unsigned)), unverified = Latest(seen.Where(p => p.Unverified && !p.Unsigned));
            Add(unsigned.Where(p => Judgement.ZoneOf(p.Path) == Zone.Unusual).ToList(), Level.Warning, r,
                T("При наблюдении запускались программы без подписи из необычных мест"),
                T("Временные и общие папки: любимое место вирусов, но так работают и некоторые установщики"));
            Add(unsigned.Where(p => p.OnlineAway && Judgement.ZoneOf(p.Path) != Zone.Unusual).ToList(), Level.Info, r,
                T("Без вас выходили в интернет программы без подписи"),
                T("Многие честные программы обходятся без подписи. Важно, знакомы ли они вам"));
            Add(unverified, Level.Info, r,
                T("При наблюдении запускались программы, чью подпись проверить не удалось"),
                T("Файл закрыт от чтения, уже стёрт или лежит на другом компьютере. Стирают за собой и установщики, и вирусы"));

            if (unverified.Count > 0) r.Note(F($"Не удалось проверить подпись у программ из журнала: {unverified.Count}"));
            List<string> silent = seen.Where(p => p.HiddenCommand).Select(p => Judgement.FileName(p.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (silent.Count > 0) r.Note(F($"При наблюдении не видны команды запуска, программы закрылись слишком быстро или защищены Windows: {Words.List(silent)}"));
        }

        /// <summary>Каждая программа один раз, с последнего дня. Важнее дни, когда она выходила в интернет без хозяина.</summary>
        private static List<WatchedProgram> Latest(IEnumerable<WatchedProgram> programs) => programs
            .GroupBy(p => p.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(p => p.OnlineAway).ThenByDescending(p => p.Last).First()).ToList();

        private static void Add(List<WatchedProgram> programs, Level level, CheckResult r, string title, string why)
        {
            if (programs.Count == 0) return;
            r.Findings.Add(new Finding { Level = level, Title = title + ": " + programs.Count, Why = why, Advice = T("Незнакомый файл проверьте на VirusTotal"), FilePath = programs[0].Path }
                .With(programs.Take(Listed).Select(p => F($"{p.Path}, последний раз {Words.Date(p.Last)}") + (p.OnlineAway ? ", " + F($"выходила в интернет без вас: {string.Join(", ", p.Addresses)}") : "")).ToArray())
                .With(More(programs.Count)));
        }

        public static string When(Episode e) => Words.Date(e.From) + (e.To - e.From < TimeSpan.FromMinutes(1) ? "" : " - " + Words.Time(e.To));

        public static string Length(TimeSpan time) => time.TotalHours >= 1 ? F($"{(int)time.TotalHours} ч {time.Minutes} мин") : F($"{Math.Max(1, (int)time.TotalMinutes)} мин");

        /// <summary>Общая оценка события: по ней и пишется отчёт, и решается, показывать ли уведомление.</summary>
        public static Finding Judge(Episode e) => EpisodeChecks.Judge(e);
    }
}
