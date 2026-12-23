using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Журнал наблюдения обычным текстом: от нового дня к старому.</summary>
    internal static class WatchText
    {
        public static IEnumerable<string> Build(IReadOnlyCollection<WatchDay> days)
        {
            yield return T("Проверка ПК: журнал наблюдения");
            yield return F($"Записан {Words.Date(DateTime.Now)}. Хранится только на этом компьютере, дни старше {WatchStore.KeptDays} удаляются сами");
            yield return T("Программа смотрит раз в две секунды: то, что живёт меньше, могло сюда не попасть. Пароли в командах заменены звёздочками, насколько программа смогла их узнать");
            if (days.Count == 0) yield return T("Записей пока нет");
            foreach (WatchDay day in days.OrderByDescending(d => d.Date))
                foreach (string line in Day(day)) yield return line;
        }

        private static IEnumerable<string> Day(WatchDay day)
        {
            yield return "";
            yield return F($"{Words.Day(day.Date)}, наблюдение шло {WatchChecks.Length(day.Watched)}");
            foreach (string problem in day.Problems) yield return "  " + F($"Пробел: {problem}");

            if (day.Episodes.Count > 0) yield return "  " + T("События");
            foreach (Episode e in day.Episodes.OrderBy(x => x.From))
            {
                Finding finding = WatchChecks.Judge(e);
                yield return "    " + Span(e.From, e.To) + "  " + ReportText.LevelName(finding.Level) + ": " + finding.Title;
                foreach (string detail in finding.Details) yield return "                 " + detail;
            }

            if (day.Absences.Count > 0) yield return "  " + T("Вас не было за компьютером");
            foreach (Absence a in day.Absences.OrderBy(a => a.From)) yield return "    " + Span(a.From, a.To) + (a.Locked ? "  " + T("экран был заблокирован") : "");

            List<WatchedProgram> online = day.Programs.Where(p => p.OnlineAway).ToList();
            if (online.Count > 0) yield return "  " + T("Выходили в интернет, пока вас не было");
            foreach (WatchedProgram p in online.OrderBy(p => p.Path)) yield return "    " + p.Path + Sign(p) + ": " + string.Join(", ", p.Addresses);

            yield return "  " + F($"Все программы: {day.Programs.Count}");
            foreach (WatchedProgram p in day.Programs.OrderBy(p => p.First).ThenBy(p => p.Path))
                yield return "    " + Span(p.First, p.Last) + "  " + p.Path + (p.Starts > 1 ? ", " + F($"запусков: {p.Starts}") : p.Starts == 0 ? ", " + T("работала до наблюдения") : "") + Sign(p);
        }

        private static string Sign(WatchedProgram p) =>
            (p.Unsigned ? ", " + T("без подписи") : p.Unverified ? ", " + T("подпись проверить не удалось") : "") + (p.HiddenCommand ? ", " + T("команда запуска не видна") : "");

        private static string Span(DateTime from, DateTime to) => Words.Time(from) + "-" + Words.Time(to);
    }
}
