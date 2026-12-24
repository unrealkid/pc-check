using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using PcCheck.Checks;
using static PcCheck.Model.Lang;

namespace PcCheck.Model
{
    /// <summary>Отчёт обычным текстом, чтобы его можно было отправить знакомому специалисту.</summary>
    public static class ReportText
    {
        public static string Verdict(ScanReport report)
        {
            int danger = report.Count(Level.Danger), warning = report.Count(Level.Warning);
            if (danger > 0) return F($"Есть опасные признаки: {danger}");
            if (warning > 0) return F($"Есть что проверить: {warning}");
            if (report.Known > 0) return report.Gaps > 0 ? T("В проверенной части только знакомое вам") : T("Найдено только знакомое вам");
            return report.Gaps > 0 ? T("В проверенной части чисто") : T("Следов взлома не найдено");
        }

        public static string Explanation(ScanReport report)
        {
            string known = report.Known == 0 ? "" : ". " + F($"Отмечено вами как знакомое: {report.Known}");
            string skipped = (report.Gaps == 0 ? "" : ". " + T("Часть проверок неполная, они отмечены отдельно")) + known;
            switch (report.Worst)
            {
                case Level.Danger: return T("Так выглядят вирусы, майнеры и чужое управление. Начните с красных строк: в каждой написано, что делать") + skipped;
                case Level.Warning: return T("Это ещё не взлом. Так бывает и у обычных программ, поэтому решает одно: знакомо ли вам то, что написано ниже") + skipped;
                case Level.Skipped: return T("Часть проверок пропущена, поэтому вывод неполный") + known;
                default: return T("Явных признаков нет. Это не полная гарантия: хорошо спрятанный вирус может обмануть любую программу внутри Windows") + known;
            }
        }

        public static string LevelName(Level level)
        {
            switch (level)
            {
                case Level.Danger: return T("Опасно");
                case Level.Warning: return T("Проверьте");
                case Level.Info: return T("К сведению");
                case Level.Skipped: return T("Не проверено");
                default: return T("Чисто");
            }
        }

        /// <summary>Заглавными буквами. Греческий при этом теряет ударения, а конечную сигму Windows сама не меняет.</summary>
        internal static string Capitals(string text) =>
            Regex.Replace(text.Normalize(NormalizationForm.FormD), @"(?<=\p{IsGreek})\u0301", "").Normalize(NormalizationForm.FormC).ToUpperInvariant().Replace('ς', 'Σ');

        public static string Build(ScanReport report)
        {
            Snapshot s = report.Snapshot;
            var text = new StringBuilder();
            text.AppendLine(T("Проверка ПК: отчёт"));
            text.AppendLine(F($"Дата: {Words.Date(s.TakenAt)}"));
            text.AppendLine(F($"Компьютер: {s.Machine}, пользователь: {s.User}"));
            text.AppendLine(F($"Система: {s.Windows}"));
            text.AppendLine(s.Elevated ? T("Права администратора: да") : T("Права администратора: нет, часть проверок пропущена"));
            text.AppendLine(F($"Время проверки, секунд: {(int)report.Seconds}"));
            text.AppendLine();
            text.AppendLine(Verdict(report));
            text.AppendLine(Explanation(report));

            foreach (Level level in new[] { Level.Danger, Level.Warning, Level.Info })
            {
                var items = report.Results.SelectMany(r => r.Findings.Where(f => f.Level == level).Select(f => new { Check = r, Finding = f })).ToList();
                if (items.Count == 0) continue;
                text.AppendLine().AppendLine(Capitals(LevelName(level)));
                foreach (var item in items)
                {
                    text.AppendLine().AppendLine("[" + item.Check.Title + "] " + item.Finding.Title);
                    text.AppendLine("  " + item.Finding.Reason);
                    foreach (string detail in item.Finding.Details) text.AppendLine("  - " + detail);
                    text.AppendLine("  " + (item.Finding.Mark == null ? F($"Что делать: {item.Finding.Advice}") : F($"Вы отметили это знакомым: {Words.Date(item.Finding.Mark.When)}")));
                }
            }

            text.AppendLine().AppendLine(T("ВСЕ ПРОВЕРКИ"));
            foreach (string section in CheckList.Sections)
            {
                text.AppendLine().AppendLine(section);
                foreach (CheckResult r in report.Results.Where(x => x.Section == section))
                    text.AppendLine("  " + LevelName(r.Level) + ": " + r.Title + ". " + r.Summary + (r.Gap == null ? "" : ". " + F($"Пробел: {r.Gap}")));
            }
            return text.ToString();
        }
    }
}
