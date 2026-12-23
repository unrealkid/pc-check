using System.Linq;
using System.Text;
using PcCheck.Checks;

namespace PcCheck.Model
{
    /// <summary>Отчёт обычным текстом, чтобы его можно было отправить знакомому специалисту.</summary>
    public static class ReportText
    {
        public static string Verdict(ScanReport report)
        {
            int danger = report.Count(Level.Danger), warning = report.Count(Level.Warning);
            if (danger > 0) return "Есть опасные признаки: " + danger;
            if (warning > 0) return "Есть что проверить: " + warning;
            if (report.Known > 0) return report.Gaps > 0 ? "В проверенной части только знакомое вам" : "Найдено только знакомое вам";
            return report.Gaps > 0 ? "В проверенной части чисто" : "Следов взлома не найдено";
        }

        public static string Explanation(ScanReport report)
        {
            string known = report.Known == 0 ? "" : ". Отмечено вами как знакомое: " + report.Known;
            string skipped = (report.Gaps == 0 ? "" : ". Часть проверок неполная, они отмечены отдельно") + known;
            switch (report.Worst)
            {
                case Level.Danger: return "Так выглядят вирусы, майнеры и чужое управление. Начните с красных строк: в каждой написано, что делать" + skipped;
                case Level.Warning: return "Это ещё не взлом. Так бывает и у обычных программ, поэтому решает одно: знакомо ли вам то, что написано ниже" + skipped;
                case Level.Skipped: return "Часть проверок пропущена, поэтому вывод неполный" + known;
                default: return "Явных признаков нет. Это не полная гарантия: хорошо спрятанный вирус может обмануть любую программу внутри Windows" + known;
            }
        }

        public static string LevelName(Level level)
        {
            switch (level)
            {
                case Level.Danger: return "Опасно";
                case Level.Warning: return "Проверьте";
                case Level.Info: return "К сведению";
                case Level.Skipped: return "Не проверено";
                default: return "Чисто";
            }
        }

        public static string Build(ScanReport report)
        {
            Snapshot s = report.Snapshot;
            var text = new StringBuilder();
            text.AppendLine("Проверка ПК: отчёт");
            text.AppendLine("Дата: " + Words.Date(s.TakenAt));
            text.AppendLine("Компьютер: " + s.Machine + ", пользователь: " + s.User);
            text.AppendLine("Система: " + s.Windows);
            text.AppendLine("Права администратора: " + (s.Elevated ? "да" : "нет, часть проверок пропущена"));
            text.AppendLine("Время проверки, секунд: " + (int)report.Seconds);
            text.AppendLine();
            text.AppendLine(Verdict(report));
            text.AppendLine(Explanation(report));

            foreach (Level level in new[] { Level.Danger, Level.Warning, Level.Info })
            {
                var items = report.Results.SelectMany(r => r.Findings.Where(f => f.Level == level).Select(f => new { Check = r, Finding = f })).ToList();
                if (items.Count == 0) continue;
                text.AppendLine().AppendLine(LevelName(level).ToUpperInvariant());
                foreach (var item in items)
                {
                    text.AppendLine().AppendLine("[" + item.Check.Title + "] " + item.Finding.Title);
                    text.AppendLine("  " + item.Finding.Reason);
                    foreach (string detail in item.Finding.Details) text.AppendLine("  - " + detail);
                    text.AppendLine(item.Finding.Mark == null ? "  Что делать: " + item.Finding.Advice : "  Вы отметили это знакомым: " + Words.Date(item.Finding.Mark.When));
                }
            }

            text.AppendLine().AppendLine("ВСЕ ПРОВЕРКИ");
            foreach (string section in CheckList.Sections)
            {
                text.AppendLine().AppendLine(section);
                foreach (CheckResult r in report.Results.Where(x => x.Section == section))
                    text.AppendLine("  " + LevelName(r.Level) + ": " + r.Title + ". " + r.Summary + (r.Gap == null ? "" : ". Пробел: " + r.Gap));
            }
            return text.ToString();
        }
    }
}
