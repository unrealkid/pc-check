using System.Collections.Generic;
using System.Linq;

namespace PcCheck.Model
{
    public enum Level { Ok, Info, Skipped, Warning, Danger }

    public sealed class Finding
    {
        public Level Level { get; set; }
        public string Title { get; set; }
        public string Why { get; set; }
        public string Advice { get; set; }
        public List<string> Details { get; } = new List<string>();
        public string FilePath { get; set; }
        public Identity Identity { get; set; }

        /// <summary>Хозяин отметил пункт знакомым, и с тех пор ничего не изменилось.</summary>
        public KnownMark Mark { get; set; }

        /// <summary>Почему предупреждение вернулось, хотя пункт отмечали знакомым.</summary>
        public string Returned { get; set; }

        /// <summary>Опасное отметить нельзя: на такую привычку вирус и рассчитывает.</summary>
        public bool CanMark => Identity != null && Mark == null && Level == Level.Warning;

        public string Reason => Returned == null ? Why : Why + ". " + Returned;

        public Finding With(params string[] details)
        {
            Details.AddRange(details.Where(d => !string.IsNullOrWhiteSpace(d)));
            return this;
        }
    }

    public sealed class CheckResult
    {
        public string Id { get; set; }
        public string Section { get; set; }
        public string Title { get; set; }
        public Level Level { get; set; }

        /// <summary>Одна строка для списка: что проверили или что нашли.</summary>
        public string Summary { get; set; }

        /// <summary>Что осталось непроверенным и почему. Показывается даже рядом с находками.</summary>
        public string Gap { get; set; }

        /// <summary>Посмотреть не удалось совсем: даже про видимую часть сказать нечего.</summary>
        public bool Blind { get; set; }

        public List<Finding> Findings { get; } = new List<Finding>();

        public void Note(string gap) => Gap = Gap == null ? gap : Gap + ". " + gap;

        public void Accept(Finding finding, KnownMark mark)
        {
            finding.Mark = mark;
            finding.Returned = null;
            finding.Level = Level.Info;
            Settle();
        }

        public void Release(Finding finding)
        {
            finding.Mark = null;
            finding.Level = Level.Warning;
            Settle();
        }

        /// <summary>Общий вывод проверки: по самой тяжёлой находке.</summary>
        public void Settle()
        {
            List<Finding> sorted = Findings.OrderByDescending(f => f.Level).ToList();
            Findings.Clear();
            Findings.AddRange(sorted);
            Level = sorted[0].Level;
            Summary = sorted[0].Title;
        }
    }

    public sealed class ScanReport
    {
        public Snapshot Snapshot { get; set; }
        public List<CheckResult> Results { get; set; } = new List<CheckResult>();
        public double Seconds { get; set; }

        public int Count(Level level) =>
            Results.Sum(r => r.Findings.Count(f => f.Level == level));

        public int Known => Results.Sum(r => r.Findings.Count(f => f.Mark != null));

        public int Gaps => Results.Count(r => r.Gap != null);

        public Level Worst
        {
            get
            {
                if (Count(Level.Danger) > 0) return Level.Danger;
                if (Count(Level.Warning) > 0) return Level.Warning;
                return Gaps > 0 ? Level.Skipped : Level.Ok;
            }
        }
    }
}
