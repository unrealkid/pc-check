using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    /// <summary>День в истории.</summary>
    public sealed class PastDay
    {
        public string Title { get; set; }
        public string SpokenName => Title;
    }

    /// <summary>Одно событие истории.</summary>
    public sealed class PastLine
    {
        private readonly PastEvent _event;

        public PastLine(PastEvent e)
        {
            _event = e;
            Title = Observable.Glue(e.Title);
            Detail = string.IsNullOrWhiteSpace(e.Detail) ? null : e.Detail;
            bool lasted = e.Until != null && e.Until.Value.Date == e.When.Date && e.Until.Value - e.When >= TimeSpan.FromMinutes(1);
            Time = Words.Time(e.When) + (lasted ? "-" + Words.Time(e.Until.Value) : "");
        }

        public string Time { get; }
        public string Title { get; }
        public string Detail { get; }
        public bool HasDetail => Detail != null;
        public Level Level => _event.Level;
        public bool IsStrange => Level >= Level.Warning;
        public bool WithoutOwner => _event.WithoutOwner;
        public string SpokenName => Time + ", " + Title + (IsStrange ? ", " + Lower(ReportText.LevelName(Level)) : "") + (WithoutOwner ? ", " + Lower(T("Без вас")) : "") + (HasDetail ? ". " + Detail : "");
    }

    /// <summary>Отбор событий: все, без хозяина или только странные.</summary>
    public sealed class PastFilter : Observable
    {
        private readonly Func<PastEvent, bool> _takes;

        internal PastFilter(string title, string empty, Func<PastEvent, bool> takes)
        {
            Title = title;
            Empty = Glue(empty);
            _takes = takes;
        }

        public string Title { get; }
        public string Empty { get; }
        public int Count { get; private set; }
        public string CountText => Count == 0 ? "" : Count.ToString();
        public string SpokenName => Title + ": " + Count;

        internal bool Takes(PastEvent e) => _takes(e);

        internal void Fill(IEnumerable<PastEvent> events)
        {
            Count = events.Count(_takes);
            Changed();
        }
    }

    /// <summary>Состояние окна «Что было на компьютере».</summary>
    public sealed class PastState : Observable
    {
        private static readonly HashSet<string> Sources = new HashSet<string> { "watch", "rdplog", "devices", "defender", "defenderlog", "launches", "systemlog" };

        private List<PastEvent> _events = new List<PastEvent>();
        private PastFilter _filter;
        private bool _ordinary;

        public PastState()
        {
            Filters = new[]
            {
                new PastFilter(T("Всё"), T("За это время записей нет"), e => true),
                new PastFilter(T("Без вас"), T("Здесь будет то, что началось, пока за компьютером никого не было. Это знает только наблюдение: пока оно выключено, список пуст"), e => e.WithoutOwner),
                new PastFilter(T("Странное"), T("Ничего странного за это время не записано"), e => e.Level >= Level.Warning),
            };
            _filter = Filters[0];
        }

        public IReadOnlyList<PastFilter> Filters { get; }
        public bool IsLoading { get; private set; } = true;
        public bool IsReady => !IsLoading && !HasProblem;
        public string Lead => Glue(F($"Журналы Windows, следы запусков и записи наблюдения, дней: {Timeline.Days}"));

        public string Note { get; private set; }
        public bool HasNote => Note != null;
        public string Problem { get; private set; }
        public bool HasProblem => Problem != null;

        /// <summary>Дни и события одним списком: так сотни строк рисуются без задержки.</summary>
        public List<object> Rows { get; private set; } = new List<object>();
        public bool IsEmpty => IsReady && Rows.Count == 0;

        public PastFilter Filter
        {
            get => _filter;
            set
            {
                if (value == null || value == _filter) return;
                _filter = value;
                Arrange();
            }
        }

        /// <summary>Обычных запусков сотни, поэтому сначала они спрятаны.</summary>
        public bool ShowsOrdinary
        {
            get => _ordinary;
            set
            {
                _ordinary = value;
                Arrange();
            }
        }

        public void Fill(Snapshot s, List<PastEvent> events)
        {
            _events = events;
            IsLoading = false;
            var notes = new List<string>();
            if (!s.Elevated) notes.Add(T("Входы по сети и новые учётные записи Windows показывает только администратору: они появятся здесь после полной проверки"));
            foreach (KeyValuePair<string, string> gap in s.Failed.Concat(s.Partial))
                if (Sources.Contains(gap.Key) || (s.Elevated && gap.Key == "security")) notes.Add(F($"Прочитано не всё: {Lower(gap.Value)}"));
            Note = notes.Count == 0 ? null : Glue(string.Join("\n", notes));
            Arrange();
        }

        public void Fail(string reason)
        {
            IsLoading = false;
            Problem = Glue(F($"Историю прочитать не удалось: {reason}"));
            Changed();
        }

        private void Arrange()
        {
            List<PastEvent> shown = _events.Where(e => _ordinary || !e.Ordinary).ToList();
            foreach (PastFilter filter in Filters) filter.Fill(shown);
            var rows = new List<object>();
            DateTime? day = null;
            foreach (PastEvent e in shown.Where(_filter.Takes))
            {
                if (e.When.Date != day)
                {
                    day = e.When.Date;
                    rows.Add(new PastDay { Title = Name(e.When.Date) });
                }
                rows.Add(new PastLine(e));
            }
            Rows = rows;
            Changed();
        }

        private static string Name(DateTime day)
        {
            string date = day.ToString("D", Culture);
            return day == DateTime.Today ? T("Сегодня") + ", " + date : day == DateTime.Today.AddDays(-1) ? T("Вчера") + ", " + date : date;
        }
    }
}
