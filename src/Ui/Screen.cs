using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Media;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    public abstract class Observable : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;

        /// <summary>Пустое имя означает «изменилось всё».</summary>
        protected void Changed(string name = "") => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

        protected static Brush Ink(string name) => (Brush)Application.Current.FindResource(name);

        private static readonly Regex ShortWord = new Regex(@"(?<=^|[\s(«])((?:" + (Code == "uk" ? "в|у|з|і|й|та|а|о|не|на|по|із|від|до|за|але|або|для|без|при|що|як|зі" : "в|к|с|и|а|о|у|не|на|по|из|от|до|за|но|или|для|без|при|что|как|во|со") + ")) ", RegexOptions.IgnoreCase);
        private static readonly Regex NumberBeforeUnit = new Regex(@"(?<=\d) (?=%|\d{3}\b|дн|раз|сек)");

        /// <summary>Короткие слова не остаются в конце строки, число не отрывается от единицы.</summary>
        public static string Glue(string text) =>
            text == null ? null : NumberBeforeUnit.Replace(Code == "ru" || Code == "uk" ? ShortWord.Replace(text, "$1\u00A0") : text, "\u00A0");
    }

    public sealed class Cell : Observable
    {
        private readonly Check _check;
        private CheckResult _result;

        public Cell(Check check) => _check = check;

        public string Id => _check.Id;
        public string Section => _check.Section;
        public Level? Level => _result?.Level;
        public string Hint => _result == null ? _check.Title : _check.Title + ": " + Lower(ReportText.LevelName(_result.Level));

        public void Fill(CheckResult result)
        {
            _result = result;
            Changed();
        }
    }

    public sealed class CellGroup
    {
        public string Title { get; set; }
        public List<Cell> Cells { get; set; }
    }

    public sealed class SectionItem : Observable
    {
        public string Title { get; set; }
        public int Count { get; private set; }
        public bool Dangerous { get; private set; }
        public List<CheckRow> Rows { get; private set; } = new List<CheckRow>();
        public string CountText => Count == 0 ? "" : Count.ToString();
        public Brush CountBrush => (Brush)Application.Current.FindResource(Dangerous ? "DangerInk" : "WarningInk");
        public string SpokenName => Count == 0 ? Title : F($"{Title}, требуют внимания: {Count}");

        /// <summary>Сам пункт списка остаётся прежним, иначе после отметки пропал бы выбранный раздел.</summary>
        public void Fill(List<CheckResult> results, IEnumerable<CheckRow> rows)
        {
            Count = results.Sum(r => r.Findings.Count(f => f.Level >= Level.Warning));
            Dangerous = results.Any(r => r.Level == Level.Danger);
            Rows = rows.ToList();
            Changed();
        }
    }

    public sealed class FindingCard : Observable
    {
        private readonly bool _elevated;

        public FindingCard(CheckResult result, Finding finding, bool elevated)
        {
            Result = result;
            Finding = finding;
            _elevated = elevated;
            Level = finding.Level;
            Title = Glue(finding.Title);
            Why = Glue(finding.Reason);
            Advice = Glue(finding.Advice);
            Details = string.Join("\n", finding.Details);
            FilePath = finding.FilePath;
        }

        public CheckResult Result { get; }
        public Finding Finding { get; }
        public Level Level { get; }
        public string Title { get; }
        public string Why { get; }
        public string Advice { get; }
        public string Details { get; }
        public bool HasDetails => Details.Length > 0;
        public string FilePath { get; }
        public bool HasFile => FilePath != null && FilePath.IndexOf(":\\", StringComparison.Ordinal) == 1;

        public bool IsKnown => Finding.Mark != null;
        public bool IsNew => !IsKnown;
        public bool CanSwitchMark => IsKnown ? _elevated || !Finding.Mark.Full : Finding.CanMark;
        public bool HasButtons => HasFile || CanSwitchMark;
        public string MarkText => IsKnown ? T("Снова предупреждать") : T("Я это знаю");
        public string MarkHint => IsKnown ? T("Пункт вернётся в «Требует внимания»") : T("Пункт уйдёт из «Требует внимания». Если файл или запись изменится, предупреждение вернётся");
        public string KnownText => !IsKnown ? null : Glue(F($"Вы отметили это знакомым {Words.Day(Finding.Mark.When)}. Если файл или запись изменится, предупреждение вернётся")
            + (CanSwitchMark ? "" : ". " + T("Снять отметку можно после проверки с правами администратора")));

        /// <summary>Как читать ответ сайта. Появляется, когда он открылся.</summary>
        public string SiteHint => Glue(T("Сайт открылся в браузере. Вверху страницы видно, сколько антивирусов считают файл опасным. «Item not found» значит, что этот файл там ещё не проверяли: это не «вирус» и не «чисто», решает, знаком ли он вам"));
        public bool IsSiteOpened { get; private set; }

        public void MarkSiteOpened()
        {
            IsSiteOpened = true;
            Changed(nameof(IsSiteOpened));
        }
    }

    public sealed class CheckRow : Observable
    {
        private bool _isOpen;

        public CheckRow(CheckResult result, Level from, bool open, bool elevated)
        {
            Id = result.Id;
            Title = result.Title;
            Level = result.Level;
            Summary = Glue(result.Summary);
            Gap = result.Gap == null ? null : Glue(F($"Не удалось посмотреть: {Lower(result.Gap)}"));
            Findings = result.Findings.Where(f => f.Level >= from).Select(f => new FindingCard(result, f, elevated)).ToList();
            _isOpen = open && CanOpen;
        }

        public string Id { get; }
        public string Title { get; }
        public Level Level { get; }
        public string Summary { get; }
        public string Gap { get; }
        public bool HasGap => Gap != null;
        public List<FindingCard> Findings { get; }
        public bool CanOpen => Findings.Count > 0;
        public string SpokenName => Title + ": " + Lower(ReportText.LevelName(Level)) + ". " + Summary;

        public bool IsOpen
        {
            get => _isOpen;
            set { _isOpen = value; Changed(nameof(IsOpen)); }
        }
    }

    /// <summary>Состояние окна: начало, идёт проверка, результат.</summary>
    public sealed class Screen : Observable
    {
        private enum Phase { Start, Running, Done }

        private static readonly string Attention = T("Требует внимания");

        private readonly bool _elevated;
        private Phase _phase = Phase.Start;
        private SectionItem _selected;
        private int _finished;
        private bool _copied;
        private string _notice;
        private bool? _isWatching;

        public Screen(bool elevated, UpdateState updates = null)
        {
            _elevated = elevated;
            Updates = updates ?? new UpdateState();
            Reset();
        }

        public UpdateState Updates { get; }
        public bool CanUpdate => !IsRunning;
        public string UpdateHint => Glue(IsDone ? T("Программа закроется и откроется уже новой. Если отчёт нужен, сначала сохраните его") : T("Программа закроется и откроется уже новой"));

        public ScanReport Report { get; private set; }
        public List<CellGroup> Groups { get; private set; }
        public List<SectionItem> Sections { get; private set; }

        public bool IsStart => _phase == Phase.Start;
        public bool IsRunning => _phase == Phase.Running;
        public bool IsDone => _phase == Phase.Done;
        public bool NeedsElevation => !_elevated;

        public string StartText => _elevated ? T("Начать проверку") : T("Начать полную проверку");
        public string CopyText => _copied ? T("Скопировано") : T("Скопировать");

        public string Headline =>
            IsStart ? Glue(T("Проверим, нет ли чужого доступа и майнеров"))
            : IsRunning ? T("Идёт проверка")
            : Glue(ReportText.Verdict(Report));

        public Brush HeadlineBrush => Ink(!IsDone ? "Primary" : Report.Worst == Level.Danger ? "DangerInk" : "Primary");

        public string Lead =>
            IsStart ? Glue(T("Каждая клетка ниже: одна проверка. Обычно все вместе занимают меньше минуты"))
            : IsRunning ? Glue(F($"Готово {_finished} из {CheckList.All.Count}. Компьютером можно пользоваться, но лучше ничего тяжёлого не запускать"))
            : Glue(ReportText.Explanation(Report));

        public string PromiseText => Glue(T("Программа только смотрит: ничего не удаляет и не меняет настройки без вашей просьбы. Сведения о компьютере она никуда не отправляет, в интернет выходит только узнать о новой версии, и это можно выключить в настройках. Если что-то найдётся, она объяснит, что это и что делать."));
        public string LimitText => Glue(T("Все файлы подряд она не проверяет, это делает антивирус. Здесь видно, кто управляет компьютером, что запущено, что прячется или уже закрылось, что запускается само и что отключено в защите. У себя программа запоминает список автозапуска, программ и учётных записей, чтобы в следующий раз показать новое."));
        public string WatchText => Glue(T("Майнер может включаться, только когда вас нет, а чужое подключение длится минуты. Для этого есть «Наблюдение» слева внизу: включите его, и о подозрительном программа сообщит сразу."));
        public string RightsText => Glue(_elevated ? null
            : T("Для полной проверки Windows спросит разрешение и напишет, что издатель неизвестен: у программы нет платной цифровой подписи. Без прав администратора часть проверок будет пропущена, об этом будет написано."));

        public string SideNote => Glue(IsDone
            ? Report.Snapshot.Machine + ", " + Words.Date(Report.Snapshot.TakenAt) + "\n" + T("В отчёте есть имена программ и папок. Показывайте его только тем, кому доверяете")
            : _elevated ? T("Права администратора есть") : T("Запущена без прав администратора"));

        /// <summary>null: узнать не удалось.</summary>
        public bool? IsWatching { get => _isWatching; set { _isWatching = value; Changed(); } }
        public string WatchStatus => _isWatching == null ? T("Неизвестно") : _isWatching.Value ? T("Включено") : T("Выключено");
        public string WatchSpokenName => T("Наблюдение") + ": " + WatchStatus;

        public bool CanScanOffline => IsDone && !Report.Snapshot.Defender.Stopped;
        public string OfflineHint => CanScanOffline ? T("Защитник проверит компьютер до запуска Windows. Понадобится перезагрузка, перед ней программа спросит") : T("Защитник Windows выключен или его заменяет другой антивирус");

        /// <summary>Что Защитник ответил на просьбу об автономной проверке.</summary>
        public static string OfflineAnswer(int code) => code == 0 ? T("Защитник согласился на автономную проверку. Компьютер сейчас перезагрузится")
            : F($"Защитник не начал автономную проверку, код {"0x" + code.ToString("X8")}. Так бывает, когда работает другой антивирус или отключена среда восстановления Windows. Попробуйте начать её сами: «Безопасность Windows», «Защита от вирусов и угроз», «Параметры сканирования»");

        public string Notice { get => _notice; set { _notice = Glue(value); Changed(); } }
        public bool HasNotice => _notice != null;

        public SectionItem Selected
        {
            get => _selected;
            set { if (value == null) return; _selected = value; Changed(); }
        }

        public string ListTitle => _selected?.Title;
        public List<CheckRow> Rows => _selected?.Rows;
        public bool IsListEmpty => _selected != null && _selected.Rows.Count == 0 && !ShowsKnownNote;
        public string EmptyText => Glue(T("Здесь пусто: ничего опасного и подозрительного не нашлось. Подробности по каждой проверке есть в разделах слева"));

        public bool ShowsKnownNote => IsDone && Report.Known > 0 && _selected == Sections[0];
        public string KnownNote => Glue(_selected?.Rows.Count == 0 ? T("Здесь пусто: всё, что нашлось, вы отметили знакомым. Снять отметку можно в разделах слева")
            : T("То, что вы отметили знакомым, осталось в разделах слева. Там отметку можно снять"));

        public void Begin()
        {
            Reset();
            _phase = Phase.Running;
            Changed();
        }

        public void Accept(CheckResult result)
        {
            Groups.SelectMany(g => g.Cells).First(c => c.Id == result.Id).Fill(result);
            _finished++;
            Changed(nameof(Lead));
        }

        public void Cancel()
        {
            Reset();
            Changed();
        }

        public void Finish(ScanReport report)
        {
            Report = report;
            _phase = Phase.Done;
            Arrange();
            _selected = Sections[0];
            Changed();
        }

        /// <summary>Списки заново после отметки. Раскрытые строки остаются раскрытыми.</summary>
        public void Refresh()
        {
            Arrange();
            _copied = false;
            Changed();
        }

        private void Arrange()
        {
            foreach (Cell cell in Groups.SelectMany(g => g.Cells)) cell.Fill(Report.Results.First(r => r.Id == cell.Id));
            foreach (SectionItem section in Sections)
            {
                bool all = section.Title == Attention;
                List<CheckResult> own = all ? Report.Results.Where(r => r.Level >= Level.Warning).OrderByDescending(r => r.Level).ToList() : Report.Results.Where(r => r.Section == section.Title).ToList();
                section.Fill(own, own.Select(r => new CheckRow(r, all ? Level.Warning : Level.Ok, section.Rows.FirstOrDefault(x => x.Id == r.Id)?.IsOpen ?? all, _elevated)).ToList());
            }
        }

        public CheckRow Open(Cell cell)
        {
            SectionItem section = Sections.First(s => s.Title == cell.Section);
            CheckRow row = section.Rows.First(r => r.Id == cell.Id);
            row.IsOpen = row.CanOpen;
            Selected = section;
            return row;
        }

        public void MarkCopied()
        {
            _copied = true;
            Changed(nameof(CopyText));
        }

        private void Reset()
        {
            _phase = Phase.Start;
            _finished = 0;
            _copied = false;
            _notice = null;
            _selected = null;
            Report = null;
            Groups = CheckList.Sections.Select(s => new CellGroup { Title = s, Cells = CheckList.All.Where(c => c.Section == s).Select(c => new Cell(c)).ToList() }).ToList();
            Sections = new[] { Attention }.Concat(CheckList.Sections).Select(t => new SectionItem { Title = t }).ToList();
        }
    }
}
