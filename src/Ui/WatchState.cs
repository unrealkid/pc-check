using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    /// <summary>Странное, что наблюдение заметило сегодня.</summary>
    public sealed class StrangeEvent
    {
        public Level Level { get; set; }
        public string Time { get; set; }
        public string Title { get; set; }
    }

    /// <summary>Состояние окна наблюдения.</summary>
    public sealed class WatchState : Observable
    {
        private readonly IWatchControl _control;
        private WatchDay _today = new WatchDay();
        private string _obstacle, _autostartObstacle, _problem;
        private bool _busy;

        /// <param name="fromTray">Окно открыто значком у часов, а не из главного окна.</param>
        public WatchState(IWatchControl control, bool fromTray)
        {
            _control = control;
            FromTray = fromTray;
            Refresh();
        }

        public bool FromTray { get; }
        public bool IsRunning { get; private set; }
        public bool IsStopped => !IsRunning;
        public bool StartsWithWindows { get; private set; }
        public Level Level => IsRunning ? Level.Ok : Level.Skipped;

        public string Headline => IsRunning ? T("Наблюдение включено") : T("Наблюдение выключено");

        public string Lead => Glue(
            !IsRunning ? T("Проверка видит только то, что происходит сейчас. Наблюдение помнит и то, что было без вас")
            : _today.SavedAt != null && DateTime.Now - _today.SavedAt > WatchChecks.Silence ? F($"Последняя запись сделана в {Words.Time(_today.SavedAt.Value)}. Если за несколько минут не появится новая, остановите наблюдение и включите снова")
            : _today.Programs.Count == 0 ? T("Первые записи появятся через минуту. Если их нет дольше пяти минут, журнал не записывается: остановите наблюдение и включите снова")
            : F($"Сегодня записано {WatchChecks.Length(_today.Watched)}, программ замечено: {_today.Programs.Count}") + (HasStrange ? "" : ". " + T("Ничего странного")));

        /// <summary>Об одном и том же одна строка, время последнего раза.</summary>
        public List<StrangeEvent> Strange { get; private set; } = new List<StrangeEvent>();

        public bool HasStrange => Strange.Count > 0;

        public string Explanation => Glue(T("Программа сидит у часов и записывает, что запускалось, что выходило в интернет и что нагружало компьютер, пока вас не было. Сообщает только о подозрительном: о майнере, чужом подключении, выключенной защите.") + " "
            + F($"Журнал хранится только на этом компьютере, дней: {WatchStore.KeptDays}. Пароли в командах программа старается скрыть.") + (IsRunning ? " " + T("Если значка у часов не видно, он спрятан под стрелкой.") : ""));

        public string AutostartHint => Glue(StartsWithWindows ? T("После перезагрузки наблюдение включится само") : _autostartObstacle ?? T("Без этой отметки после перезагрузки наблюдение придётся включать снова"));

        public string Notice => Glue(_problem ?? _obstacle ?? (IsRunning && _today.Problems.Count > 0 ? F($"Сегодня в журнале есть пробелы: {string.Join("; ", _today.Problems)}") : null));
        public bool HasNotice => Notice != null;
        public bool CanControl => _obstacle == null && !_busy;
        public bool CanAutostart => CanControl && (_autostartObstacle == null || StartsWithWindows);
        public string StartText => _busy && !IsRunning ? T("Включается") : T("Включить наблюдение");
        public string StopText => _busy && IsRunning ? T("Останавливается") : T("Остановить");

        public void Refresh()
        {
            Read();
            Changed();
        }

        private void Read() =>
            Try(T("Не удалось узнать, работает ли наблюдение"), () =>
            {
                _obstacle = _control.Obstacle;
                _autostartObstacle = _control.AutostartObstacle;
                IsRunning = _control.IsRunning;
                StartsWithWindows = _control.StartsWithWindows;
                _today = _control.Today;
                List<StrangeEvent> strange = _today.Episodes.Select(e => new { e.To, Finding = WatchChecks.Judge(e) }).Where(x => x.Finding.Level >= Level.Warning).GroupBy(x => x.Finding.Title)
                    .Select(g => g.OrderByDescending(x => x.To).First()).OrderByDescending(x => x.To)
                    .Select(x => new StrangeEvent { Level = x.Finding.Level, Time = Words.Time(x.To), Title = Glue(x.Finding.Title) }).ToList();
                // Тот же список не пересоздаётся: иначе обновление по часам сбивало бы прокрутку.
                if (!strange.Select(Key).SequenceEqual(Strange.Select(Key))) Strange = strange;
            });

        private static string Key(StrangeEvent e) => e.Level + e.Time + e.Title;

        /// <summary>По часам, пока окно открыто. Сообщение о прошлой неудаче остаётся, пока хозяин не сделает что-нибудь ещё.</summary>
        public void Renew()
        {
            if (_busy) return;
            string problem = _problem;
            Read();
            _problem = _problem ?? problem;
            Changed();
        }

        public Task Start() => Switch(T("Не удалось включить наблюдение"), _control.Start);

        public Task Stop() => Switch(T("Не удалось остановить наблюдение"), _control.Stop);

        /// <summary>Включение и остановка ждут другой процесс, поэтому окно в это время не замирает.</summary>
        private async Task Switch(string failure, Action action)
        {
            if (_busy) return;
            _busy = true;
            Changed();
            string problem = null;
            try
            {
                await Task.Run(action);
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                problem = failure + ": " + error.Message;
            }
            _busy = false;
            Refresh();
            _problem = problem ?? _problem;
            Changed();
        }

        public void SetAutostart(bool on)
        {
            if (Try(T("Не удалось изменить автозапуск"), () => _control.SetAutostart(on))) Refresh();
            Changed();
        }

        public void OpenJournal()
        {
            Try(T("Не удалось открыть журнал"), () => Shell.Open(_control.WriteJournal()));
            Changed();
        }

        public bool OpenProgram()
        {
            bool opened = Try(T("Не удалось открыть программу"), () => Process.Start(new ProcessStartInfo(OwnProgram.Path) { UseShellExecute = false })?.Dispose());
            Changed();
            return opened;
        }

        private bool Try(string failure, Action action)
        {
            try
            {
                action();
                _problem = null;
                return true;
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                _problem = failure + ": " + error.Message;
                return false;
            }
        }
    }
}
