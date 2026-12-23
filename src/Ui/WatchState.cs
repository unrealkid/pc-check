using System;
using System.Diagnostics;
using System.Threading.Tasks;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;

namespace PcCheck.Ui
{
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

        public string Headline => IsRunning ? "Наблюдение включено" : "Наблюдение выключено";

        public string Lead => Glue(
            !IsRunning ? "Проверка видит только то, что происходит сейчас. Наблюдение помнит и то, что было без вас"
            : _today.SavedAt != null && DateTime.Now - _today.SavedAt > WatchChecks.Silence ? "Последняя запись сделана в " + _today.SavedAt.Value.ToString("HH:mm") + ". Если за несколько минут не появится новая, остановите наблюдение и включите снова"
            : _today.Programs.Count == 0 ? "Первые записи появятся через минуту. Если их нет дольше пяти минут, журнал не записывается: остановите наблюдение и включите снова"
            : "Сегодня записано " + WatchChecks.Length(_today.Watched) + ", программ замечено: " + _today.Programs.Count);

        public string Explanation => Glue("Программа сидит у часов и записывает, что запускалось, что выходило в интернет и что нагружало компьютер, пока вас не было. О подозрительном сообщает сразу. "
            + "Журнал хранится " + WatchStore.KeptDays + " дней только на этом компьютере, пароли в командах программа старается скрыть." + (IsRunning ? " Если значка у часов не видно, он спрятан под стрелкой." : ""));

        public string AutostartHint => Glue(StartsWithWindows ? "После перезагрузки наблюдение включится само" : _autostartObstacle ?? "Без этой отметки после перезагрузки наблюдение придётся включать снова");

        public string Notice => Glue(_problem ?? _obstacle ?? (IsRunning && _today.Problems.Count > 0 ? "Сегодня в журнале есть пробелы: " + string.Join("; ", _today.Problems) : null));
        public bool HasNotice => Notice != null;
        public bool CanControl => _obstacle == null && !_busy;
        public bool CanAutostart => CanControl && (_autostartObstacle == null || StartsWithWindows);
        public string StartText => _busy && !IsRunning ? "Включается" : "Включить наблюдение";
        public string StopText => _busy && IsRunning ? "Останавливается" : "Остановить";

        public void Refresh()
        {
            Try("Не удалось узнать, работает ли наблюдение", () =>
            {
                _obstacle = _control.Obstacle;
                _autostartObstacle = _control.AutostartObstacle;
                IsRunning = _control.IsRunning;
                StartsWithWindows = _control.StartsWithWindows;
                _today = _control.Today;
            });
            Changed();
        }

        public Task Start() => Switch("Не удалось включить наблюдение", _control.Start);

        public Task Stop() => Switch("Не удалось остановить наблюдение", _control.Stop);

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
            if (Try("Не удалось изменить автозапуск", () => _control.SetAutostart(on))) Refresh();
            Changed();
        }

        public void OpenJournal()
        {
            Try("Не удалось открыть журнал", () => Shell.Open(_control.WriteJournal()));
            Changed();
        }

        public bool OpenProgram()
        {
            bool opened = Try("Не удалось открыть программу", () => Process.Start(new ProcessStartInfo(OwnProgram.Path) { UseShellExecute = false })?.Dispose());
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
