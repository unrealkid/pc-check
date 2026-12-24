using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Setup;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    public enum SetupTask { Install, Update, Remove }

    /// <summary>Клетка хода работы.</summary>
    public sealed class SetupCell : Observable
    {
        private Level? _level;

        public Level? Level
        {
            get => _level;
            set
            {
                if (_level == value) return;
                _level = value;
                Changed();
            }
        }
    }

    /// <summary>Состояние окна, которое ставит, обновляет и удаляет программу. Все надписи берутся заново при смене языка.</summary>
    public sealed class SetupState : Observable
    {
        public const int CellCount = 50;

        private enum Page { Choose, Working, Done, Failed }

        private readonly ISetupWork _work;
        private Page _page;
        private Language _language;
        private CancellationTokenSource _stop;
        private double _share;
        private string _notice;

        internal SetupState(ISetupWork work, SetupTask task)
        {
            _work = work;
            Task = task;
            _page = task == SetupTask.Update ? Page.Working : Page.Choose;
            _language = Languages.First(l => l.Code == Code);
            Watches = work.Installed == null || work.WatchesNow;
        }

        public SetupTask Task { get; }
        public IReadOnlyList<Language> Languages => All;
        public IReadOnlyList<SetupCell> Cells { get; } = Enumerable.Range(0, CellCount).Select(_ => new SetupCell()).ToList();

        public Language Language
        {
            get => _language;
            set
            {
                if (value == null || value == _language) return;
                _language = value;
                Use(value.Code);
                Changed();
            }
        }

        public bool IsChoosing => _page == Page.Choose;
        public bool IsWorking => _page == Page.Working;
        public bool IsDone => _page == Page.Done;
        public bool IsFailed => _page == Page.Failed;
        public bool ChoosesLanguage => IsChoosing && Task == SetupTask.Install;
        public bool ConfirmsRemoval => IsChoosing && Task == SetupTask.Remove;
        public bool CanOpen => IsDone && Task == SetupTask.Install;
        public bool CanStop => IsWorking && Task == SetupTask.Update;
        public bool CanClose => IsDone && Task != SetupTask.Install || IsFailed;

        /// <summary>Настройки хозяина и список полной проверки тоже убрать.</summary>
        public bool RemovesData { get; set; }
        public bool Watches { get; set; }
        public bool OnDesktop { get; set; } = true;

        public string Name => OwnProgram.Name;
        public string VersionText => F($"Версия {Release.Installed}");

        public string Headline
        {
            get
            {
                switch (_page)
                {
                    case Page.Choose: return Task == SetupTask.Install ? T("Выберите язык") : T("Удалить программу?");
                    case Page.Working: return Task == SetupTask.Install ? T("Устанавливаю") : Task == SetupTask.Update ? T("Обновляю") : T("Удаляю");
                    case Page.Done: return Task == SetupTask.Install ? T("Программа установлена") : Task == SetupTask.Update ? T("Программа обновлена") : T("Программа удалена");
                    default: return Task == SetupTask.Install ? T("Установить не получилось") : Task == SetupTask.Update ? T("Обновить не получилось") : T("Удалить не получилось");
                }
            }
        }

        public string Lead
        {
            get
            {
                switch (_page)
                {
                    case Page.Choose:
                        if (Task == SetupTask.Remove) return Glue(T("С компьютера уйдут программа, ярлыки и наблюдение"));
                        Version installed = _work.Installed;
                        return installed == null ? null : installed == Release.Installed ? Glue(F($"Эта версия уже стоит, она будет установлена заново"))
                            : Glue(F($"Сейчас стоит версия {installed}, вместо неё будет {Release.Installed}"));
                    case Page.Working: return Glue(Task != SetupTask.Update ? T("Это займёт несколько секунд") : _share <= 0 ? T("Спрашиваю у GitHub последнюю версию") : F($"Скачано {_share:P0}"));
                    case Page.Done: return Glue(Task == SetupTask.Install ? T("Она есть в меню «Пуск». Что она проверит:") : null);
                    default: return null;
                }
            }
        }

        public bool HasLead => Lead != null;
        public string Notice => _notice;
        public bool HasNotice => _notice != null;

        public string WatchLabel => T("Наблюдать за компьютером");
        public string WatchHint => Glue(T("Значок у часов включается вместе с Windows и предупреждает о майнере или чужом входе"));
        public string DesktopLabel => T("Ярлык на рабочем столе");
        public string RightsHint => Glue(T("Windows спросит разрешение и напишет, что издатель неизвестен: у программы нет платной цифровой подписи"));
        public string DataLabel => T("Удалить и записи программы");
        public string DataHint => Glue(T("Журнал наблюдения, отметки «Я это знаю» и настройки"));

        public string InstallText => T("Установить");
        public string RemoveText => T("Удалить");
        public string OpenText => T("Открыть");
        public string StopText => T("Отмена");
        public string RetryText => T("Повторить");
        public string CloseText => T("Закрыть");

        /// <summary>Те же разделы, что и в самой программе.</summary>
        public IReadOnlyList<string> Promises => new[] { T("Майнеры"), T("Удалённое управление"), T("Следы и журналы") };

        /// <summary>true: всё сделано.</summary>
        public async Task<bool> Run()
        {
            _page = Page.Working;
            _notice = null;
            _share = 0;
            Fill(0);
            Changed();
            using (_stop = new CancellationTokenSource())
                try
                {
                    _notice = Glue(await Work(_stop.Token));
                    Fill(1);
                    _page = Page.Done;
                }
                catch (OperationCanceledException error)
                {
                    // Отказ хозяина не ошибка: окно возвращается к началу. У обновления начала нет.
                    _page = Task == SetupTask.Update ? Page.Failed : Page.Choose;
                    _notice = Glue(_stop.IsCancellationRequested ? T("Вы отменили обновление, программа осталась прежней") : error.Message);
                    Fill(0);
                }
                catch (Exception error) when (WatchControl.IsExpected(error) || error is InvalidDataException || error is HttpRequestException)
                {
                    _page = Page.Failed;
                    _notice = Glue(error.Message);
                    foreach (SetupCell cell in Cells.Where(c => c.Level == null).Take(1)) cell.Level = Level.Danger;
                }
            _stop = null;
            Changed();
            return IsDone;
        }

        private async Task<string> Work(CancellationToken stop)
        {
            if (Task == SetupTask.Install) return await _work.Install(_language.Code, Watches, OnDesktop);
            if (Task == SetupTask.Remove) return await _work.Remove(RemovesData);
            return await _work.Update(new Progress<double>(share =>
            {
                if (!IsWorking) return;
                _share = share;
                Fill(share);
                Changed(nameof(Lead));
            }), stop);
        }

        public void Stop() => _stop?.Cancel();

        /// <summary>true: программа открылась.</summary>
        public bool Open()
        {
            try
            {
                _work.Open();
                return true;
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                _notice = Glue(error.Message);
                Changed();
                return false;
            }
        }

        /// <summary>Ход установки снаружи не виден, поэтому клетки просто идут одна за другой и ждут конца у последних.</summary>
        public void Advance()
        {
            if (!IsWorking || Task == SetupTask.Update) return;
            SetupCell next = Cells.Take(CellCount - 5).FirstOrDefault(c => c.Level == null);
            if (next != null) next.Level = Level.Ok;
        }

        private void Fill(double share)
        {
            int done = (int)Math.Round(CellCount * Math.Min(1, Math.Max(0, share)));
            for (int i = 0; i < CellCount; i++) Cells[i].Level = i < done ? Level.Ok : (Level?)null;
        }
    }
}
