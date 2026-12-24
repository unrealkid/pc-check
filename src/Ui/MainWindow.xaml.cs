using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Microsoft.Win32;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    public partial class MainWindow : Window
    {
        private const int CancelledByUser = 1223;

        private readonly Screen _screen;
        private readonly IWatchControl _watch;
        private readonly KnownStore _known;
        private CancellationTokenSource _stop;
        private bool _marking;

        /// <param name="notice">Что не удалось при запуске.</param>
        public MainWindow(bool startNow, bool elevated, IWatchControl watch = null, KnownStore known = null, string notice = null, UpdateState updates = null)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            _screen = new Screen(elevated, updates) { Notice = notice };
            DataContext = _screen;
            _watch = watch ?? new WatchControl(OwnFolder.Default);
            _known = known ?? KnownStore.Default;
            RefreshWatch();
            Activated += (_, __) => RefreshWatch();
            Loaded += async (_, __) =>
            {
                if (startNow) await Scan();
                else StartButton.Focus();
            };
            Closed += (_, __) => _stop?.Cancel();
        }

        public Screen State => _screen;

        private async void StartFull(object sender, RoutedEventArgs e)
        {
            if (!_screen.NeedsElevation)
            {
                await Scan();
                return;
            }
            try
            {
                OwnProgram.StartAsAdministrator(OwnProgram.ScanArgument + " " + OwnProgram.LanguageArgument + " " + Code)?.Dispose();
                Close();
            }
            catch (InvalidOperationException error)
            {
                _screen.Notice = error.Message;
            }
            catch (Win32Exception error)
            {
                // Кроме отказа хозяина бывают запрет политикой, блокировка антивирусом и вынутая флешка.
                _screen.Notice = error.NativeErrorCode == CancelledByUser
                    ? T("Windows не дала права администратора. Можно проверить без них, но часть проверок будет пропущена")
                    : T("Не удалось открыть программу") + ": " + error.Message;
            }
        }

        /// <summary>Спрашивает о новой версии, если хозяин этого не запретил. Неудача видна в настройках и проверке не мешает.</summary>
        public async Task LookForUpdate()
        {
            bool allowed;
            try
            {
                allowed = new Settings(OwnFolder.Default).ChecksUpdates;
            }
            catch (Exception error) when (error is IOException || error is InvalidDataException || error is UnauthorizedAccessException)
            {
                // Что выбрал хозяин, неизвестно, поэтому в интернет программа не идёт.
                _screen.Notice = F($"Не удалось прочитать настройки: {error.Message}");
                return;
            }
            if (allowed) await _screen.Updates.Look();
        }

        private void OpenNews(object sender, RoutedEventArgs e) => Open(_screen.Updates.Page);

        private void StartUpdate(object sender, RoutedEventArgs e)
        {
            string problem = _screen.Updates.Start();
            if (problem == null) Close();
            else _screen.Notice = problem;
        }

        private async void StartLimited(object sender, RoutedEventArgs e) => await Scan();

        private void Stop(object sender, RoutedEventArgs e) => _stop?.Cancel();

        private async Task Scan()
        {
            if (_screen.IsRunning) return;
            using (var source = new CancellationTokenSource())
            {
                _stop = source;
                _screen.Begin();
                Screen screen = _screen;
                CancellationToken stop = source.Token;
                var progress = new Progress<CheckResult>(r => { if (screen.IsRunning) screen.Accept(r); });
                try
                {
                    ScanReport report = await Task.Run(() => new Scanner(OwnFolder.Default).RunAsync(progress, stop));
                    _screen.Finish(report);
                    ResultScroll.ScrollToTop();
                    await Remember(report);
                }
                catch (OperationCanceledException)
                {
                    _screen.Cancel();
                }
                // Пока список сохранялся, хозяин мог начать новую проверку: её остановка уже не наша.
                if (_stop == source) _stop = null;
            }
        }

        private async Task Remember(ScanReport report)
        {
            try
            {
                await Task.Run(() => HistoryStore.Default.Remember(report.Snapshot));
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                _screen.Notice = F($"Не удалось запомнить список для следующего сравнения: {error.Message}");
            }
        }

        private void RefreshWatch()
        {
            try
            {
                _screen.IsWatching = _watch.IsRunning;
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                _screen.IsWatching = null;
            }
        }

        private void OpenWatch(object sender, RoutedEventArgs e)
        {
            new WatchWindow(_watch, false) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner }.ShowDialog();
            RefreshWatch();
        }

        /// <summary>Готовая проверка уже прочитала всё, что нужно истории.</summary>
        private void OpenPast(object sender, RoutedEventArgs e)
        {
            Snapshot ready = _screen.Report?.Snapshot;
            PastWindow.Open(ready == null ? (Func<Task<Snapshot>>)PastWindow.Collect : () => Task.FromResult(ready), this);
        }

        private void OpenSettings(object sender, RoutedEventArgs e)
        {
            Settings settings = null;
            Attempt(T("Не удалось прочитать настройки"), () => settings = new Settings(OwnFolder.Default));
            if (settings == null) return;
            var window = new SettingsWindow(settings, _watch, _screen.Updates, _screen.IsDone) { Owner = this, WindowStartupLocation = WindowStartupLocation.CenterOwner };
            if (window.ShowDialog() == true) Close();
            else RefreshWatch();
        }

        private async void StartOffline(object sender, RoutedEventArgs e)
        {
            AskWindow question = AskWindow.OfflineScan();
            question.Owner = this;
            if (question.ShowDialog() != true) return;
            try
            {
                _screen.Notice = Screen.OfflineAnswer(await Task.Run(() => _screen.NeedsElevation ? AskForOfflineScan() : OfflineScan.Start()));
            }
            catch (InvalidOperationException error)
            {
                _screen.Notice = error.Message;
            }
            catch (Win32Exception error)
            {
                _screen.Notice = error.NativeErrorCode == CancelledByUser ? T("Windows не дала права администратора, без них автономная проверка не начнётся")
                    : T("Не удалось открыть программу") + ": " + error.Message;
            }
        }

        private static int AskForOfflineScan()
        {
            using (Process helper = OwnProgram.StartAsAdministrator(OwnProgram.OfflineArgument))
            {
                helper.WaitForExit();
                return helper.ExitCode;
            }
        }

        private void SectionChanged(object sender, SelectionChangedEventArgs e) => ResultScroll.ScrollToTop();

        private async void OpenCell(object sender, RoutedEventArgs e)
        {
            CheckRow row = _screen.Open((Cell)((FrameworkElement)sender).DataContext);
            await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Loaded);
            FindRow(ResultScroll, row)?.BringIntoView();
        }

        private static FrameworkElement FindRow(DependencyObject parent, CheckRow row)
        {
            for (int i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(parent); i++)
            {
                DependencyObject child = System.Windows.Media.VisualTreeHelper.GetChild(parent, i);
                if (child is Border border && ReferenceEquals(border.DataContext, row)) return border;
                FrameworkElement found = FindRow(child, row);
                if (found != null) return found;
            }
            return null;
        }

        private void SaveReport(object sender, RoutedEventArgs e)
        {
            var dialog = new SaveFileDialog
            {
                Title = T("Куда сохранить отчёт"),
                FileName = OwnProgram.Name + " " + _screen.Report.Snapshot.TakenAt.ToString("yyyy-MM-dd HH-mm") + ".txt",
                Filter = T("Текстовый файл") + "|*.txt",
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            };
            if (dialog.ShowDialog(this) != true) return;
            Attempt(T("Не удалось сохранить отчёт"), () => File.WriteAllText(dialog.FileName, ReportText.Build(_screen.Report), new UTF8Encoding(true)));
        }

        private void CopyReport(object sender, RoutedEventArgs e) =>
            Attempt(T("Не удалось скопировать отчёт"), () =>
            {
                Clipboard.SetDataObject(ReportText.Build(_screen.Report), true);
                _screen.MarkCopied();
            });

        private void OpenSecurity(object sender, RoutedEventArgs e) => Open("windowsdefender://threat/");

        private void ShowFile(object sender, RoutedEventArgs e)
        {
            string path = OnDisk(((FindingCard)((FrameworkElement)sender).DataContext).FilePath);
            if (!File.Exists(path)) _screen.Notice = F($"Файла уже нет на диске: {path}");
            else Attempt(T("Не удалось открыть папку"), () => Shell.ShowInFolder(path));
        }

        /// <summary>Файл бывает спрятан внутри другого: «письмо.txt:program.exe». В папке виден только внешний.</summary>
        internal static string OnDisk(string path)
        {
            int inside = path.IndexOf(':', Math.Min(path.Length, path.StartsWith(@"\\", StringComparison.Ordinal) ? 6 : 2));
            return inside < 0 ? path : path.Substring(0, inside);
        }

        private async void CheckFile(object sender, RoutedEventArgs e)
        {
            var card = (FindingCard)((FrameworkElement)sender).DataContext;
            try
            {
                string hash = await Task.Run(() => FilePrint.Of(card.FilePath));
                Attempt(T("Не удалось открыть сайт VirusTotal"), () =>
                {
                    Shell.Open("https://www.virustotal.com/gui/file/" + hash);
                    card.MarkSiteOpened();
                });
            }
            catch (Exception error) when (KnownStore.IsUnreadable(error))
            {
                _screen.Notice = F($"Не удалось прочитать файл: {error.Message}");
            }
        }

        /// <summary>«Я это знаю» и «Снова предупреждать».</summary>
        private async void SwitchMark(object sender, RoutedEventArgs e)
        {
            if (_marking) return;
            _marking = true;
            var card = (FindingCard)((FrameworkElement)sender).DataContext;
            ScanReport report = _screen.Report;
            bool full = !_screen.NeedsElevation, wasKnown = card.IsKnown;
            try
            {
                KnownMark mark = null;
                if (wasKnown) await Task.Run(() => _known.Forget(card.Finding.Mark, full));
                else mark = await Task.Run(() => _known.Remember(card.Result, card.Finding, full));
                // Пока читался файл, проверку могли начать заново: она уже увидит отметку сама.
                if (!ReferenceEquals(report, _screen.Report)) return;
                if (wasKnown) card.Result.Release(card.Finding);
                else card.Result.Accept(card.Finding, mark);
                _screen.Notice = null;
                _screen.Refresh();
                await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Loaded);
                FocusNear(card.Result.Id);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                _screen.Notice = (wasKnown ? T("Не удалось снять отметку") : T("Не удалось запомнить отметку")) + ": " + error.Message;
            }
            finally
            {
                _marking = false;
            }
        }

        /// <summary>Нажатая кнопка исчезла вместе с пунктом. Без этого клавиатура вернулась бы в начало окна.</summary>
        private void FocusNear(string check)
        {
            CheckRow row = _screen.Rows.FirstOrDefault(r => r.Id == check) ?? _screen.Rows.FirstOrDefault();
            FrameworkElement place = row == null ? null : FindRow(ResultScroll, row);
            if (place == null) SectionList.Focus();
            else place.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
        }

        private void Open(string address) => Attempt(F($"Не удалось открыть {address}"), () => Shell.Open(address));

        private void Attempt(string failure, Action action)
        {
            try
            {
                action();
                if (_screen.HasNotice) _screen.Notice = null;
            }
            catch (Exception error) when (error is IOException || error is InvalidDataException || error is UnauthorizedAccessException || error is Win32Exception || error is ExternalException)
            {
                _screen.Notice = failure + ": " + error.Message;
            }
        }
    }
}
