using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Ui;
using PcCheck.Watch;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Настоящее окно с выдуманными данными. Снимки пишутся в папку из переменной PCCHECK_SHOTS.</summary>
    public partial class WindowTests : IClassFixture<WindowStage>
    {
        private static readonly string Shots = Environment.GetEnvironmentVariable("PCCHECK_SHOTS");

        private readonly WindowStage _stage;

        public WindowTests(WindowStage stage) => _stage = stage;

        /// <summary>Рисует окна и проверяет, что ни одна привязка не промахнулась.</summary>
        private void Draw(Action windows)
        {
            Exception failure = null;
            _stage.Dispatcher.Invoke(() =>
            {
                _stage.Errors.Clear();
                try
                {
                    windows();
                    Assert.Empty(_stage.Errors);
                }
                catch (Exception error)
                {
                    failure = error;
                }
            });
            if (failure != null) ExceptionDispatchInfo.Capture(failure).Throw();
        }

        [Fact] public void Main_window_draws_every_state() => Draw(Main);
        [Fact] public void Known_marks_work_in_the_window() => Draw(Marks);
        [Fact] public void Watch_window_draws_every_state() => Draw(Panels);
        [Fact] public void Past_window_draws_every_state() => Draw(Past);
        [Fact] public void Settings_window_draws_every_state() => Draw(SettingsPanel);
        [Fact] public void Setup_window_draws_every_state() => Draw(SetupPanels);
        [Fact] public void New_version_is_offered() => Draw(News);
        [Fact] public void Texts_fit_in_language() => Draw(Gallery);
        [Fact] public void Text_is_readable_on_every_background() => Draw(() => CheckContrast(Application.Current));

        private static void Main()
        {
            Window(true, 1120, 760, w => Shoot(w, "1-start"));
            Window(false, 1120, 760, w =>
            {
                w.State.Notice = "Windows не дала права администратора. Можно проверить без них, но часть проверок будет пропущена";
                Shoot(w, "2-start-no-admin");
            });
            Window(true, 1120, 760, w =>
            {
                w.State.Begin();
                foreach (CheckResult r in Troubled(true).Report().Results.Take(19)) w.State.Accept(r);
                Shoot(w, "3-running");
            });
            Window(true, 1120, 860, w =>
            {
                Finish(w, Troubled(true));
                Shoot(w, "4-danger");
                w.State.Open(w.State.Groups[2].Cells[1]);
                Shoot(w, "5-section");
                w.State.Open(w.State.Groups[2].Cells[0]);
                foreach (FindingCard card in w.State.Rows.SelectMany(r => r.Findings).Where(f => f.HasFile)) card.MarkSiteOpened();
                Assert.Equal("Выключено", w.State.WatchStatus);
                Shoot(w, "15-site-opened");
            });
            Window(false, 880, 600, w =>
            {
                Finish(w, Troubled(false));
                Shoot(w, "6-smallest-window");
            });
            Window(true, 1120, 760, w =>
            {
                Finish(w, Sample.CleanPc());
                Shoot(w, "7-clean");
            });
        }

        /// <summary>Кнопка «Я это знаю» нажимается по-настоящему, отметки пишутся во временную папку.</summary>
        private static void Marks()
        {
            string home = Path.Combine(Path.GetTempPath(), "PcCheckWindow" + Guid.NewGuid().ToString("N"));
            KnownStore Store() => new KnownStore(home, Path.Combine(home, "общие"), _ => true, folder => Directory.CreateDirectory(folder));
            try
            {
                Window(true, 1120, 860, w =>
                {
                    Finish(w, Doubtful());
                    Assert.Equal(2, w.State.Sections[0].Count);
                    Shoot(w, "16-can-mark");
                    Press(w, "Я это знаю", () => w.State.Sections[0].Count == 1);
                    Assert.True(w.State.ShowsKnownNote);
                    Assert.Same(w.State.Sections[0], Descendants((DependencyObject)w.Content).OfType<ListBox>().Single().SelectedItem);
                    Assert.True(w.State.Rows.Single().IsOpen);
                    Assert.Same(w.State.Rows.Single(), Focused(w));
                    Shoot(w, "17-one-known");
                    Press(w, "Я это знаю", () => w.State.Sections[0].Count == 0);
                    Assert.Equal("Требует внимания", w.State.ListTitle);
                    Assert.NotNull(Focused(w));
                    Shoot(w, "18-all-known");

                    w.State.Open(w.State.Groups.SelectMany(g => g.Cells).First(c => c.Id == "exclusions"));
                    Shoot(w, "19-known-in-section");
                    Press(w, "Снова предупреждать", () => w.State.Sections[0].Count == 1);
                    Assert.Equal(CheckList.Protection, w.State.ListTitle);
                    Assert.True(w.State.Rows.First(r => r.Id == "exclusions").IsOpen);
                    Assert.False(w.State.HasNotice);
                    Assert.Same(w.State.Rows.First(r => r.Id == "exclusions"), Focused(w));
                }, Store());

                Window(false, 880, 1100, w =>
                {
                    Finish(w, Doubtful(), Store());
                    w.State.Open(w.State.Groups.SelectMany(g => g.Cells).First(c => c.Id == "proxy"));
                    FindingCard card = w.State.Rows.First(r => r.Id == "proxy").Findings[0];
                    Assert.True(card.IsKnown);
                    Assert.False(card.CanSwitchMark);
                    w.State.Rows.First(r => r.Id == "proxy").IsOpen = true;
                    w.ResultScroll.ScrollToEnd();
                    Shoot(w, "20-known-by-administrator");
                }, Store());
            }
            finally
            {
                Directory.Delete(home, true);
            }

            Window(false, 880, 900, w =>
            {
                Snapshot s = Sample.CleanPc();
                s.RunEntries.Add(Sample.Autostart("CustomRP", @"C:\Users\Мария\AppData\Roaming\CustomRP\CustomRP.exe", Sample.Unsigned()));
                Finish(w, s);
                Press(w, "Я это знаю", () => w.State.HasNotice);
                w.ResultScroll.ScrollToEnd();
                Shoot(w, "22-three-buttons");
            }, Store());

            string blocked = Path.GetTempFileName();
            try
            {
                Window(false, 880, 600, w =>
                {
                    Finish(w, Doubtful());
                    Press(w, "Я это знаю", () => w.State.HasNotice);
                    Assert.Equal(2, w.State.Sections[0].Count);
                    Shoot(w, "21-mark-failed");
                }, new KnownStore(blocked, blocked));
            }
            finally
            {
                File.Delete(blocked);
            }
        }

        private static Snapshot Doubtful()
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.Exclusions.AddRange(new[] { @"C:\Games\Arena", @"D:\Games\Shooter" });
            s.Settings.Proxies.Add("proxy.example.org:8080");
            return s;
        }

        private static object Focused(MainWindow window)
        {
            window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            return (FocusManager.GetFocusedElement(window) as FrameworkElement)?.DataContext;
        }

        private static void Press(MainWindow window, string text, Func<bool> done)
        {
            window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            Button button = Descendants((DependencyObject)window.Content).OfType<Button>().First(b => b.IsVisible && text.Equals(b.Content));
            window.Dispatcher.Invoke(() => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)));
            for (int i = 0; i < 2000 && !done(); i++)
            {
                Thread.Sleep(10);
                window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            }
            Assert.True(done(), text + ": ничего не произошло");
        }

        private static void Panels()
        {
            Panel(new FakeWatch(), false, "8-watch-off", w =>
            {
                Assert.Equal("Наблюдение выключено", w.State.Headline);
                Press(w, "Включить наблюдение");
                Settle(() => w.State.IsRunning);
                Assert.Equal("Наблюдение включено", w.State.Headline);
                var tick = Descendants((FrameworkElement)w.Content).OfType<CheckBox>().Single();
                tick.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.False(w.State.StartsWithWindows);
                tick.IsChecked = true;
                tick.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.True(w.State.StartsWithWindows);
                Assert.True(tick.IsChecked);
                Shoot(w, "9-watch-on");
                Press(w, "Остановить");
                Settle(() => !w.State.IsRunning);
                Assert.Equal("Наблюдение выключено", w.State.Headline);
            });
            Panel(new FakeWatch { IsRunning = true, Failure = "диск переполнен" }, true, "10-watch-tray", w =>
            {
                Press(w, "Остановить");
                Settle(() => w.State.HasNotice);
                Assert.Contains("Не удалось остановить наблюдение: диск переполнен", w.State.Notice.Replace('\u00A0', ' '));
                Assert.True(w.State.IsRunning);
                var tick = Descendants((FrameworkElement)w.Content).OfType<CheckBox>().Single();
                tick.IsChecked = true;
                tick.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.False(tick.IsChecked);
                Press(w, "Открыть журнал");
                Assert.Contains("Не удалось открыть журнал", w.State.Notice.Replace('\u00A0', ' '));
                Shoot(w, "11-watch-failure");
            });
            Panel(new FakeWatch { Obstacle = "Программа сейчас работает от имени «Админ», а за компьютером «Мария». Откройте её обычным способом, без прав администратора, и управляйте наблюдением оттуда", AutostartObstacle = "Программа открыта с флешки или из сети: пропадёт этот диск, оборвётся и наблюдение. Скопируйте её на диск компьютера и откройте оттуда" },
                false, "12-watch-obstacle", w => Assert.False(w.State.CanControl || w.State.CanAutostart));

            var silent = new FakeWatch { IsRunning = true };
            silent.Today.SavedAt = DateTime.Now.AddHours(-2);
            silent.Today.Note("Windows не отдаёт загрузку видеокарты");
            Panel(silent, true, "14-watch-gaps", w =>
            {
                Assert.Contains("Последняя запись сделана в", w.State.Lead.Replace('\u00A0', ' '));
                Assert.Contains("загрузку видеокарты", w.State.Notice.Replace('\u00A0', ' '));
            });

            FakeWatch alarmed = Alarmed();
            Panel(alarmed, true, "31-watch-strange", w =>
            {
                Assert.Equal(2, w.State.Strange.Count);
                Assert.StartsWith("Сегодня записано", w.State.Lead.Replace('\u00A0', ' '));
                Assert.DoesNotContain("Ничего странного", w.State.Lead.Replace('\u00A0', ' '));
                List<StrangeEvent> before = w.State.Strange;
                w.State.Renew();
                Assert.Same(before, w.State.Strange);
                alarmed.Today.Episodes.Add(new Episode { Kind = EpisodeKind.Protection, Subject = "", From = DateTime.Now, To = DateTime.Now });
                w.State.Renew();
                Assert.Equal(3, w.State.Strange.Count);
            });

            AskWindow question = AskWindow.OfflineScan();
            Place(question);
            question.Show();
            Shoot(question, "13-offline-question");
            Assert.True(question.RefuseButton.IsCancel);
            Assert.False(question.AcceptButton.IsDefault);
            question.Close();
        }

        private static FakeWatch Alarmed()
        {
            var watch = new FakeWatch { IsRunning = true };
            watch.Today.SavedAt = DateTime.Now;
            watch.Today.Programs.Add(new WatchedProgram { Path = @"C:\Windows\explorer.exe", First = DateTime.Now, Last = DateTime.Now });
            foreach (int minutes in new[] { 90, 30 }) watch.Today.Episodes.Add(new Episode { Kind = EpisodeKind.Load, Subject = $@"C:\Users\{Sample.Person}\AppData\Local\Temp\host.exe", From = DateTime.Now.AddMinutes(-minutes), To = DateTime.Now.AddMinutes(10 - minutes), Unsigned = true, Cpu = 72 });
            watch.Today.Episodes.Add(new Episode { Kind = EpisodeKind.RemoteSession, Subject = Sample.Person, Detail = "203.0.113.9", From = DateTime.Now.AddMinutes(-50), To = DateTime.Now.AddMinutes(-40) });
            return watch;
        }

        private static void Panel(FakeWatch watch, bool fromTray, string name, Action<WatchWindow> act)
        {
            var window = new WatchWindow(watch, fromTray);
            Place(window);
            window.Show();
            Place(window);
            Shoot(window, name);
            act(window);
            window.Close();
        }

        private static void Place(Window window)
        {
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.ShowActivated = false;
            window.Left = window.Top = -20000;
        }

        private static void Press(Window window, string text) =>
            Descendants((FrameworkElement)window.Content).OfType<Button>().Single(b => b.IsVisible && (b.Content as string) == text).RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

        private static void Settle(Func<bool> done)
        {
            var clock = Stopwatch.StartNew();
            while (!done())
            {
                Assert.True(clock.ElapsedMilliseconds < 20000, "окно не дождалось ответа");
                Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
                Thread.Sleep(10);
            }
        }

        private sealed class FakeWatch : IWatchControl
        {
            public string Failure { get; set; }
            public string StartFailure { get; set; }
            public bool IsRunning { get; set; }
            public bool StartsWithWindows { get; private set; }
            public string Obstacle { get; set; }
            public string AutostartObstacle { get; set; }
            public WatchDay Today { get; } = new WatchDay { Watched = TimeSpan.FromMinutes(195) };
            public void Start() => Do(() => IsRunning = StartFailure == null ? true : throw new IOException(StartFailure));
            public void Stop() => Do(() => IsRunning = false);
            public void SetAutostart(bool on) => Do(() => StartsWithWindows = on);

            public string WriteJournal()
            {
                Do(() => { });
                throw new InvalidOperationException("в тестах журнал не открывается");
            }

            private void Do(Action action)
            {
                if (Failure != null) throw new IOException(Failure);
                action();
            }
        }

        private static void Window(bool elevated, double width, double height, Action<MainWindow> act, KnownStore known = null)
        {
            var window = new MainWindow(false, elevated, new FakeWatch(), known) { WindowStartupLocation = WindowStartupLocation.Manual, Left = -20000, Top = -20000, Width = width, Height = height, ShowInTaskbar = false, ShowActivated = false };
            window.Show();
            act(window);
            window.Close();
        }

        private static void Finish(MainWindow window, Snapshot snapshot, KnownStore known = null)
        {
            ScanReport report = snapshot.Report();
            if (known != null)
            {
                known.Load(snapshot.Elevated && !window.State.NeedsElevation);
                report.Results.ForEach(known.Apply);
            }
            window.State.Begin();
            window.State.Finish(report);
            Assert.All(window.State.Groups.SelectMany(g => g.Cells), c => Assert.NotNull(c.Level));
        }

        private static Snapshot Troubled(bool elevated)
        {
            Snapshot s = Sample.CleanPc();
            s.Elevated = elevated;
            s.Processes.Add(Sample.Process(50, $@"C:\Users\{Sample.Person}\AppData\Local\Temp\svchost.exe", Sample.Unsigned(), "-o stratum+tcp://pool.supportxmr.com:3333 --donate-level 1"));
            s.Processes.Add(Sample.Process(51, @"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", Sample.Signed("AnyDesk Software GmbH")));
            s.Load.Add(new LoadFact { ProcessId = 50, Cpu = 61 });
            s.DnsNames.Add("pool.supportxmr.com");
            s.RunEntries.Add(Sample.Autostart("Windows Audio Host", $@"C:\Users\{Sample.Person}\AppData\Roaming\Audio\host.exe", Sample.Unsigned()));
            s.Defender.Exclusions.Add($@"C:\Users\{Sample.Person}\AppData\Local\Temp");
            s.Journal.Add(new JournalFact { Kind = JournalKind.PowerOn, When = Sample.Now.AddHours(-3) });
            if (!elevated) s.Failed["security"] = s.Failed["wmi"] = "Нужны права администратора";
            return s;
        }

        private static void Shoot(Window window, string name, double scale = 1)
        {
            window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            var content = (FrameworkElement)window.Content;
            Assert.True(content.ActualWidth > 0);
            foreach (ButtonBase button in Descendants(content).OfType<ButtonBase>().Where(b => b.IsVisible && b.Focusable))
                Assert.False(string.IsNullOrWhiteSpace(AutomationProperties.GetName(button)) && !(button.Content is string text && text.Length > 0), name + ": кнопка без имени");
            if (string.IsNullOrEmpty(Shots)) return;

            var drawing = new DrawingVisual();
            using (DrawingContext context = drawing.RenderOpen())
            {
                var area = new Rect(0, 0, content.ActualWidth, content.ActualHeight);
                context.DrawRectangle(window.Background, null, area);
                context.DrawRectangle(new VisualBrush(content) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top, ViewboxUnits = BrushMappingMode.Absolute, Viewbox = area }, null, area);
            }
            var bitmap = new RenderTargetBitmap((int)(content.ActualWidth * scale), (int)(content.ActualHeight * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
            bitmap.Render(drawing);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            Directory.CreateDirectory(Shots);
            using (FileStream file = File.Create(Path.Combine(Shots, name + ".png"))) encoder.Save(file);
        }

        private static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
        {
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
            {
                DependencyObject child = VisualTreeHelper.GetChild(parent, i);
                yield return child;
                foreach (DependencyObject next in Descendants(child)) yield return next;
            }
        }

        private static void CheckContrast(Application application)
        {
            var pairs = new List<string[]>();
            foreach (string ground in new[] { "Page", "Side", "Sheet", "Raised" })
                foreach (string ink in new[] { "Primary", "Secondary", "Muted", "DangerInk", "WarningInk" }) pairs.Add(new[] { ink, ground });
            foreach (string level in Enum.GetNames(typeof(Level))) pairs.Add(new[] { level + "Ink", level + "Fill" });
            foreach (string button in new[] { "Accent", "AccentHover", "AccentPressed" }) pairs.Add(new[] { "Sheet", button });
            pairs.Add(new[] { "Primary", "WarningFill" });
            pairs.Add(new[] { "Primary", "Pressed" });
            pairs.Add(new[] { "Muted", "SkippedFill" });
            foreach (string[] pair in pairs)
            {
                double a = Luminance(application, pair[0]), b = Luminance(application, pair[1]);
                double contrast = (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
                Assert.True(contrast >= 4.5, pair[0] + " на " + pair[1] + ": " + contrast.ToString("0.00"));
            }
        }

        private static double Luminance(Application application, string brush)
        {
            Color color = ((SolidColorBrush)application.FindResource(brush)).Color;
            double Channel(byte value) => value / 255.0 <= 0.04045 ? value / 255.0 / 12.92 : Math.Pow((value / 255.0 + 0.055) / 1.055, 2.4);
            return 0.2126 * Channel(color.R) + 0.7152 * Channel(color.G) + 0.0722 * Channel(color.B);
        }
    }
}
