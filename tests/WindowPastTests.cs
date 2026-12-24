using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Ui;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Окно истории и окно настроек.</summary>
    public partial class WindowTests
    {
        private static void Past()
        {
            var late = new TaskCompletionSource<Snapshot>();
            PastPanel(() => late.Task, "23-past-loading", w =>
            {
                Assert.True(w.State.IsLoading);
                late.SetResult(Lived());
                Settle(() => w.State.IsReady);
                Assert.Equal(new[] { "Всё", "Без вас", "Странное" }, w.State.Filters.Select(f => f.Title));
                Assert.DoesNotContain(w.State.Rows.OfType<PastLine>(), l => l.Title.Contains("Telegram"));
                Shoot(w, "24-past");

                var tick = Descendants((FrameworkElement)w.Content).OfType<CheckBox>().Single();
                tick.IsChecked = true;
                Assert.Contains(w.State.Rows.OfType<PastLine>(), l => l.Title.Contains("Telegram"));
                Shoot(w, "25-past-with-launches");

                w.FilterList.SelectedIndex = 1;
                Assert.NotEmpty(w.State.Rows);
                Assert.All(w.State.Rows.OfType<PastLine>(), l => Assert.True(l.WithoutOwner));
                w.FilterList.SelectedIndex = 2;
                Assert.NotEmpty(w.State.Rows);
                Assert.All(w.State.Rows.OfType<PastLine>(), l => Assert.True(l.IsStrange));
                Shoot(w, "26-past-strange");
            });

            PastPanel(() => Task.FromResult(new Snapshot { TakenAt = Sample.Now }), "27-past-empty", w =>
            {
                Settle(() => w.State.IsReady);
                Assert.True(w.State.IsEmpty);
                w.FilterList.SelectedIndex = 1;
                Assert.Contains("пока оно выключено", w.State.Filter.Empty.Replace('\u00A0', ' '));
                Shoot(w, "27-past-empty");
            });

            bool broken = true;
            PastPanel(() => broken ? Task.FromException<Snapshot>(new IOException("диск не отвечает")) : Task.FromResult(Lived()), "28-past-failed", w =>
            {
                Settle(() => w.State.HasProblem);
                Assert.Contains("диск не отвечает", w.State.Problem.Replace('\u00A0', ' '));
                Shoot(w, "28-past-failed");
                broken = false;
                Press(w, "Повторить");
                Settle(() => w.State.IsReady);
                Assert.False(w.State.HasProblem);
                Assert.NotEmpty(w.State.Rows);
            });
        }

        private static Snapshot Lived()
        {
            Snapshot s = Sample.CleanPc();
            DateTime now = Sample.Now, morning = now.Date.AddHours(8).AddMinutes(12);
            s.AddJournal(new[]
            {
                new JournalFact { Kind = JournalKind.PowerOn, When = morning }, new JournalFact { Kind = JournalKind.LocalLogon, When = morning.AddMinutes(1), User = Sample.Person },
                new JournalFact { Kind = JournalKind.Sleep, When = morning.AddDays(-1).AddHours(14) }, new JournalFact { Kind = JournalKind.PowerOn, When = morning.AddDays(-1) },
                new JournalFact { Kind = JournalKind.RemoteDesktopLogon, When = morning.AddDays(-1).AddHours(3), User = Sample.Person, Address = "203.0.113.9" },
                new JournalFact { Kind = JournalKind.ExclusionAdded, When = morning.AddDays(-1).AddHours(3.2), Text = $@"C:\Users\{Sample.Person}\AppData\Local\Temp" },
                new JournalFact { Kind = JournalKind.LogCleared, When = morning.AddDays(-1).AddHours(3.4), Text = "Security", User = Sample.Person },
                new JournalFact { Kind = JournalKind.PowerOff, When = morning.AddDays(-2).AddHours(12) },
            }.ToList());
            s.Launches.Add(new LaunchFact { Name = "Telegram.exe", Path = $@"C:\Users\{Sample.Person}\AppData\Roaming\Telegram Desktop\Telegram.exe", When = morning.AddMinutes(5), Source = "Prefetch", File = Sample.Signed("Telegram FZ-LLC") });
            var day = new WatchDay { Date = morning.AddDays(-1).Date };
            day.Absences.Add(new Absence { From = morning.AddDays(-1).AddHours(2.5), To = morning.AddDays(-1).AddHours(4), Locked = true });
            day.Episodes.Add(new Episode { Kind = EpisodeKind.Load, Subject = $@"C:\Users\{Sample.Person}\AppData\Local\Temp\host.exe", From = morning.AddDays(-1).AddHours(3.5), To = morning.AddDays(-1).AddHours(3.9), Unsigned = true, Cpu = 72 });
            s.Watch.Days.Add(day);
            return s;
        }

        private static bool Wait(Task<bool> work)
        {
            Settle(() => work.IsCompleted);
            return work.Result;
        }

        private static void PastPanel(Func<Task<Snapshot>> read, string name, Action<PastWindow> act)
        {
            var window = new PastWindow(read);
            Place(window);
            window.Show();
            Shoot(window, name);
            act(window);
            window.Close();
        }

        /// <summary>Настройки пишутся во временную папку, программа заново не открывается.</summary>
        private static void SettingsPanel()
        {
            string home = Path.Combine(Path.GetTempPath(), "PcCheckSettings" + Guid.NewGuid().ToString("N"));
            try
            {
                int opened = 0;
                SettingsWindow Create(FakeWatch watch)
                {
                    var window = new SettingsWindow(new Settings(home), watch, new UpdateState(new FakeReleases()), true, () => opened++);
                    Place(window);
                    return window;
                }

                SettingsWindow w = Create(new FakeWatch { IsRunning = true, Failure = "диск переполнен" });
                w.Show();
                Assert.Equal("ru", w.State.Language.Code);
                Shoot(w, "29-settings");
                w.UpdatesBox.IsChecked = false;
                w.UpdatesBox.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.False(new Settings(home).ChecksUpdates);
                Assert.False(w.UpdatesBox.IsChecked);

                w.LanguageList.SelectedItem = w.State.Languages.First(l => l.Code == "de");
                Assert.True(w.State.IsLanguageChanged);
                w.ApplyButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Settle(() => w.State.HasNotice);
                Assert.True(w.State.IsIdle);
                Assert.Equal(0, opened);
                Assert.DoesNotContain("наблюдение выключено", w.State.Notice.Replace('\u00A0', ' '));
                Shoot(w, "30-settings-failed");
                w.Close();

                // Остановилось, но включиться не смогло: повторное нажатие обязано его вернуть.
                var stuck = new FakeWatch { IsRunning = true, StartFailure = "нет ответа" };
                SettingsWindow again = Create(stuck);
                again.Show();
                Assert.False(Wait(again.State.Apply()));
                Assert.False(stuck.IsRunning);
                Assert.Contains("наблюдение выключено", again.State.Notice.Replace('\u00A0', ' '));
                stuck.StartFailure = null;
                Assert.True(Wait(again.State.Apply()));
                Assert.True(stuck.IsRunning);
                Assert.Equal(1, opened);
                opened = 0;
                again.Close();

                SettingsWindow idle = Create(new FakeWatch());
                Assert.True(Wait(idle.State.Apply()));
                Assert.Equal(1, opened);
                opened = 0;
                idle.Close();

                SettingsWindow second = Create(new FakeWatch { IsRunning = true });
                second.Dispatcher.BeginInvoke(new Action(() =>
                {
                    second.LanguageList.SelectedItem = second.State.Languages.First(l => l.Code == "de");
                    second.ApplyButton.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                }), DispatcherPriority.ApplicationIdle);
                Assert.True(second.ShowDialog());
                Assert.Equal(1, opened);
                Assert.Equal("de", new Settings(home).Language);
            }
            finally
            {
                if (Directory.Exists(home)) Directory.Delete(home, true);
            }
        }
    }
}
