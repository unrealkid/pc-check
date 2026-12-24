using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using PcCheck.Model;
using PcCheck.Setup;
using PcCheck.Ui;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Окно установки и полоса «Вышла версия».</summary>
    public partial class WindowTests
    {
        private sealed class FakeSetup : ISetupWork
        {
            public Version Installed { get; set; }
            public bool WatchesNow { get; set; }
            public Exception Failure { get; set; }
            public string Notice { get; set; }
            public string Done { get; private set; } = "";
            public TaskCompletionSource<bool> Gate { get; set; }

            private async Task<string> Do(string what, CancellationToken stop = default)
            {
                if (Gate != null) using (stop.Register(() => Gate.TrySetCanceled())) await Gate.Task;
                if (Failure != null) throw Failure;
                Done += what;
                return Notice;
            }

            public Task<string> Install(string language, bool watch, bool desktop) => Do("install " + language + " " + watch + " " + desktop + ";");
            public Task<string> Remove(bool data) => Do("remove " + data + ";");
            public Exception CannotOpen { get; set; }

            public void Open()
            {
                if (CannotOpen != null) throw CannotOpen;
                Done += "open;";
            }

            public Task<string> Update(IProgress<double> progress, CancellationToken stop)
            {
                progress.Report(0.43);
                return Do("update;", stop);
            }
        }

        private static SetupWindow Setup(FakeSetup work, SetupTask task)
        {
            var window = new SetupWindow(work, task);
            Place(window);
            window.Show();
            return window;
        }

        private static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

        private static void SetupPanels()
        {
            var work = new FakeSetup { Gate = new TaskCompletionSource<bool>() };
            SetupWindow w = Setup(work, SetupTask.Install);
            try
            {
                Assert.True(w.State.Watches);
                Shoot(w, "40-setup-language");
                w.LanguageList.SelectedItem = w.State.Languages.First(l => l.Code == "en");
                Assert.Equal("en", Lang.Code);
                Assert.StartsWith("en-", w.Language.IetfLanguageTag);
                Shoot(w, "41-setup-english");
            }
            finally
            {
                w.LanguageList.SelectedItem = w.State.Languages.First(l => l.Code == "ru");
            }
            Assert.Equal("Проверка ПК", w.State.Name);
            w.DesktopBox.IsChecked = false;
            Click(w.InstallButton);
            // Где анимация в Windows выключена, клетки до конца работы стоят на месте.
            if (SystemParameters.ClientAreaAnimation) Settle(() => w.State.Cells.Count(c => c.Level == Level.Ok) >= 20);
            else Assert.All(w.State.Cells, c => Assert.Null(c.Level));
            Shoot(w, "42-setup-working");
            w.Close();
            Assert.True(w.IsVisible);
            work.Gate.SetResult(true);
            Settle(() => w.State.IsDone);
            Assert.All(w.State.Cells, c => Assert.Equal(Level.Ok, c.Level));
            Shoot(w, "43-setup-done");
            work.CannotOpen = new IOException("антивирус убрал файл");
            Click(w.OpenButton);
            Assert.True(w.IsVisible);
            Assert.True(w.State.HasNotice);
            work.CannotOpen = null;
            Click(w.OpenButton);
            Assert.False(w.IsVisible);
            Assert.Equal("install ru True False;open;", work.Done);

            work = new FakeSetup { Installed = new Version(2, 0, 0), Failure = new OperationCanceledException("Windows не дала права администратора") };
            w = Setup(work, SetupTask.Install);
            Assert.False(w.State.Watches);
            Click(w.InstallButton);
            Settle(() => w.State.HasNotice);
            Assert.True(w.State.ChoosesLanguage);
            Shoot(w, "44-setup-refused");
            work.Failure = new IOException("Недостаточно места на диске");
            Click(w.InstallButton);
            Settle(() => w.State.IsFailed);
            Assert.Single(w.State.Cells, c => c.Level == Level.Danger);
            Shoot(w, "45-setup-failed");
            work.Failure = null;
            Press(w, "Повторить");
            Settle(() => w.State.IsDone);
            w.Close();

            w = Setup(work = new FakeSetup { Installed = new Version(2, 0, 0) }, SetupTask.Remove);
            Shoot(w, "46-remove");
            w.DataBox.IsChecked = true;
            Click(w.RemoveButton);
            Settle(() => w.State.IsDone);
            Shoot(w, "47-removed");
            Press(w, "Закрыть");
            Assert.False(w.IsVisible);
            Assert.Equal("remove True;", work.Done);

            w = Setup(work = new FakeSetup { Gate = new TaskCompletionSource<bool>() }, SetupTask.Update);
            Settle(() => w.State.Cells.Count(c => c.Level == Level.Ok) == 22);
            Assert.Contains("43", w.State.Lead);
            Shoot(w, "48-update");
            Press(w, "Отмена");
            Settle(() => w.State.IsFailed);
            Shoot(w, "49-update-cancelled");
            work.Gate = null;
            Press(w, "Повторить");
            Settle(() => !w.IsVisible);
            Assert.Equal("update;", work.Done);

            w = Setup(work = new FakeSetup { Notice = "Настройки и наблюдение изменить не удалось: наблюдение не закрылось" }, SetupTask.Update);
            Settle(() => w.State.IsDone);
            Shoot(w, "49-update-with-notice");
            Press(w, "Закрыть");
            Assert.False(w.IsVisible);
        }

        private static void News()
        {
            var releases = new FakeReleases { Tag = "v9.8.7" };
            string started = null;
            var updates = new UpdateState(releases, a => started = a);
            var window = new MainWindow(false, true, new FakeWatch(), updates: updates) { Width = 1120, Height = 760, ShowInTaskbar = false };
            Place(window);
            window.Show();
            Assert.False(updates.HasStatus);
            updates.Look();
            Settle(() => updates.IsFound);
            Shoot(window, "50-new-version");
            Assert.Contains("9.8.7", updates.Status);
            Press(window, "Обновить", () => started != null);
            Assert.Equal("--update --language ru", started);
            Assert.False(window.IsVisible);

            releases.Failure = new IOException("нет связи с GitHub");
            updates.Look();
            Settle(() => updates.IsIdle);
            Assert.Contains("нет связи", updates.Status.Replace('\u00A0', ' '));
            releases.Failure = null;
            releases.Tag = "v" + Release.Installed;
            updates.Look();
            Settle(() => updates.IsIdle);
            Assert.False(updates.IsFound);
            Assert.Contains("Последняя версия", updates.Status.Replace('\u00A0', ' '));
        }
    }
}
