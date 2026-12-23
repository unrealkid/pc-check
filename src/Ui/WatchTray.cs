using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Threading;
using Microsoft.Win32;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;
using Application = System.Windows.Application;

namespace PcCheck.Ui
{
    /// <summary>Процесс наблюдения: значок у часов, окно по щелчку и уведомления о важном.</summary>
    internal sealed class WatchTray : IDisposable
    {
        private static readonly TimeSpan Quiet = TimeSpan.FromMinutes(2);

        private readonly Dispatcher _dispatcher = Dispatcher.CurrentDispatcher;
        private readonly string _folder;
        private readonly EventWaitHandle _stop;
        private readonly NotifyIcon _icon;
        private readonly HashSet<string> _told = new HashSet<string>();
        private DateTime _lastTold;
        private WatchWindow _window;
        private bool _over;
        private int _code;

        private WatchTray(string folder, EventWaitHandle stop)
        {
            _folder = folder;
            _stop = stop;
            using (Stream picture = Application.GetResourceStream(new Uri("pack://application:,,,/PcCheck;component/app.ico")).Stream)
                _icon = new NotifyIcon { Icon = new Icon(picture, SystemInformation.SmallIconSize), Text = "Проверка ПК: идёт наблюдение" };
            // Через очередь: иначе ошибку окна показал бы не наш обработчик, а стандартное окно .NET.
            _icon.MouseUp += (_, __) => _dispatcher.BeginInvoke(new Action(Open));
            _icon.BalloonTipClicked += (_, __) => _dispatcher.BeginInvoke(new Action(Open));
            _icon.Visible = true;
        }

        /// <summary>Работает, пока не попросят остановиться. Второй раз в том же сеансе не запускается.</summary>
        public static int Run(Application application, string folder)
        {
            EventWaitHandle stop;
            bool first;
            try
            {
                stop = new EventWaitHandle(false, EventResetMode.ManualReset, WatchControl.SignalName, out first);
            }
            catch (UnauthorizedAccessException)
            {
                // Наблюдение уже идёт, но запущено с другими правами.
                return 0;
            }

            using (stop)
            {
                if (!first) return 0;
                application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                using (var tray = new WatchTray(folder, stop))
                {
                    var watcher = new Watcher(folder, stop);
                    watcher.Noticed += tray.Tell;
                    watcher.Failed += tray.Say;
                    watcher.Finished += error => tray._dispatcher.BeginInvoke(new Action(() => tray.Finish(error)));
                    SystemEvents.SessionEnded += (_, __) =>
                    {
                        if (tray._over) return;
                        stop.Set();
                        watcher.WaitForEnd(TimeSpan.FromSeconds(3));
                    };
                    watcher.Start();
                    // Application.Run закрыл бы программу уже на вопрос «можно ли выключаться», и отменённая перезагрузка тихо выключала бы наблюдение.
                    Dispatcher.Run();
                    if (tray._over) return tray._code;

                    // Окно закрылось из-за ошибки. Последняя минута журнала ещё не записана.
                    stop.Set();
                    watcher.WaitForEnd(TimeSpan.FromSeconds(3));
                    return 1;
                }
            }
        }

        private void Open()
        {
            if (_window == null)
            {
                _window = new WatchWindow(new WatchControl(_folder), true);
                _window.Closed += (_, __) => _window = null;
                _window.ShowNearClock();
            }
            else _window.State.Refresh();
            _window.Activate();
        }

        /// <summary>Об одном и том же говорит раз в день. Мелкие предупреждения не идут подряд, все они есть в журнале.</summary>
        private void Tell(Episode episode)
        {
            Finding finding = WatchChecks.Judge(episode);
            if (finding.Level < Level.Warning) return;
            DateTime now = DateTime.Now;
            if (finding.Level == Level.Warning && now - _lastTold < Quiet && now >= _lastTold) return;
            if (!_told.Add(now.ToString("yyyyMMdd") + finding.Level + finding.Title)) return;
            _lastTold = now;
            Say(finding.Title + ". " + finding.Why);
        }

        private void Say(string text) => _dispatcher.BeginInvoke(new Action(() => _icon.ShowBalloonTip(15000, "Наблюдение", Judgement.Short(text, 250), ToolTipIcon.Warning)));

        private void Finish(Exception error)
        {
            // Сигнал убирается первым: пока открыто сообщение об ошибке, главное окно не должно писать «работает».
            _over = true;
            _stop.Dispose();
            _icon.Visible = false;
            if (error != null)
            {
                _code = 1;
                System.Windows.MessageBox.Show("Наблюдение остановилось из-за ошибки:\n" + error.Message, OwnProgram.Name, MessageBoxButton.OK, MessageBoxImage.Error);
            }
            _dispatcher.InvokeShutdown();
        }

        public void Dispose() => _icon.Dispose();
    }
}
