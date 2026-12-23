using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Windows;
using System.Windows.Threading;

namespace PcCheck.Tests
{
    /// <summary>Приложение WPF бывает одно на процесс, поэтому у всех проверок окон общий поток. В конце он останавливается, иначе процесс не закроется.</summary>
    public sealed class WindowStage : TraceListener
    {
        private readonly Thread _thread;

        public WindowStage()
        {
            using (var ready = new ManualResetEventSlim())
            {
                _thread = new Thread(() =>
                {
                    PresentationTraceSources.Refresh();
                    PresentationTraceSources.DataBindingSource.Listeners.Add(this);
                    PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Warning;
                    var application = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                    application.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("pack://application:,,,/PcCheck;component/Ui/Theme.xaml") });
                    Dispatcher = Dispatcher.CurrentDispatcher;
                    ready.Set();
                    Dispatcher.Run();
                }) { IsBackground = true };
                _thread.SetApartmentState(ApartmentState.STA);
                _thread.Start();
                ready.Wait();
            }
        }

        public Dispatcher Dispatcher { get; private set; }

        /// <summary>Привязки, которые промахнулись.</summary>
        public List<string> Errors { get; } = new List<string>();

        public override void Write(string message) { }
        public override void WriteLine(string message) => Errors.Add(message);

        protected override void Dispose(bool disposing)
        {
            Dispatcher.InvokeShutdown();
            _thread.Join();
            base.Dispose(disposing);
        }
    }
}
