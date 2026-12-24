using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using PcCheck.Setup;

namespace PcCheck.Ui
{
    /// <summary>Установка, обновление и удаление: одно окно и один и тот же файл программы.</summary>
    public partial class SetupWindow : Window
    {
        private readonly DispatcherTimer _pace = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(40) };

        internal SetupWindow(ISetupWork work, SetupTask task)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            State = new SetupState(work, task);
            DataContext = State;
            _pace.Tick += (_, __) => State.Advance();
            LanguageList.SelectionChanged += (_, __) => Language = T.Speech;
            Closing += KeepWhileWorking;
            Loaded += async (_, __) =>
            {
                LanguageList.ScrollIntoView(State.Language);
                if (task == SetupTask.Update) await Work();
                else if (task == SetupTask.Install) InstallButton.Focus();
            };
        }

        public SetupState State { get; }

        private async void Run(object sender, RoutedEventArgs e) => await Work();

        private async System.Threading.Tasks.Task Work()
        {
            _pace.IsEnabled = SystemParameters.ClientAreaAnimation;
            bool done = await State.Run();
            _pace.Stop();
            // Новая версия уже открывается сама, показывать ещё одно окно незачем.
            if (done && State.Task == SetupTask.Update && !State.HasNotice) Close();
            else if (done && State.Task == SetupTask.Install) OpenButton.Focus();
        }

        private void Stop(object sender, RoutedEventArgs e) => State.Stop();

        private void OpenProgram(object sender, RoutedEventArgs e)
        {
            if (State.Open()) Close();
        }

        private void CloseWindow(object sender, RoutedEventArgs e) => Close();

        /// <summary>Скачивание можно бросить, а установку на середине нельзя.</summary>
        private void KeepWhileWorking(object sender, CancelEventArgs e)
        {
            if (!State.IsWorking) return;
            e.Cancel = true;
            State.Stop();
        }
    }
}
