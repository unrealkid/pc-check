using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;
using PcCheck.Watch;

namespace PcCheck.Ui
{
    /// <summary>Включает и останавливает наблюдение. Одно и то же окно открывается из программы и значком у часов.</summary>
    public partial class WatchWindow : Window
    {
        private const double Gap = 12;

        public WatchWindow(IWatchControl control, bool fromTray)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            State = new WatchState(control, fromTray);
            DataContext = State;
            PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) Close(); };
            var renew = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
            renew.Tick += (_, __) => State.Renew();
            Loaded += (_, __) => renew.Start();
            Closed += (_, __) => renew.Stop();
        }

        /// <summary>Показывает окно рядом с часами, откуда его и открыли.</summary>
        public void ShowNearClock()
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            // Сообщение об ошибке делает окно выше, нижний край не должен уйти за экран.
            SizeChanged += (_, __) => Top = Math.Max(SystemParameters.WorkArea.Top, Math.Min(Top, SystemParameters.WorkArea.Bottom - ActualHeight - Gap));
            Left = SystemParameters.WorkArea.Right - Width - Gap;
            Top = SystemParameters.WorkArea.Bottom - Gap;
            Show();
        }

        public WatchState State { get; }

        private async void Start(object sender, RoutedEventArgs e) => await State.Start();

        private async void Stop(object sender, RoutedEventArgs e) => await State.Stop();

        private void SwitchAutostart(object sender, RoutedEventArgs e)
        {
            var box = (CheckBox)sender;
            State.SetAutostart(box.IsChecked == true);
            // Щелчок уже переключил отметку. Показываем то, что записалось на самом деле.
            box.SetCurrentValue(ToggleButton.IsCheckedProperty, State.StartsWithWindows);
        }

        private void OpenJournal(object sender, RoutedEventArgs e) => State.OpenJournal();

        private void OpenPast(object sender, RoutedEventArgs e)
        {
            PastWindow.Open(PastWindow.Collect, null);
            Close();
        }

        private void OpenProgram(object sender, RoutedEventArgs e)
        {
            if (State.OpenProgram()) Close();
        }
    }
}
