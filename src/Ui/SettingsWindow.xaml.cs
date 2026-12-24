using System;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using PcCheck.Collect;
using PcCheck.Watch;

namespace PcCheck.Ui
{
    /// <summary>Язык и обновления. Возвращает true, если программа открывается заново.</summary>
    public partial class SettingsWindow : Window
    {
        /// <param name="hasResults">В главном окне есть готовая проверка: смена языка её закроет.</param>
        internal SettingsWindow(Settings settings, IWatchControl watch, UpdateState updates, bool hasResults, Action restart = null)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            State = new SettingsState(settings, watch, updates, hasResults, restart ?? OpenAgain);
            DataContext = State;
            PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape && State.IsIdle) Close(); };
            Closing += (_, e) => e.Cancel = !State.IsIdle && DialogResult != true;
            Loaded += (_, __) => LanguageList.ScrollIntoView(State.Language);
        }

        public SettingsState State { get; }

        private static void OpenAgain() => Process.Start(new ProcessStartInfo(OwnProgram.Path) { UseShellExecute = false })?.Dispose();

        private async void Apply(object sender, RoutedEventArgs e)
        {
            if (await State.Apply()) DialogResult = true;
        }

        private async void Look(object sender, RoutedEventArgs e) => await State.Updates.Look();

        private void SwitchUpdates(object sender, RoutedEventArgs e)
        {
            var box = (CheckBox)sender;
            State.SetUpdates(box.IsChecked == true);
            // Щелчок уже переключил отметку. Показываем то, что записалось на самом деле.
            box.SetCurrentValue(ToggleButton.IsCheckedProperty, State.ChecksUpdates);
        }
    }
}
