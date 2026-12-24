using System;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Threading;

namespace PcCheck.Ui
{
    /// <summary>
    /// Надпись, о смене которой экранный диктор говорит сам. Одной отметки LiveSetting для этого мало: WPF ждёт от программы ещё и события.
    /// </summary>
    public sealed class LiveText : TextBlock
    {
        public static readonly DependencyProperty IsSilentProperty = DependencyProperty.Register(nameof(IsSilent), typeof(bool), typeof(LiveText));

        /// <summary>Пока текст меняется каждую секунду, диктор молчит.</summary>
        public bool IsSilent
        {
            get => (bool)GetValue(IsSilentProperty);
            set => SetValue(IsSilentProperty, value);
        }

        static LiveText() => TextProperty.OverrideMetadata(typeof(LiveText), new FrameworkPropertyMetadata("", (sender, _) => ((LiveText)sender).Plan()));

        public LiveText() => IsVisibleChanged += (_, __) => Plan();

        private void Plan()
        {
            if (AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged)) Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(Announce));
        }

        private void Announce()
        {
            if (IsVisible && !IsSilent && !string.IsNullOrEmpty(Text)) UIElementAutomationPeer.CreatePeerForElement(this)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }
    }
}
