using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;

namespace PcCheck.Ui
{
    /// <summary>История компьютера по дням. Полная проверка для неё не нужна.</summary>
    public partial class PastWindow : Window
    {
        private readonly Func<Task<Snapshot>> _read;

        /// <param name="read">Откуда взять сведения: прочитать сейчас или взять из готовой проверки.</param>
        public PastWindow(Func<Task<Snapshot>> read)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            _read = read;
            PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) Close(); };
            Loaded += async (_, __) => await Read();
            Reset();
        }

        public PastState State { get; private set; }

        /// <summary>Одно окно на программу: второй щелчок поднимает уже открытое.</summary>
        public static void Open(Func<Task<Snapshot>> read, Window owner)
        {
            PastWindow window = Application.Current.Windows.OfType<PastWindow>().FirstOrDefault();
            if (window == null)
            {
                window = new PastWindow(read) { Owner = owner, WindowStartupLocation = owner == null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner };
                window.Show();
            }
            if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
            window.Activate();
        }

        /// <summary>Читает только то, что нужно истории: это несколько секунд, а не вся проверка.</summary>
        public static Task<Snapshot> Collect() => Task.Run(() => new Scanner(OwnFolder.Default).PastAsync());

        private void Reset()
        {
            State = new PastState();
            DataContext = State;
        }

        private async Task Read()
        {
            try
            {
                Snapshot snapshot = await _read();
                List<PastEvent> events = await Task.Run(() => Timeline.Build(snapshot));
                State.Fill(snapshot, events);
            }
            catch (Exception error)
            {
                // Каждый источник ловит свои сбои сам. Сюда доходит непредвиденное, и окно должно сказать об этом, а не ждать вечно.
                Console.Error.WriteLine(error);
                State.Fail(error.Message);
            }
        }

        private async void Retry(object sender, RoutedEventArgs e)
        {
            Reset();
            await Read();
        }
    }
}
