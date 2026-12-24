using System.Linq;
using System.Windows;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    /// <summary>Вопрос перед действием, которое нельзя отменить. Под рукой по умолчанию отказ.</summary>
    public partial class AskWindow : Window
    {
        private AskWindow(string question, string accept, params string[] paragraphs)
        {
            InitializeComponent();
            Fit.ToScreen(this);
            Question.Text = Observable.Glue(question);
            AcceptButton.Content = accept;
            Paragraphs.ItemsSource = paragraphs.Select(Observable.Glue).ToList();
            Loaded += (_, __) => RefuseButton.Focus();
        }

        public static AskWindow OfflineScan() => new AskWindow(T("Перезагрузить компьютер и проверить его до запуска Windows?"), T("Перезагрузить и проверить"),
            T("Автономная проверка Защитника смотрит компьютер, пока Windows ещё не запущена: спрятанный вирус в это время не работает. Компьютер перезагрузится почти сразу и будет занят около 15 минут."),
            T("Сохраните файлы и закройте программы. Если диск зашифрован BitLocker, Windows может спросить ключ восстановления: сначала проверьте, что он у вас есть."),
            T("Что нашлось, будет написано в «Безопасности Windows»: «Защита от вирусов и угроз», «Журнал защиты»."));

        private void Accept(object sender, RoutedEventArgs e) => DialogResult = true;
    }
}
