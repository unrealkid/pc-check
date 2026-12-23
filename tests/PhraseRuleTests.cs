using System;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Windows.Controls;
using System.Windows.Markup;
using Xunit;

namespace PcCheck.Tests
{
    public sealed class PhraseRuleTests
    {
        [Theory]
        [InlineData("Не сейчас")]
        [InlineData("Сохраните файлы, а потом проверьте: «да» или «нет».")]
        public void Phrase_in_markup_keeps_commas_and_punctuation(string phrase)
        {
            string shown = null;
            Exception failure = null;
            // Элементы окна создаются только в потоке STA. Само окно не открывается.
            var thread = new Thread(() =>
            {
                try
                {
                    var block = (TextBlock)XamlReader.Parse(
                        "<TextBlock xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\" xmlns:ui=\"clr-namespace:PcCheck.Ui;assembly=PcCheck\" Text=\"{ui:T '" + phrase + "'}\"/>");
                    shown = block.Text;
                }
                catch (Exception error)
                {
                    failure = error;
                }
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();
            if (failure != null) ExceptionDispatchInfo.Capture(failure).Throw();
            Assert.Equal(phrase, shown);
        }
    }
}
