using System;
using System.Windows.Markup;
using PcCheck.Model;

namespace PcCheck.Ui
{
    /// <summary>Фраза в разметке: {ui:T 'Не сейчас'}. Ключ перевода тот же, что и в коде: сама русская фраза.</summary>
    [MarkupExtensionReturnType(typeof(string))]
    public sealed class T : MarkupExtension
    {
        public T(string text) => Text = text;

        [ConstructorArgument("text")]
        public string Text { get; set; }

        public override object ProvideValue(IServiceProvider serviceProvider) => Lang.T(Text);
    }
}
