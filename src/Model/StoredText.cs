using System;
using static PcCheck.Model.Lang;

namespace PcCheck.Model
{
    /// <summary>
    /// Собранные значения, по которым код узнаёт запись: они лежат в списке прошлой проверки и в отметках «Я это знаю»,
    /// поэтому не зависят от языка. Человеку вместо них показывается <see cref="Shown"/>.
    /// </summary>
    internal static class StoredText
    {
        public const string Nameless = "(без имени)";
        public const string Machine32 = @"HKLM (32-бит)\";
        public const string Script = "Сценарий: ";
        public const string Services = "Службы Windows: ";
        public const string Yandex = "Яндекс Браузер";

        public static string Shown(string value)
        {
            if (value == null) return null;
            if (value == Nameless) return T("(без имени)");
            if (value.StartsWith(Machine32, StringComparison.Ordinal)) return F($@"HKLM (32-бит)\{value.Substring(Machine32.Length)}");
            if (value.StartsWith(Script, StringComparison.Ordinal)) return F($"Сценарий: {value.Substring(Script.Length)}");
            if (value.StartsWith(Services, StringComparison.Ordinal)) return F($"Службы Windows: {value.Substring(Services.Length)}");
            if (value.StartsWith(Yandex + ": ", StringComparison.Ordinal)) return F($"Яндекс Браузер: {value.Substring(Yandex.Length + 2)}");
            return value;
        }
    }
}
