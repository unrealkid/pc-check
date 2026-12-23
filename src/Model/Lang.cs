using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text;

namespace PcCheck.Model
{
    public sealed class Language
    {
        public Language(string code, string name)
        {
            Code = code;
            Name = name;
        }

        public string Code { get; }

        /// <summary>Название на самом этом языке: так его узнают, даже не понимая остального.</summary>
        public string Name { get; }
    }

    /// <summary>
    /// Тексты программы. Ключ перевода: сама русская фраза, поэтому в коде видно, что увидит человек.
    /// Язык выбирается один раз при запуске, после смены программа открывается заново.
    /// </summary>
    public static class Lang
    {
        public const string Source = "ru";
        public const string Fallback = "en";

        public static readonly IReadOnlyList<Language> All = new[]
        {
            new Language("bg", "Български"), new Language("cs", "Čeština"), new Language("da", "Dansk"), new Language("de", "Deutsch"),
            new Language("et", "Eesti"), new Language("el", "Ελληνικά"), new Language("en", "English"), new Language("es", "Español"),
            new Language("fr", "Français"), new Language("ga", "Gaeilge"), new Language("hr", "Hrvatski"), new Language("it", "Italiano"),
            new Language("kk", "Қазақша"), new Language("lv", "Latviešu"), new Language("lt", "Lietuvių"), new Language("hu", "Magyar"),
            new Language("mt", "Malti"), new Language("nl", "Nederlands"), new Language("pl", "Polski"), new Language("pt", "Português"),
            new Language("ro", "Română"), new Language("ru", "Русский"), new Language("sk", "Slovenčina"), new Language("sl", "Slovenščina"),
            new Language("fi", "Suomi"), new Language("sv", "Svenska"), new Language("uk", "Українська"),
        };

        private static Dictionary<string, string> _own = new Dictionary<string, string>(), _fallback = new Dictionary<string, string>();

        public static string Code { get; private set; } = Source;
        public static CultureInfo Culture { get; private set; } = CultureInfo.GetCultureInfo("ru-RU");

        public static bool IsKnown(string code) => All.Any(l => l.Code == code);

        /// <summary>Язык Windows, если программа его знает, иначе английский.</summary>
        public static string OfWindows
        {
            get
            {
                string code = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                return IsKnown(code) ? code : Fallback;
            }
        }

        public static void Use(string code)
        {
            if (!IsKnown(code)) throw new ArgumentException("Нет такого языка: " + code, nameof(code));
            _own = Read(code);
            // Русские фразы уже написаны в коде: запасной английский их бы подменил.
            _fallback = code == Source ? new Dictionary<string, string>() : Read(Fallback);
            Code = code;
            // Свой вид дат и чисел у человека мог быть настроен в Windows. Для чужого английского берётся британский: в нём день стоит раньше месяца.
            Culture = CultureInfo.CurrentCulture.TwoLetterISOLanguageName == code ? CultureInfo.CurrentCulture : CultureInfo.CreateSpecificCulture(code == "en" ? "en-GB" : code);
        }

        /// <summary>Обычная фраза.</summary>
        public static string T(string text) => text == null ? null : _own.TryGetValue(text, out string own) ? own : _fallback.TryGetValue(text, out string english) ? english : text;

        /// <summary>Фраза с подставленными значениями: F($"Проверено драйверов: {count}"). В переводе они могут стоять в другом порядке.</summary>
        public static string F(FormattableString text) => string.Format(Culture, T(text.Format), text.GetArguments());

        /// <summary>
        /// Начало фразы с маленькой буквы, когда она продолжает другую. В немецком с большой буквы пишут и существительные,
        /// поэтому так делается только там, где это точно верно.
        /// </summary>
        public static string Lower(string text) =>
            string.IsNullOrEmpty(text) || Code != "ru" && Code != "uk" && Code != "bg" ? text : char.ToLower(text[0], Culture) + text.Substring(1);

        /// <summary>Перевод одного языка. Для исходного он пуст: фразы уже написаны на нём.</summary>
        internal static Dictionary<string, string> Read(string code)
        {
            if (code == Source) return new Dictionary<string, string>();
            using (Stream packed = Assembly.GetExecutingAssembly().GetManifestResourceStream("languages.zip"))
            using (var languages = new ZipArchive(packed, ZipArchiveMode.Read))
            {
                ZipArchiveEntry entry = languages.GetEntry(code + ".po");
                if (entry == null) return new Dictionary<string, string>();
                using (var reader = new StreamReader(entry.Open(), Encoding.UTF8)) return Parse(reader);
            }
        }

        /// <summary>Файлы .po: их открывает любая программа для переводчиков. Пустой перевод значит, что его ещё нет.</summary>
        internal static Dictionary<string, string> Parse(TextReader reader)
        {
            var texts = new Dictionary<string, string>();
            string key = null, value = null;
            void Finish()
            {
                if (!string.IsNullOrEmpty(key) && !string.IsNullOrEmpty(value)) texts[key] = value;
                key = value = null;
            }
            for (string line = reader.ReadLine(); line != null; line = reader.ReadLine())
            {
                line = line.Trim();
                if (line.StartsWith("msgid ", StringComparison.Ordinal))
                {
                    Finish();
                    key = Unquote(line.Substring(6));
                }
                else if (line.StartsWith("msgstr ", StringComparison.Ordinal)) value = Unquote(line.Substring(7));
                else if (line.StartsWith("\"", StringComparison.Ordinal))
                {
                    if (value != null) value += Unquote(line);
                    else key += Unquote(line);
                }
            }
            Finish();
            return texts;
        }

        private static string Unquote(string quoted)
        {
            quoted = quoted.Trim();
            if (quoted.Length < 2 || quoted[0] != '"' || quoted[quoted.Length - 1] != '"') throw new FormatException("Перевод испорчен: " + quoted);
            var text = new StringBuilder(quoted.Length);
            for (int i = 1; i < quoted.Length - 1; i++)
            {
                if (quoted[i] != '\\')
                {
                    text.Append(quoted[i]);
                    continue;
                }
                char code = quoted[++i];
                text.Append(code == 'n' ? '\n' : code == 't' ? '\t' : code);
            }
            return text.ToString();
        }
    }
}
