using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using PcCheck.Model;
using Xunit;

namespace PcCheck.Tests
{
    public sealed class LangTests
    {
        private static readonly List<Phrase> Found = Phrases.All();

        /// <summary>Список фраз для переводчиков пишется в файл из переменной PCCHECK_PHRASES.</summary>
        [Fact]
        public void Phrases_are_listed_for_translators()
        {
            Assert.True(Found.Count(p => p.Translated) > 900);
            string target = Environment.GetEnvironmentVariable("PCCHECK_PHRASES");
            if (string.IsNullOrEmpty(target)) return;
            string Quote(string text) => "\"" + text.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n").Replace("\t", "\\t") + "\"";
            var list = new StringBuilder();
            foreach (IGrouping<string, Phrase> phrase in Found.Where(p => p.Translated).GroupBy(p => p.Text))
                list.Append("#: ").Append(string.Join(" ", phrase.Select(p => p.File + ":" + p.Line))).Append("\nmsgid ").Append(Quote(phrase.Key)).Append("\nmsgstr \"\"\n\n");
            foreach (Phrase left in Found.Where(p => !p.Translated)) list.Append("#! ").Append(left.File).Append(':').Append(left.Line).Append(' ').Append(Quote(left.Text)).Append('\n');
            File.WriteAllText(target, list.ToString());
        }

        /// <summary>
        /// Русские строки, которые код пишет в файлы и узнаёт в них, шаблоны поиска и сообщения об ошибке в самой программе.
        /// Всё остальное русское обязано проходить через T, F или {ui:T}.
        /// </summary>
        private static readonly string[] NotForPeople =
        {
            "Collect/OldNames.cs", "Collect/FilePrint.cs", "Collect/HistoryStore.cs", "Collect/KnownStore.cs", "Model/Lang.cs", "Model/StoredText.cs",
            "Watch/WatchStore.cs", "Setup/Installer.cs", "Checks/Secrets.cs", "Ui/Screen.cs",
            "Checks/ChangeChecks.cs: включена", "Checks/ChangeChecks.cs: отключена", "Checks/ChangeChecks.cs: , администратор",
            "Checks/ChangeChecks.cs: включена, администратор", "Checks/ChangeChecks.cs: отключена, администратор",
            "Checks/ProtectionChecks.cs: исключения", "Checks/ProtectionChecks.cs: прокси|", "Checks/ProtectionChecks.cs: расширения",
            "Checks/Catalog.cs: Удалённый рабочий стол Chrome", "Checks/Catalog.cs: Быстрая помощь Windows", "Checks/Catalog.cs: Удалённый помощник Windows",
            "Checks/Catalog.cs: Ассистент",
        };

        [Fact]
        public void Every_russian_text_goes_through_translation()
        {
            string[] left = Found.Where(p => !p.Translated && !p.Text.StartsWith("^(", StringComparison.Ordinal) && !p.Text.StartsWith("(captcha", StringComparison.Ordinal)
                    && !NotForPeople.Contains(p.File) && !NotForPeople.Contains(p.File + ": " + p.Text))
                .Select(p => p.File + ":" + p.Line + " " + p.Text).ToArray();
            Assert.True(left.Length == 0, string.Join("\n", left));
        }

        public static IEnumerable<object[]> Translations => Lang.All.Where(l => l.Code != Lang.Source).Select(l => new object[] { l.Code });

        private static readonly Regex Hole = new Regex(@"\{\d+(:[^{}]*)?\}");

        private static string Holes(string text) => string.Join(" ", Hole.Matches(text).Cast<Match>().Select(m => m.Value).OrderBy(v => v, StringComparer.Ordinal));

        [Theory]
        [MemberData(nameof(Translations))]
        public void Language_is_complete(string code)
        {
            Dictionary<string, string> texts = Lang.Read(code);
            var wrong = new List<string>();
            var phrases = new HashSet<string>(Found.Where(p => p.Translated).Select(p => p.Text));
            wrong.AddRange(texts.Keys.Where(k => !phrases.Contains(k)).Select(k => "нет в программе: " + k));
            bool cyrillic = code == "bg" || code == "uk" || code == "kk";
            foreach (string phrase in phrases)
            {
                if (!texts.TryGetValue(phrase, out string text))
                {
                    wrong.Add("не переведено: " + phrase);
                    continue;
                }
                if (Holes(phrase) != Holes(text)) wrong.Add("другие подстановки: " + text);
                if (Hole.Replace(text, "").IndexOfAny(new[] { '{', '}' }) >= 0) wrong.Add("лишняя скобка: " + text);
                if (!cyrillic && text.Any(Phrases.IsCyrillic)) wrong.Add("кириллица: " + text);
                if (phrase.EndsWith(".", StringComparison.Ordinal) != text.EndsWith(".", StringComparison.Ordinal)) wrong.Add("точка в конце: " + text);
                if (text.Contains("!") || text.Contains("\u2014") || text != text.Trim()) wrong.Add("знаки: " + text);
            }
            // Фраза, которая отправляет к кнопке или разделу, называет их так же, как они подписаны.
            foreach (string name in new[] { "Наблюдение", "Я это знаю", "Требует внимания" })
            {
                if (!texts.TryGetValue(name, out string shown)) continue;
                foreach (string phrase in phrases.Where(p => p.Contains("«" + name + "»") && texts.ContainsKey(p)))
                    if (texts[phrase].IndexOf(shown, StringComparison.OrdinalIgnoreCase) < 0) wrong.Add("«" + shown + "» названо иначе: " + texts[phrase]);
            }
            Assert.True(wrong.Count == 0, code + "\n" + string.Join("\n", wrong));
        }
    }
}
