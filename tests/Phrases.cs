using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace PcCheck.Tests
{
    internal sealed class Phrase
    {
        public string Text { get; set; }
        public string File { get; set; }
        public int Line { get; set; }

        /// <summary>false: строка лежит в коде мимо T и F и переведена не будет.</summary>
        public bool Translated { get; set; }
    }

    /// <summary>Находит в исходниках все фразы программы: T("…"), F($"…") и {ui:T '…'}.</summary>
    internal sealed class Phrases
    {
        private static readonly Regex Markup = new Regex(@"\{ui:T '((?:[^'\\]|\\.)*)'\}|>([^<>{}]*\p{IsCyrillic}[^<>{}]*)<|=""([^""{]*\p{IsCyrillic}[^""]*)""");
        private static readonly Regex Comment = new Regex("<!--.*?-->", RegexOptions.Singleline);

        private readonly string _code, _file;
        private readonly List<Phrase> _found;
        private int _at;

        private Phrases(string code, string file, List<Phrase> found)
        {
            _code = code;
            _file = file;
            _found = found;
        }

        public static string Source([System.Runtime.CompilerServices.CallerFilePath] string here = null) => Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(here)), "src");

        public static List<Phrase> All()
        {
            var found = new List<Phrase>();
            string root = Source();
            foreach (string path in Directory.GetFiles(root, "*.*", SearchOption.AllDirectories).OrderBy(p => p, StringComparer.Ordinal))
            {
                string name = path.Substring(root.Length + 1).Replace('\\', '/');
                if (name.StartsWith("bin/", StringComparison.Ordinal) || name.StartsWith("obj/", StringComparison.Ordinal)) continue;
                if (name.EndsWith(".cs", StringComparison.Ordinal)) new Phrases(File.ReadAllText(path), name, found).Code(false);
                else if (name.EndsWith(".xaml", StringComparison.Ordinal)) InMarkup(File.ReadAllText(path), name, found);
            }
            return found;
        }

        private static void InMarkup(string text, string file, List<Phrase> found)
        {
            text = Comment.Replace(text, m => new string('\n', m.Value.Count(c => c == '\n')));
            foreach (Match match in Markup.Matches(text))
            {
                bool translated = match.Groups[1].Success;
                string value = System.Net.WebUtility.HtmlDecode(translated ? match.Groups[1].Value.Replace("\\'", "'") : match.Groups[2].Value + match.Groups[3].Value);
                found.Add(new Phrase { Text = value, File = file, Line = LineOf(text, match.Index), Translated = translated });
            }
        }

        private static int LineOf(string text, int at) => text.Take(at).Count(c => c == '\n') + 1;

        /// <param name="inHole">Код внутри фигурных скобок строки: заканчивается перед двоеточием, запятой или закрывающей скобкой.</param>
        private void Code(bool inHole)
        {
            int depth = 0;
            while (_at < _code.Length)
            {
                char c = _code[_at];
                if (inHole && depth == 0 && (c == '}' || c == ':' || c == ',')) return;
                if (Starts("//"))
                {
                    while (_at < _code.Length && _code[_at] != '\n') _at++;
                }
                else if (Starts("/*")) _at = _code.IndexOf("*/", _at, StringComparison.Ordinal) + 2;
                else if (c == '\'') _at = _code.IndexOf('\'', _code[_at + 1] == '\\' ? _at + 3 : _at + 2) + 1;
                else if (Starts("$@\"") || Starts("@$\"")) Literal(3, true, true);
                else if (Starts("$\"")) Literal(2, true, false);
                else if (Starts("@\"")) Literal(2, false, true);
                else if (c == '"') Literal(1, false, false);
                else
                {
                    if (c == '(' || c == '[' || c == '{') depth++;
                    if (c == ')' || c == ']' || c == '}') depth--;
                    _at++;
                }
            }
        }

        private bool Starts(string text) => string.CompareOrdinal(_code, _at, text, 0, text.Length) == 0;

        private void Literal(int prefix, bool interpolated, bool verbatim)
        {
            int start = _at, holes = 0;
            _at += prefix;
            var text = new StringBuilder();
            while (true)
            {
                char c = _code[_at];
                if (c == '"')
                {
                    if (!verbatim || _code[_at + 1] != '"') break;
                    text.Append('"');
                    _at += 2;
                }
                else if (c == '\\' && !verbatim) Escape(text);
                else if (interpolated && (c == '{' || c == '}') && _code[_at + 1] == c)
                {
                    text.Append(c).Append(c);
                    _at += 2;
                }
                else if (interpolated && c == '{')
                {
                    _at++;
                    Code(true);
                    int end = _code.IndexOf('}', _at);
                    text.Append('{').Append(holes++).Append(_code, _at, end + 1 - _at);
                    _at = end + 1;
                }
                else
                {
                    text.Append(c);
                    _at++;
                }
            }
            _at++;
            string before = _code.Substring(Math.Max(0, start - 12), Math.Min(12, start));
            bool translated = Regex.IsMatch(before, interpolated ? @"(^|[^\w])F\($" : @"(^|[^\w])T\($");
            if (translated || text.ToString().Any(IsCyrillic)) _found.Add(new Phrase { Text = text.ToString(), File = _file, Line = LineOf(_code, start), Translated = translated });
        }

        private void Escape(StringBuilder text)
        {
            char code = _code[_at + 1];
            if (code == 'u')
            {
                text.Append((char)Convert.ToInt32(_code.Substring(_at + 2, 4), 16));
                _at += 6;
                return;
            }
            text.Append(code == 'n' ? '\n' : code == 't' ? '\t' : code == 'r' ? '\r' : code == '0' ? '\0' : code);
            _at += 2;
        }

        public static bool IsCyrillic(char c) => c >= '\u0400' && c <= '\u04FF';
    }
}
