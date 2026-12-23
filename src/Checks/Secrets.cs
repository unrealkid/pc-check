using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace PcCheck.Checks
{
    /// <summary>Прячет пароли и ключи в командах, прежде чем те попадут на диск. Узнаёт привычную запись, а не любую.</summary>
    public static class Secrets
    {
        private const int Longest = 4000;
        private const string Name = @"(?:pass|pwd|secret|token|api[-_]?key|access[-_]?key|пароль)";
        private const string Value = @"(?:""[^""]*""|'[^']*'|(?!\()[^\s""'&|;,)]+)";

        private static readonly Regex[] Places = new[]
        {
            // ConvertTo-SecureString "пароль" -AsPlainText, "пароль" | ConvertTo-SecureString
            @"(securestring(?:\s+-(?:string|asplaintext|force)\b)*\s+)(?![-/|])" + Value,
            "()" + Value + @"(?=\s*\|\s*convertto-securestring)",
            // https://имя:пароль@сайт
            @"(://[^\s/@:""']+:)[^\s/@""']+(?=@)",
            // curl -u имя:пароль
            @"((?:^|\s)(?:-u|--user|--proxy-user)[\s=]*[""']?[^\s:""'\\/]+:)(?!//)[^\s""']+",
            // password=…, /pass:…, $env:TOKEN='…', "api_key": "…"
            "(" + Name + @"[\w-]*[""']?\s*[=:]\s*)" + Value,
            // --db-password …
            @"((?:^|\s)[-/]{1,2}[\w-]*" + Name + @"[\w-]*\s+)(?![-/])" + Value,
            @"((?:^|\s)[-/]pw?(?:[:=]|\s+))(?![-/])" + Value,
            // 7z -pПароль, mysql -pПароль. У других программ так начинаются -port и -path.
            @"(\b(?:7z[agr]?|rar|unrar|winrar|mysql\w*|mariadb[\w-]*|sshpass)(?:\.exe)?""?\s[^&|]*?(?<=\s)-p)(?![\s:=])" + Value,
            @"(\b(?:bearer|basic)\s+)[a-z0-9._~+/=-]{8,}",
            // net user имя пароль /add, net use X: \\сервер\папка пароль
            @"(\bnet1?(?:\.exe)?[""']?\s+user\s+(?:""[^""]*""|\S+)\s+)(?![/*])" + Value,
            @"(\bnet1?(?:\.exe)?[""']?\s+use\s+[^&|]*?\\\\\S+\s+)(?![/*])" + Value,
        }.Select(p => new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(300))).ToArray();

        /// <summary>Очень длинная команда обрезается: разбор не должен задерживать наблюдение.</summary>
        public static string Hide(string command)
        {
            string text = command ?? "";
            if (text.Length > Longest) text = text.Substring(0, Longest);
            try
            {
                foreach (Regex place in Places) text = place.Replace(text, "$1***");
                return text;
            }
            catch (RegexMatchTimeoutException)
            {
                return "команда не записана: не удалось проверить, есть ли в ней пароль";
            }
        }
    }
}
