using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using PcCheck.Model;

namespace PcCheck.Checks
{
    public enum Zone { Normal, Profile, Unusual }

    /// <summary>Общие оценки, на которых держатся правила: место файла, вид команды, адрес, подпись.</summary>
    public static class Judgement
    {
        private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        private static readonly Regex Unusual = new Regex(
            @"(\\appdata\\local\\temp\\|\\windows\\temp\\|\\users\\public\\|\\\$recycle\.bin\\|\\perflogs\\|\\appdata\\locallow\\temp\\|\\windows\\(fonts|debug|help|ime|media|cursors)\\|\\(programdata|appdata\\roaming|appdata\\local|appdata\\locallow)\\[^\\]+$|^[a-z]:\\temp\\|^[a-z]:\\[^:]*:|^\\\\[?.]\\)", Options);

        private static readonly Regex Profile = new Regex(@"(\\appdata\\|\\programdata\\|\\users\\[^\\]+\\(downloads|desktop|documents|music|videos|pictures)\\)", Options);

        private static readonly Regex Encoded = new Regex(@"(?:^|\s)[-/]e(?:c|n|nc|nco\w*)?\s+[""']?([A-Za-z0-9+/=]{24,})", Options);
        private static readonly Regex Download = new Regex(@"(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|\bcurl\b|\bwget\b|\bfinger(\.exe)?\s+\S*@)", Options);
        private static readonly Regex Execute = new Regex(@"(\biex\b|invoke-expression|frombase64string|reflection\.assembly|\[assembly\]::load|start-process|\|\s*(powershell|pwsh|cmd)\b|&+\s*""?(start\s|[^&\s]*\\[^&]*\.(exe|bat|cmd|vbs|scr|msi)\b))", Options);
        private static readonly Regex HiddenWindow = new Regex(@"(?:^|\s)[-/]w(in\w*)?\s+(h(id\w*)?|1)\b", Options);
        private static readonly Regex ForeignServer = new Regex(@"\\\\(?:[^\\\s""]+@(?:ssl|\d+)|(\d+\.\d+\.\d+\.\d+))(?:@\w+)*\\", Options);

        /// <summary>Программы Windows, которые выполняют чужие команды. Опасное может стоять и в конце цепочки: cmd запускает mshta.</summary>
        private static readonly Regex Carrier = new Regex(@"^(powershell|pwsh|cmd|wscript|cscript|mshta|conhost|forfiles|pcalua|explorer|rundll32|regsvr32|certutil|bitsadmin|msiexec|wmic|schtasks|wt)$", Options);

        private static readonly KeyValuePair<Regex, string>[] Misused =
        {
            Rule("mshta", @"(https?:|javascript:|vbscript:)", "Команда открывает страницу из интернета как программу"),
            Rule("regsvr32", @"/i:\s*https?:", "Команда загружает компонент из интернета"),
            Rule("rundll32", @"(javascript:|vbscript:|(?<!(FileProtocolHandler|OpenURL)\s+""?)https?:)", "Системная программа запускает сценарий вместо библиотеки"),
            Rule("certutil", @"[-/](urlcache|decode)", "Команда скачивает или распаковывает скрытый файл"),
            Rule("bitsadmin", @"/(transfer|setnotifycmdline|addfile)\b", "Команда скрытно скачивает файл"),
            Rule("msiexec", @"https?:", "Команда устанавливает программу прямо из интернета"),
        };

        private static KeyValuePair<Regex, string> Rule(string tool, string arguments, string reason) =>
            new KeyValuePair<Regex, string>(new Regex(@"(?:^|[\s""'\\/&|(])" + tool + @"(?:\.exe)?[""']?\s[^&|]*?" + arguments, Options), reason);

        private static readonly Regex DefenderChange = new Regex(@"((add|set)-mppreference[^|;]*-(exclusion|disable)|disableantispyware|disablerealtimemonitoring)", Options);
        private static readonly Regex ScriptPath = new Regex(@"([a-z]:\\[^""*?<>|]+?\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd))(?![\w.])", Options);
        private static readonly Regex ScriptHost = new Regex(@"^(powershell|pwsh|cmd|wscript|cscript|mshta)(\.exe)?$", Options);

        public static Zone ZoneOf(string path)
        {
            if (string.IsNullOrEmpty(path)) return Zone.Normal;
            if (Unusual.IsMatch(path)) return Zone.Unusual;
            return Profile.IsMatch(path) ? Zone.Profile : Zone.Normal;
        }

        public static string ZoneText(string path)
        {
            switch (ZoneOf(path))
            {
                case Zone.Unusual: return "лежит в необычном для программ месте";
                case Zone.Profile: return "лежит в папке пользователя, куда программа может записаться без разрешения";
                default: return null;
            }
        }

        public static string SignatureText(FileFacts file)
        {
            if (file == null) return null;
            if (file.Remote) return "Файл на другом компьютере, программа его не открывала";
            if (file.Unreadable) return "Windows не дала открыть файл";
            if (!file.Exists) return "Файла нет на диске";
            switch (file.Signature)
            {
                case Signature.Unknown: return "Подпись не удалось прочитать";
                case Signature.Valid: return (file.Packaged ? "Подпись пакета приложения: " : "Подпись: ") + (file.Signer ?? "есть");
                case Signature.NotSigned: return "Подписи издателя нет";
                case Signature.Changed: return "Файл изменили после подписи" + (file.Signer == null ? "" : " (" + file.Signer + ")");
                default: return "Подпись не подтверждена Windows" + (file.Signer == null ? "" : " (" + file.Signer + ")");
            }
        }

        public static Level Command(string program, string arguments, out string reason, out string decoded)
        {
            reason = null;
            decoded = null;
            string name = Regex.Replace(FileName(program), @"\.exe$", "", Options);
            string text = arguments ?? "";
            bool carrier = Carrier.IsMatch(name);

            Match encoded = Regex.IsMatch(name, "^(powershell|pwsh|cmd|conhost)", Options) ? Encoded.Match(text) : Match.Empty;
            if (encoded.Success)
            {
                decoded = Decode(encoded.Groups[1].Value);
                if (decoded != null) text += " " + decoded;
            }

            if (Download.IsMatch(text) && Execute.IsMatch(text)) reason = "Команда скачивает код из интернета и сразу запускает его";
            else if (DefenderChange.IsMatch(text)) reason = "Команда ослабляет защиту Windows";
            else if (ForeignServer.Match(program + " " + text) is Match server && server.Success && (!server.Groups[1].Success || IsPublic(server.Groups[1].Value))) reason = "Команда запускает файл с чужого сервера в интернете";
            else if (carrier) reason = Misused.Where(m => m.Key.IsMatch(name + " " + text)).Select(m => m.Value).FirstOrDefault();
            if (reason != null) return Level.Danger;

            if (encoded.Success)
            {
                reason = "Содержимое команды закодировано, чтобы его нельзя было прочитать сразу";
                return Level.Warning;
            }

            Match script = ScriptHost.IsMatch(name) ? ScriptPath.Match(text) : Match.Empty;
            if (script.Success && ZoneOf(script.Value) == Zone.Unusual)
            {
                reason = "Запускается сценарий из необычного места: " + script.Value;
                return Level.Warning;
            }
            if (script.Success && HiddenWindow.IsMatch(text) && ZoneOf(script.Value) == Zone.Profile)
            {
                reason = "Сценарий запускается в невидимом окне: " + script.Value;
                return Level.Warning;
            }
            return Level.Ok;
        }

        /// <summary>Так выглядит текст, который просит вставить в Win+R поддельная проверка «я не робот».</summary>
        public static bool IsBait(string program, string arguments) =>
            Carrier.IsMatch(Regex.Replace(FileName(program), @"\.exe$", "", Options)) &&
            (HiddenWindow.IsMatch(arguments ?? "") || Regex.IsMatch(arguments ?? "", @"(captcha|not a robot|verification|verify you|cloudflare|не робот|капч)", Options));

        /// <summary>Без команды не видно, что делает тот же cmd или powershell. Обычную подписанную программу видно и так.</summary>
        public static bool NeedsCommand(string program, FileFacts file) => !file.Trusted || Carrier.IsMatch(Regex.Replace(program ?? "", @"\.exe$", "", Options));

        /// <summary>Программы, чьи команды Windows не показала.</summary>
        public static void NoteHiddenCommands(Snapshot s, CheckResult r)
        {
            List<string> names = s.Processes.Where(p => p.CommandLine == null && p.File != null && NeedsCommand(p.Name, p.File))
                .Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (names.Count > 0) r.Note("Windows не показала команды запуска: " + Words.List(names));
        }

        /// <summary>За какое время журналы вообще помнят события: Windows стирает старые записи сама.</summary>
        public static string Since(Snapshot s, CheckResult r, params string[] steps)
        {
            List<DateTime> starts = steps.Where(s.JournalFrom.ContainsKey).Select(step => s.JournalFrom[step]).ToList();
            DateTime from = starts.Count == 0 ? DateTime.MinValue : starts.Max();
            if (from <= s.TakenAt.AddDays(-30)) return "За 30 дней";
            if (from > s.TakenAt.AddDays(-3)) r.Note("Журнал начинается только с " + Words.Date(from) + ", более старых записей в нём нет");
            return "С " + Words.Day(from) + " (раньше журнал не помнит)";
        }

        /// <summary>Файл, который Windows не дала проверить, нельзя молча считать хорошим.</summary>
        public static void NoteUnverified(CheckResult r, IEnumerable<FileFacts> files)
        {
            List<string> names = files.Where(f => f != null && f.Unverified).Select(f => FileName(f.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (names.Count > 0) r.Note("Не удалось проверить файлы: " + Words.List(names));
        }

        private static string Decode(string value)
        {
            try
            {
                byte[] bytes = Convert.FromBase64String(value);
                string text = Encoding.Unicode.GetString(bytes);
                int readable = text.Count(c => c < 0x500 && (!char.IsControl(c) || char.IsWhiteSpace(c)));
                return readable < text.Length * 0.8 ? null : text;
            }
            catch (FormatException)
            {
                return null;
            }
        }

        public static string FileName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            int cut = path.LastIndexOfAny(new[] { '\\', '/' });
            return cut < 0 ? path : path.Substring(cut + 1);
        }

        public static bool Matches(KnownTool tool, params string[] names) =>
            names.Any(n => !string.IsNullOrEmpty(n) && tool.Pattern.IsMatch(n));

        /// <summary>Адрес из интернета, а не из домашней сети.</summary>
        public static bool IsPublic(string address)
        {
            if (!IPAddress.TryParse(address ?? "", out IPAddress ip)) return false;
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 16) return !ip.IsIPv6LinkLocal && !ip.IsIPv6SiteLocal && (b[0] & 0xFE) != 0xFC;
            return !(b[0] == 10 || b[0] == 0 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }

        public static string Short(string text, int limit = 400)
        {
            if (text == null) return null;
            text = Regex.Replace(text, @"\s+", " ").Trim();
            return text.Length <= limit ? text : text.Substring(0, limit) + "…";
        }
    }

    public static class Words
    {
        public static string Count(int n, string one, string few, string many)
        {
            int tens = n % 100, units = n % 10;
            string word = tens >= 11 && tens <= 14 ? many : units == 1 ? one : units >= 2 && units <= 4 ? few : many;
            return n + " " + word;
        }

        public static string List(IReadOnlyCollection<string> names) =>
            string.Join(", ", names.Take(5)) + (names.Count > 5 ? " и ещё " + (names.Count - 5) : "");

        public static string Date(DateTime value) => Day(value) + " " + Time(value);

        public static string Day(DateTime value) => value.ToString("d", Lang.Culture);

        public static string Time(DateTime value) => value.ToString("HH:mm", Lang.Culture);
    }
}
