using System;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>Отделяет путь к программе от аргументов в строках автозапуска, задач и служб.</summary>
    public static class CommandLines
    {
        private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        private static readonly Regex Extension = new Regex(@"\.(exe|com|bat|cmd|scr|pif|dll|sys|vbs|js|ps1|msc|cpl)(?=\s|,|$)", Options);

        private static readonly Regex Launcher = new Regex(@"^(rundll32|regsvr32|cmd|conhost|explorer|forfiles|pcalua|powershell|pwsh|msiexec|installutil|regasm|regsvcs|mavinject)(\.exe)?$", Options);
        private static readonly Regex LibraryCall = new Regex(@"^\s*""?([a-z]:\\[^"",]+)""?\s*,", Options);
        private static readonly Regex BinaryPath = new Regex(@"[a-z]:\\[^""'*?<>|,;]+?\.(dll|ocx|cpl|ax|exe|scr|com|pif|dat)(?![\w.])", Options);

        public static void Split(string command, Func<string, bool> exists, out string path, out string arguments)
        {
            path = null;
            arguments = "";
            command = Environment.ExpandEnvironmentVariables((command ?? "").Trim());
            if (command.Length == 0) return;

            if (command[0] == '"')
            {
                int end = command.IndexOf('"', 1);
                if (end < 0) end = command.Length;
                path = Normalize(command.Substring(1, end - 1));
                arguments = end + 1 < command.Length ? command.Substring(end + 1).Trim() : "";
                return;
            }

            // Имя без папки Windows ищет сама, всё остальное уже аргументы, даже если в них есть адрес или другой файл.
            int space = command.IndexOfAny(new[] { ' ', '\t' });
            string first = space < 0 ? command : command.Substring(0, space);
            if (first.IndexOfAny(new[] { '\\', '/', ':' }) < 0)
            {
                path = first;
                arguments = command.Substring(first.Length).Trim();
                return;
            }

            // Без кавычек путь может содержать пробелы. Windows берёт первый вариант, который есть на диске, и сама дописывает .exe.
            int[] named = Extension.Matches(command).Cast<Match>().Select(m => m.Index + m.Length).ToArray();
            int[] spaces = Enumerable.Range(0, command.Length).Where(i => char.IsWhiteSpace(command[i])).ToArray();
            foreach (int end in named.Concat(spaces).Concat(new[] { command.Length }).Distinct().OrderBy(i => i))
            {
                string candidate = Normalize(command.Substring(0, end));
                if (!exists(candidate))
                {
                    if (named.Contains(end) || !exists(candidate + ".exe")) continue;
                    candidate += ".exe";
                }
                path = candidate;
                arguments = command.Substring(end).Trim();
                return;
            }

            int cut = named.Where(i => !command.Substring(0, i).Contains("://")).DefaultIfEmpty(space < 0 ? command.Length : space).First();
            path = Normalize(command.Substring(0, cut));
            arguments = command.Substring(cut).Trim();
        }

        /// <summary>Файл, который системная программа запускает по чужой просьбе: библиотека для rundll32, программа для cmd.</summary>
        public static string Payload(string program, string arguments)
        {
            string name = (program ?? "").Substring((program ?? "").LastIndexOfAny(new[] { '\\', '/' }) + 1);
            if (!Launcher.IsMatch(name) || string.IsNullOrEmpty(arguments)) return null;
            if (name.StartsWith("rundll32", StringComparison.OrdinalIgnoreCase) && LibraryCall.Match(arguments) is Match call && call.Success) return call.Groups[1].Value.Trim();
            Match file = BinaryPath.Match(arguments);
            return file.Success ? file.Value : null;
        }

        public static string Normalize(string path)
        {
            path = PathForm.Plain(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')));
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) path = windows + path.Substring(11);
            else if (path.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) path = windows + @"\" + path;
            return path;
        }
    }
}
