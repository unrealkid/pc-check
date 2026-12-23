using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>Запущенные программы и всё, что стартует само.</summary>
    internal static class ProgramChecks
    {
        private const string Verify = "Проверьте файл на VirusTotal. Если программа вам незнакома, запустите полную проверку антивируса";

        internal static readonly Regex DoubleExtension =new Regex(@"\.(jpe?g|png|pdf|docx?|xlsx?|txt|mp4|mp3|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd)$", RegexOptions.IgnoreCase);

        private static readonly Regex Library = new Regex(@"\.(dll|ocx|cpl|sct)$", RegexOptions.IgnoreCase);

        public static void Masquerade(Snapshot s, CheckResult r)
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            foreach (ProcessFact p in s.Processes.Where(p => p.Path != null && Catalog.SystemNames.Contains(p.Name)))
            {
                string folder = p.Path.Substring(0, p.Path.Length - Judgement.FileName(p.Path).Length);
                bool explorer = p.Name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
                bool home = folder.Equals(windows + @"System32\", StringComparison.OrdinalIgnoreCase)
                    || folder.Equals(windows + @"SysWOW64\", StringComparison.OrdinalIgnoreCase)
                    || (explorer && folder.Equals(windows, StringComparison.OrdinalIgnoreCase));
                if (home && (p.File.ByMicrosoft || p.File.Signature == Signature.Unknown)) continue;
                if (!home && p.File.ByMicrosoft && folder.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) continue;
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = p.Name + " выдаёт себя за программу Windows",
                    Why = home ? "Системный файл не подписан Microsoft, его могли подменить" : "Настоящий файл с таким именем лежит в папке Windows, а этот запущен из другого места",
                    Advice = "Отключите интернет и запустите автономную проверку Защитника Windows",
                    FilePath = p.Path,
                }.With("Файл: " + p.Path, Judgement.SignatureText(p.File)));
            }
            Judgement.NoteUnverified(r, s.Processes.Where(p => Catalog.SystemNames.Contains(p.Name)).Select(p => p.File));
            r.Summary = "Системные программы запущены из своих папок и подписаны Microsoft";
        }

        public static void Unusual(Snapshot s, CheckResult r)
        {
            var ordinary = new List<ProcessFact>();
            foreach (var group in s.Processes.Where(p => p.File != null && p.File.Exists).GroupBy(p => p.Path.ToLowerInvariant()))
            {
                ProcessFact p = group.First();
                Level level = Level.Ok;
                string why = null;
                if (Catalog.TrojanName.IsMatch(p.Name) && p.File.Unsigned) { level = Level.Danger; why = "Имя совпадает с известным трояном"; }
                else if (DoubleExtension.IsMatch(p.Name)) { level = Level.Danger; why = "Программа прикидывается документом или картинкой: у файла два расширения"; }
                else if (p.File.Unsigned && p.File.HiddenFile && Judgement.ZoneOf(p.Path) != Zone.Normal) { level = Level.Danger; why = "Файл скрыт от глаз, не подписан и " + Judgement.ZoneText(p.Path); }
                else if (p.File.Unsigned && Judgement.ZoneOf(p.Path) == Zone.Unusual) { level = Level.Warning; why = "У программы нет подтверждённой подписи издателя, она " + Judgement.ZoneText(p.Path); }
                else if (p.File.Signature == Signature.Changed) { level = Level.Warning; why = "Файл изменили после того, как издатель его подписал. Так бывает у взломанных программ и у вирусов"; }
                else if (p.File.Unsigned) ordinary.Add(p);
                if (level == Level.Ok) continue;
                r.Findings.Add(new Finding { Level = level, Title = p.Name + ": подозрительная программа", Why = why, Advice = Verify, FilePath = p.Path, Identity = new Identity(p.Path) { Files = new[] { p.Path } } }
                    .With("Файл: " + p.Path, Judgement.SignatureText(p.File), Parent(s, p)));
            }

            AddCommands(s, r);
            AddMissing(s, r);
            Judgement.NoteUnverified(r, s.Processes.SelectMany(p => new[] { p.File, p.Payload }));
            Judgement.NoteHiddenCommands(s, r);

            if (ordinary.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Работают программы без подписи издателя: " + ordinary.Count,
                    Why = "Подписи часто нет у небольших и самодельных программ. Просмотрите список: всё ли вам знакомо",
                    Advice = "Незнакомый файл проверьте на VirusTotal",
                }.With(ordinary.Select(p => p.Path).OrderBy(p => p).Take(25).ToArray()).With(ordinary.Count > 25 ? "И ещё " + (ordinary.Count - 25) : null));

            r.Summary = "Все запущенные программы подписаны издателями";
        }

        private static void AddCommands(Snapshot s, CheckResult r)
        {
            foreach (ProcessFact p in s.Processes.Where(p => p.CommandLine != null))
            {
                Level level = Judgement.Command(p.Name, p.CommandLine, out string reason, out string decoded);
                FileFacts payload = p.Payload;
                Zone zone = Judgement.ZoneOf(payload?.Path);
                if (level == Level.Ok && payload != null && payload.Unsigned && (zone == Zone.Unusual || (zone == Zone.Profile && Library.IsMatch(payload.Path))))
                {
                    level = Level.Warning;
                    reason = "Она запускает файл " + Judgement.FileName(payload.Path) + ": он не подписан и " + Judgement.ZoneText(payload.Path);
                }
                if (level == Level.Ok) continue;
                r.Findings.Add(new Finding { Level = level, Title = p.Name + " выполняет подозрительную команду", Why = reason, Advice = "Посмотрите, какая программа её запустила. Если она вам незнакома, запустите полную проверку антивируса", FilePath = payload?.Path ?? p.Path }
                    .With(Parent(s, p), "Команда: " + Judgement.Short(p.CommandLine, 300), decoded == null ? null : "Расшифровка: " + Judgement.Short(decoded, 400)));
            }
        }

        /// <summary>Программа работает, а её файла уже нет: так бывает после обновления, но так же вирус стирает за собой след.</summary>
        private static void AddMissing(Snapshot s, CheckResult r)
        {
            foreach (ProcessFact p in s.Processes.Where(p => p.File != null && !p.File.Exists && !p.File.Unreadable))
            {
                bool unusual = p.File.Remote || Judgement.ZoneOf(p.Path) == Zone.Unusual;
                r.Findings.Add(new Finding
                {
                    Level = unusual ? Level.Warning : Level.Info,
                    Title = p.File.Remote ? p.Name + " запущена с другого компьютера" : p.Name + " работает, а её файла на диске нет",
                    Why = p.File.Remote ? "Файл программы лежит не на этом диске, а в сети" : "Так бывает, когда программа обновилась на ходу. Вирусы стирают свой файл нарочно, чтобы его не нашли",
                    Advice = p.File.Remote ? "Если вы не открывали программы из общей папки, закройте её и запустите полную проверку антивируса" : "Перезагрузите компьютер и повторите проверку. Если строка появится снова, запустите автономную проверку Защитника Windows",
                }.With("Файл: " + p.Path, Parent(s, p)));
            }
        }

        private static string Parent(Snapshot s, ProcessFact p)
        {
            ProcessFact parent = s.Processes.FirstOrDefault(x => x.Id == p.ParentId && (x.Started == null || p.Started == null || x.Started <= p.Started));
            return parent == null ? null : "Кто запустил: " + (parent.Path ?? parent.Name);
        }

        public static void Internet(Snapshot s, CheckResult r)
        {
            int total = 0;
            foreach (var group in s.Connections.Where(c => !c.Listening && Judgement.IsPublic(c.RemoteAddress)).GroupBy(c => c.ProcessId))
            {
                total++;
                ProcessFact p = s.Processes.FirstOrDefault(x => x.Id == group.First().ProcessId);
                if (p?.File == null || !p.File.Unsigned) continue;
                Zone zone = Judgement.ZoneOf(p.Path);
                r.Findings.Add(new Finding
                {
                    Level = zone == Zone.Normal ? Level.Info : Level.Warning,
                    Title = p.Name + " подключена к интернету, подписи издателя нет",
                    Why = zone == Zone.Normal ? "Так работают многие небольшие программы и игры" : "Программа " + Judgement.ZoneText(p.Path) + " и прямо сейчас обменивается данными",
                    Advice = "Если программа вам незнакома, проверьте файл на VirusTotal",
                    FilePath = p.Path,
                    Identity = new Identity(p.Path) { Files = new[] { p.Path } },
                }.With("Файл: " + p.Path, "Адреса: " + string.Join(", ", group.Select(c => c.RemoteAddress + ":" + c.RemotePort).Distinct().Take(5))));
            }
            r.Summary = "В интернет сейчас выходят программ: " + total + ", все подписаны издателями";
        }

        public static void RunEntries(Snapshot s, CheckResult r) => Autostart(s.RunEntries, r, "Записей в автозапуске: " + s.RunEntries.Count + ", подозрительных нет");

        public static void Services(Snapshot s, CheckResult r) =>
            Autostart(s.Services, r, "Проверено служб: " + s.Services.Count(x => x.Kind == AutostartKind.Service) + ", подозрительных нет");

        public static void Tasks(Snapshot s, CheckResult r)
        {
            foreach (string task in s.TasksWithoutDescriptor)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Скрытое задание: " + Judgement.FileName(task),
                    Why = "У задания удалены сведения о правах, поэтому его не видно в планировщике. Так прячутся вирусы",
                    Advice = "Запустите полную проверку антивируса и покажите отчёт специалисту",
                }.With("Задание: " + task));
            Autostart(s.Tasks, r, "Проверено заданий планировщика: " + s.Tasks.Count + ", подозрительных нет");
        }

        private static void Autostart(List<AutostartFact> entries, CheckResult r, string summary)
        {
            var ordinary = new List<string>();
            foreach (AutostartFact entry in entries)
            {
                Level level = Judgement.Command(entry.File?.Path ?? entry.Command, entry.Arguments, out string why, out string decoded);
                bool plain = level == Level.Ok;
                // Закодированной команде в автозапуске взяться неоткуда, кроме желания её спрятать.
                if (decoded != null && level == Level.Warning) level = Level.Danger;
                // rundll32 и cmd подписаны Microsoft, поэтому отвечает файл, который они запускают.
                FileFacts file = entry.Payload != null && (entry.Payload.Unsigned || entry.Payload.Remote) ? entry.Payload : entry.File;
                if (level == Level.Ok && file != null && file.Remote) { level = Level.Warning; why = "Программа запускается сама, а её файл лежит на другом компьютере в сети"; }
                if (level == Level.Ok && file != null && file.Unsigned)
                {
                    Zone zone = Judgement.ZoneOf(file.Path);
                    if (zone == Zone.Unusual) { level = Level.Danger; why = "Программа запускается сама, не подписана и " + Judgement.ZoneText(file.Path); }
                    else if (file.Signature == Signature.Changed) { level = Level.Warning; why = "Файл изменили после того, как издатель его подписал. Так бывает у взломанных программ и у вирусов"; }
                    else if (zone == Zone.Profile) { level = Level.Warning; why = "Программа запускается сама, не подписана и " + Judgement.ZoneText(file.Path); }
                    else if (entry.Kind == AutostartKind.ServiceDll) { level = Level.Warning; why = "Библиотека системной службы не подписана издателем"; }
                    else ordinary.Add(entry.Name + ": " + file.Path);
                }
                if (level == Level.Ok) continue;
                r.Findings.Add(new Finding { Level = level, Title = entry.Name + ": подозрительный автозапуск", Why = why, Advice = Verify, FilePath = file?.Path, Identity = plain && !file.Remote ? OfEntry(entry) : null }
                    .With("Команда: " + Judgement.Short(entry.Command, 300), decoded == null ? null : "Расшифровка: " + Judgement.Short(decoded, 400), "Где записан: " + entry.Location, Judgement.SignatureText(file), entry.Hidden ? "Задание помечено как скрытое" : null));
            }

            if (ordinary.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Запускаются сами и не подписаны издателем: " + ordinary.Count,
                    Why = "Лежат в обычных папках для программ. Просмотрите список: всё ли вам знакомо",
                    Advice = "Незнакомый файл проверьте на VirusTotal",
                }.With(ordinary.Distinct().OrderBy(x => x).Take(25).ToArray()));
            Judgement.NoteUnverified(r, entries.SelectMany(e => new[] { e.File, e.Payload }));
            r.Summary = summary;
        }

        /// <summary>
        /// Отметить знакомой можно запись, где сомнителен только файл: сценарий из подозрительной команды сменился бы незаметно.
        /// Подписанный файл обновляет издатель, поэтому сверяется содержимое одних неподписанных.
        /// </summary>
        private static Identity OfEntry(AutostartFact entry) => new Identity(string.Join("|", entry.Kind, entry.User, entry.Location, entry.Name), entry.Command)
        {
            Files = new[] { entry.File, entry.Payload }.Where(f => f != null && f.Unsigned).Select(f => f.Path).ToArray(),
        };

        public static void Hijacks(Snapshot s, CheckResult r)
        {
            foreach (HijackFact h in s.Hijacks)
            {
                Level level = Level.Ok;
                string title = null, why = null;
                string actual = Judgement.FileName(h.File?.Path ?? h.Value);
                switch (h.Kind)
                {
                    case "winlogon":
                        bool genuine = h.File == null || h.File.ByMicrosoft || h.File.Unverified;
                        bool alone = string.IsNullOrWhiteSpace(h.Arguments) && !Regex.IsMatch(h.Value.TrimEnd(',', ' '), @",\s*\S");
                        if (genuine && alone && actual.Equals(h.Expected, StringComparison.OrdinalIgnoreCase)) break;
                        level = Level.Danger;
                        title = "Вместе со входом в Windows запускается лишнее";
                        why = "Параметр " + h.Target + " должен содержать только " + h.Expected;
                        break;
                    case "debugger":
                        bool entrance = Catalog.EntranceProgram.IsMatch(h.Target), guard = Catalog.SecurityProgram.IsMatch(h.Target);
                        bool stub = Regex.IsMatch(actual, @"^(taskkill|systray|rundll32|svchost|dllhost)\.exe$", RegexOptions.IgnoreCase);
                        level = entrance || guard ? Level.Danger : h.File != null && h.File.Trusted ? Level.Info : Level.Warning;
                        title = guard || (stub && !entrance) ? "Запуск " + h.Target + " заблокирован" : "Вместо " + h.Target + " запускается другая программа";
                        why = entrance ? "Так открывают командную строку прямо с экрана входа, без пароля"
                            : guard ? "Это программа защиты. Вирусы не дают таким запускаться"
                            : stub ? "Так программы для настройки Windows отключают лишнее, например сбор статистики"
                            : "Такую подмену делают и полезные программы, например Process Explorer вместо диспетчера задач";
                        break;
                    case "appinit":
                        level = h.File != null && h.File.Trusted ? Level.Info : Level.Danger;
                        title = "Посторонняя библиотека загружается во все программы";
                        why = "Через этот параметр чужой код попадает в каждое окно";
                        break;
                    case "accessibility":
                        if (h.Value == null && (h.File.ByMicrosoft || h.File.Signature == Signature.Unknown)) break;
                        level = Level.Danger;
                        title = "Подменён системный файл " + h.Target;
                        why = h.Value == null ? "Файл не подписан Microsoft" : "На самом деле это " + h.Value + ". Так открывают командную строку с экрана входа, без пароля";
                        break;
                }
                if (level != Level.Ok)
                    r.Findings.Add(new Finding { Level = level, Title = title, Why = why, Identity = h.File == null || !h.File.Exists || h.File.Remote ? null : new Identity(h.Location + "|" + h.Target, h.Value, h.Arguments) { Files = new[] { h.File.Path } }, Advice = level == Level.Info ? "Если вы ставили такую программу, всё в порядке" : "Запустите автономную проверку Защитника Windows и покажите отчёт специалисту", FilePath = h.File?.Path }
                        .With(h.Value == null ? null : "Значение: " + Judgement.Short(h.Value, 300), "Где: " + h.Location));
            }
            Judgement.NoteUnverified(r, s.Hijacks.Select(h => h.File));
            r.Summary = "Вход в Windows и системные кнопки не подменены";
        }

        public static void Wmi(Snapshot s, CheckResult r)
        {
            foreach (WmiConsumerFact c in s.WmiConsumers.Where(c => c.Command != null))
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Скрытый запуск по событию: " + c.Name,
                    Why = "Команда спрятана в служебной базе Windows, её не видно в автозагрузке. На домашних компьютерах так делают почти только вирусы",
                    Advice = "Покажите команду специалисту или запустите полную проверку антивируса",
                }.With("Команда: " + Judgement.Short(c.Command)));
            r.Summary = "Скрытых запусков по событиям нет";
        }

        public static void RunDialog(Snapshot s, CheckResult r)
        {
            foreach (string command in s.Settings.RunDialogHistory)
            {
                Collect.CommandLines.Split(command, Collect.LocalFiles.Exists, out string program, out string arguments);
                Level level = Judgement.Command(program, arguments, out string why, out string decoded);
                if (level == Level.Ok && Judgement.IsBait(program, arguments)) { level = Level.Danger; why = "Команда спрятана от глаз или прикидывается проверкой «я не робот»"; }
                if (level == Level.Ok) continue;
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "В окно «Выполнить» вставляли опасную команду",
                    Why = why + ". Частая уловка: поддельная проверка «я не робот» просит нажать Win+R и вставить текст",
                    Advice = "Если вы это делали, считайте пароли в браузере украденными: смените их с другого устройства и выйдите из всех сеансов",
                }.With("Команда: " + Judgement.Short(command), decoded == null ? null : "Расшифровка: " + Judgement.Short(decoded, 400)));
            }
            if (s.Settings.Closed.Count > 0) r.Note(Collect.ClosedPlaces.Text(s.Settings.Closed));
            r.Summary = s.Settings.RunDialogHistory.Count == 0 ? "История окна «Выполнить» пуста" : "Команд в истории: " + s.Settings.RunDialogHistory.Count + ", опасных нет";
        }
    }
}
