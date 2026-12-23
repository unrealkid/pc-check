using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>Сравнение с прошлой проверкой: что с тех пор появилось или стало другим.</summary>
    public static class ChangeChecks
    {
        /// <summary>Новое видно неделю, а не один раз: иначе случайная вторая проверка подряд его спрячет.</summary>
        private const int ShownDays = 7;

        private const int Listed = 15;

        /// <summary>Номера версий, длинные коды и хвосты вида _5a3f2 меняются сами, это не новая запись.</summary>
        private static readonly Regex Changing = new Regex(@"\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|\d+(\.\d+)+|_[0-9a-f]{4,8}(?=$|\||\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Адрес сервера в команде выглядит как номер версии, но его смена важна.</summary>
        private static readonly Regex Address = new Regex(@"(?<=^|[\s=""',:@/]|\\\\)(?<!(?:version|(?<![a-z])v(?:er)?)[\s=:""']{1,3})((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Dictionary<KnownKind, string> Steps = new Dictionary<KnownKind, string>
        {
            [KnownKind.Autostart] = "run", [KnownKind.Task] = "tasks", [KnownKind.Service] = "services", [KnownKind.Program] = "installed", [KnownKind.Account] = "accounts",
        };

        private static readonly Dictionary<KnownKind, string> Titles = new Dictionary<KnownKind, string>
        {
            [KnownKind.Autostart] = "Новое в автозагрузке", [KnownKind.Task] = "Новое в планировщике заданий", [KnownKind.Service] = "Новое среди служб",
            [KnownKind.Program] = "Новые установленные программы", [KnownKind.Account] = "Новое в учётных записях",
        };

        private static readonly Dictionary<KnownKind, string> Lists = new Dictionary<KnownKind, string>
        {
            [KnownKind.Autostart] = "автозагрузка", [KnownKind.Task] = "планировщик заданий", [KnownKind.Service] = "службы",
            [KnownKind.Program] = "установленные программы", [KnownKind.Account] = "учётные записи",
        };

        public static void News(Snapshot s, CheckResult r)
        {
            if (s.Failed.ContainsKey("history")) return;
            if (s.Previous == null)
            {
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Сравнить пока не с чем",
                    Why = s.Elevated ? "Это первая проверка на этом компьютере с правами администратора" : "Это первая проверка на этом компьютере",
                    Advice = "Повторите проверку через несколько дней: здесь появится всё, что добавилось в автозапуск, программы и учётные записи",
                });
                return;
            }

            List<KnownItem> fresh = Next(s).Items.Where(i => i.Appeared > s.TakenAt.AddDays(-ShownDays)).ToList();
            foreach (var group in fresh.GroupBy(i => i.Kind).OrderBy(g => g.First().Kind))
            {
                KnownKind kind = group.First().Kind;
                bool account = kind == KnownKind.Account;
                r.Findings.Add(new Finding
                {
                    Level = account ? Level.Warning : Level.Info,
                    Title = Titles[kind] + ": " + group.Count(),
                    Why = account ? "Через новую или усиленную учётную запись можно вернуться на компьютер, даже если вы сменили свой пароль"
                        : "При прошлых проверках этого не было. Сверьте с тем, что вы ставили и обновляли" + (group.Any(i => IsIn(i, s.Previous.Closed)) ? ". В прошлый раз список прочитался не весь, поэтому часть могла быть и раньше" : ""),
                    Advice = account ? "Если вы никого не добавляли, отключите интернет и удалите лишнего: Параметры, Учётные записи"
                        : "Незнакомое найдите в других разделах отчёта: там написано, что это за файл",
                }.With(group.OrderByDescending(i => i.Unsigned).ThenByDescending(i => i.Appeared).Take(Listed).Select(Line).ToArray())
                 .With(group.Count() > Listed ? "И ещё " + (group.Count() - Listed) : null));
            }

            List<string> blind = Steps.Keys.Where(k => !s.Previous.Read.Contains(k) && !s.Failed.ContainsKey(Steps[k])).Select(k => Lists[k]).ToList();
            if (blind.Count > 0) r.Note("В прошлый раз не прочиталось, сравнить не с чем: " + string.Join(", ", blind));
            r.Summary = "Нового в автозапуске, программах и учётных записях нет. Прошлая проверка: " + Words.Date(s.Previous.TakenAt);
        }

        private static string Line(KnownItem item) =>
            item.Title + (string.IsNullOrEmpty(item.Value) ? "" : ": " + Judgement.Short(item.Value, 200)) + (item.Unsigned ? ", без подписи издателя" : "")
            + (string.IsNullOrEmpty(item.Before) ? "" : item.Before == item.Value ? ", изменились параметры запуска" : ", раньше было: " + Judgement.Short(item.Before, 200))
            + ", замечено " + Words.Date(item.Appeared.Value);

        /// <summary>Список для следующей проверки: нынешний, но с датами, когда что заметили.</summary>
        public static History Next(Snapshot s)
        {
            var next = new History { TakenAt = s.TakenAt };
            foreach (KnownKind kind in Steps.Keys)
            {
                List<KnownItem> before = s.Previous == null ? new List<KnownItem>() : s.Previous.Items.Where(i => i.Kind == kind).ToList();
                bool known = s.Previous != null && s.Previous.Read.Contains(kind);
                if (s.Failed.ContainsKey(Steps[kind]))
                {
                    // Сейчас прочитать не удалось: помним то, что знали, а не считаем всё исчезнувшим.
                    next.Items.AddRange(before);
                    if (known) next.Read.Add(kind);
                    if (known)
                        foreach (var place in s.Previous.Closed.Where(c => c.Value == kind)) next.Closed[place.Key] = kind;
                    continue;
                }
                next.Read.Add(kind);
                int start = next.Items.Count;
                foreach (KnownItem item in Current(s, kind).GroupBy(i => i.Id, StringComparer.OrdinalIgnoreCase).Select(Merge))
                {
                    KnownItem old = before.FirstOrDefault(i => i.Id.Equals(item.Id, StringComparison.OrdinalIgnoreCase));
                    bool changed = old != null && (old.Print != item.Print || !Stable(old.Value).Equals(Stable(item.Value), StringComparison.OrdinalIgnoreCase));
                    item.Appeared = old == null ? known ? s.TakenAt : (DateTime?)null : changed ? s.TakenAt : old.Appeared;
                    item.Before = changed ? old.Value : old?.Before;
                    next.Items.Add(item);
                }

                // Из закрытых сейчас мест запись никуда не делась. Из остальных она пропала, и её возвращение будет новостью.
                foreach (var place in s.Closed.Where(c => c.Value == kind)) next.Closed[place.Key] = kind;
                var visible = new HashSet<string>(next.Items.Skip(start).Select(i => i.Id), StringComparer.OrdinalIgnoreCase);
                next.Items.AddRange(before.Where(i => !visible.Contains(i.Id) && IsIn(i, next.Closed)));
            }
            return next;
        }

        /// <summary>Место записи стоит в начале её признака, а хозяин в конце.</summary>
        private static bool IsIn(KnownItem item, Dictionary<string, KnownKind> places) => places.Where(p => p.Value == item.Kind).Select(p => Stable(p.Key).TrimEnd('\\')).Any(place =>
            item.Id.StartsWith(place + "|", StringComparison.OrdinalIgnoreCase) || item.Id.StartsWith(place + "\\", StringComparison.OrdinalIgnoreCase) || item.Id.EndsWith("|" + place, StringComparison.OrdinalIgnoreCase));

        private static IEnumerable<KnownItem> Current(Snapshot s, KnownKind kind)
        {
            switch (kind)
            {
                case KnownKind.Autostart: return s.RunEntries.Select(e => Launch(kind, e, e.Location + "|" + e.Name + "|" + e.User));
                case KnownKind.Task: return s.Tasks.Select(e => Launch(kind, e, e.Location + "|" + e.Name));
                case KnownKind.Service: return s.Services.Select(e => Launch(kind, e, e.Location + "|" + e.Kind));
                case KnownKind.Program: return s.Installed.Select(i => new KnownItem { Kind = kind, Id = Stable(i.Name), Title = i.Name, Value = "" });
                default: return s.Accounts.Select(a => new KnownItem { Kind = kind, Id = a.Sid ?? a.Name, Title = a.Name, Value = (a.Enabled ? "включена" : "отключена") + (a.Admin ? ", администратор" : "") });
            }
        }

        private static KnownItem Launch(KnownKind kind, AutostartFact entry, string id)
        {
            FileFacts file = entry.Payload ?? entry.File;
            return new KnownItem { Kind = kind, Id = Stable(id), Title = entry.Name, Value = Secrets.Hide(file?.Path), Print = Fingerprint(entry.Command), Unsigned = file != null && file.Unsigned };
        }

        /// <summary>У одного задания бывает несколько действий: добавленное второе тоже новость.</summary>
        private static KnownItem Merge(IEnumerable<KnownItem> same)
        {
            List<KnownItem> all = same.OrderBy(i => i.Value, StringComparer.OrdinalIgnoreCase).ThenBy(i => i.Print, StringComparer.Ordinal).ToList();
            KnownItem first = all[0];
            first.Value = string.Join(", ", all.Select(i => i.Value).Where(v => !string.IsNullOrEmpty(v)).Distinct(StringComparer.OrdinalIgnoreCase));
            first.Print = string.Join(" ", all.Select(i => i.Print).Distinct());
            first.Unsigned = all.Any(i => i.Unsigned);
            return first;
        }

        private static string Fingerprint(string command)
        {
            string text = Stable(command).ToLowerInvariant() + " " + string.Join(" ", Address.Matches(command ?? "").Cast<Match>().Select(m => m.Value));
            using (SHA256 algorithm = SHA256.Create())
                return BitConverter.ToString(algorithm.ComputeHash(Encoding.UTF8.GetBytes(text)), 0, 6).Replace("-", "");
        }

        private static string Stable(string text) => Changing.Replace(text ?? "", "#");
    }
}
