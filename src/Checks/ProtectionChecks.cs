using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;

namespace PcCheck.Checks
{
    internal static class ProtectionChecks
    {
        public static void Antivirus(Snapshot s, CheckResult r)
        {
            DefenderFacts d = s.Defender;
            string other = string.Join(", ", d.OtherActiveAntivirus.Distinct());
            bool off = d.Stopped || (d.Available && !d.RealTime);
            if (other.Length == 0 && !off && !d.Available) NoAnswer(s, r);
            if (other.Length == 0 && !off && d.DisablingPolicies.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Защитнику Windows пытались запретить работать",
                    Why = "Запрет записан в параметрах Windows, но сейчас защита " + (d.Available ? "включена" : "не отвечает") + ". Его оставляют вирусы, активаторы и программы для настройки Windows",
                    Advice = "Если вы не выключали Защитник сами, запустите полную проверку",
                }.With("Параметры: " + string.Join(", ", d.DisablingPolicies.Distinct())));
            else if (d.DisablingPolicies.Count > 0 && other.Length == 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Защитник Windows выключен политикой",
                    Why = "Кто-то запретил Защитнику работать. Это делают вирусы, активаторы и программы для отключения защиты",
                    Advice = "Если вы не выключали его сами, запустите автономную проверку Защитника или загрузочный диск с антивирусом",
                }.With("Параметры: " + string.Join(", ", d.DisablingPolicies.Distinct())));
            else if (other.Length == 0 && off)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Антивирус не работает",
                    Why = "Защита в реальном времени выключена, другого антивируса Windows не видит",
                    Advice = "Включите: Безопасность Windows, Защита от вирусов и угроз",
                });
            else if (other.Length == 0 && d.SignatureAgeDays > 7)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = "Антивирус давно не обновлялся", Why = "Базам дней: " + d.SignatureAgeDays + ". Новых угроз он не знает", Advice = "Откройте Безопасность Windows и нажмите «Проверить наличие обновлений»" });

            if (other.Length == 0 && d.Available && (d.LastFullScan == null || d.LastFullScan < s.TakenAt.AddDays(-90)))
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Полной проверки антивирусом давно не было",
                    Why = "Быстрая проверка смотрит только основные места, полная просматривает все файлы",
                    Advice = "Запустите её на ночь: Безопасность Windows, Параметры сканирования, Полное сканирование",
                }.With("Полная: " + (d.LastFullScan == null ? "не найдена" : Words.Date(d.LastFullScan.Value)), "Быстрая: " + (d.LastQuickScan == null ? "не найдена" : Words.Date(d.LastQuickScan.Value))));

            r.Summary = other.Length > 0 ? "Работает " + other : "Защитник Windows включён, базы свежие";
        }

        /// <summary>Молчание Защитника не значит, что он выключен, но и хорошего из него вывести нельзя.</summary>
        private static void NoAnswer(Snapshot s, CheckResult r)
        {
            r.Blind = true;
            if (s.Defender.OtherActiveAntivirus.Count > 0) r.Note("Эти сведения есть только в самом антивирусе: " + string.Join(", ", s.Defender.OtherActiveAntivirus.Distinct()));
            else if (!s.Partial.ContainsKey("defender") && !s.Failed.ContainsKey("defender")) r.Note("Защитник Windows не ответил");
        }

        public static void Exclusions(Snapshot s, CheckResult r)
        {
            if (!s.Defender.Available) NoAnswer(s, r);
            else if (!s.Defender.ExclusionsReadable)
            {
                r.Note("Нужны права администратора");
                r.Blind = true;
            }
            List<string> risky = s.Defender.Exclusions.Where(IsRiskyExclusion).ToList();
            List<string> rest = s.Defender.Exclusions.Except(risky).ToList();
            if (risky.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "Антивирусу запрещено смотреть в опасные места",
                    Why = "Майнеры и трояны добавляют такие исключения, чтобы их не нашли",
                    Advice = "Удалите исключения, которые не добавляли сами, и запустите полную проверку",
                }.With(risky.Take(20).ToArray()));
            if (rest.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "У антивируса есть исключения: " + rest.Count,
                    Why = "Файлы в этих местах он не проверяет",
                    Advice = "Проверьте, вы ли их добавили. Ненужные удалите в Безопасности Windows",
                    Identity = OfList("исключения", rest),
                }.With(rest.Take(20).ToArray()));
            r.Summary = "Исключений у антивируса нет";
        }

        public static bool IsRiskyExclusion(string value)
        {
            string v = value.Trim().TrimEnd('\\').ToLowerInvariant();
            return Regex.IsMatch(v, @"^[a-z]:$")
                || Regex.IsMatch(v, @"^\*\.(exe|dll|scr|bat|cmd|ps1|vbs|js|tmp|\*)$")
                || Regex.IsMatch(v, @"^[a-z]:\\(windows|windows\\system32|windows\\temp|programdata|users|program files|program files \(x86\))$")
                || Regex.IsMatch(v, @"\\users\\[^\\]+(\\appdata(\\(local|roaming|locallow))?(\\temp)?|\\downloads)?$")
                || Regex.IsMatch(v, @"(^|\\)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|regasm|installutil|msbuild|explorer|svchost|conhost)\.exe$")
                || Regex.IsMatch(v, @"%(temp|appdata|localappdata|programdata|userprofile)%$");
        }

        public static void Threats(Snapshot s, CheckResult r)
        {
            foreach (var group in s.Defender.Threats.GroupBy(t => t.Name).OrderByDescending(g => g.Max(t => t.When ?? DateTime.MinValue)).Take(12))
            {
                ThreatFact latest = group.OrderByDescending(t => t.When ?? DateTime.MinValue).First();
                DateTime? last = latest.When;
                bool active = group.Any(t => t.Active == true);
                bool unknown = !active && latest.Active == null;
                bool mild = Regex.IsMatch(latest.Name ?? "", @"^(HackTool|PUA|PUADlManager|PUABundler|App|Program):", RegexOptions.IgnoreCase);
                bool recent = last != null && last > s.TakenAt.AddDays(-60);
                r.Findings.Add(new Finding
                {
                    Identity = active && mild ? OfUnwanted(latest) : null,
                    Level = active ? (mild ? Level.Warning : Level.Danger) : recent && !mild ? Level.Warning : Level.Info,
                    Title = (!active ? "Антивирус поймал: " : mild ? "Нежелательная программа не удалена: " : "Угроза не обезврежена: ") + latest.Name,
                    Why = mild ? "Обычно это не троян: так Защитник помечает установщики с рекламой, активаторы, взломщики игр и навязчивые программы"
                        : active ? "Защитник Windows считает, что эта угроза ещё на компьютере"
                        : unknown ? "Защитник помнит эту находку, но не сообщает, чем она кончилась" : "Угроза обезврежена, но важно понять, откуда она взялась",
                    Advice = active ? "Откройте Безопасность Windows и выполните предложенное действие. Если файл вам не нужен, удалите его" : "Вспомните, что вы скачивали или открывали в этот день",
                }.With(last == null ? null : "Когда: " + Words.Date(last.Value))
                    .With(latest.Resources.Take(6).Select(x => "Где: " + Judgement.Short(Regex.Replace(x, @"^[a-z]+:_", ""), 300)).ToArray()));
            }
            if (!s.Defender.Available) NoAnswer(s, r);
            r.Summary = "Защитник Windows не находил угроз";
        }

        private static Identity OfList(string subject, IEnumerable<string> items) => new Identity(subject, items.OrderBy(i => i, StringComparer.OrdinalIgnoreCase).ToArray());

        /// <summary>
        /// Защитник пишет место так: file:_C:\папка\файл, webfile:_C:\файл|адрес, containerfile:_C:\архив.
        /// Находку вне файла, например в реестре, сверить в следующий раз не с чем.
        /// </summary>
        private static Identity OfUnwanted(ThreatFact threat)
        {
            List<string> files = threat.Resources.Select(x => Regex.Match(x, @"^[a-z]+:_([a-z]:\\[^|>:]+?)(->|\||$)", RegexOptions.IgnoreCase)).Select(m => m.Success ? m.Groups[1].Value : null)
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
            return files.Count == 0 || files.Contains(null) ? null : new Identity(threat.Name, files.ToArray()) { Files = files.ToArray(), WithoutOpening = true };
        }

        public static void Firewall(Snapshot s, CheckResult r)
        {
            if (s.Settings.FirewallOff.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Брандмауэр Windows выключен",
                    Why = "Он закрывает компьютер от подключений снаружи. Иногда его заменяет другой антивирус",
                    Advice = "Включите: Безопасность Windows, Брандмауэр и защита сети",
                }.With("Где выключен: " + string.Join(", ", s.Settings.FirewallOff)));
            r.Summary = "Брандмауэр включён для всех сетей";
        }

        public static void Restrictions(Snapshot s, CheckResult r)
        {
            if (s.Settings.BlockedTools.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Danger, Title = "Запрещены системные инструменты", Why = "Вирусы отключают их, чтобы их не нашли и не закрыли. На рабочем компьютере это мог сделать администратор", Advice = "Если компьютер личный, запустите автономную проверку Защитника Windows" }
                    .With(s.Settings.BlockedTools.Distinct().ToArray()));
            if (!s.Settings.UacEnabled || s.Settings.UacSilent)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = "Windows не спрашивает разрешения на изменения", Why = "Контроль учётных записей выключен: любая программа может получить полные права без вопроса", Advice = "Найдите в поиске Windows «Изменение параметров контроля учётных записей» и поднимите ползунок" });
            if (s.Settings.UpdatesDisabled)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = "Обновления Windows отключены", Why = "Служба обновлений выключена. Это делают вручную, но и майнеры тоже", Advice = "Без обновлений старые дыры остаются открытыми. Включите службу «Центр обновления Windows»" });
            if (s.Settings.Closed.Count > 0) r.Note(Collect.ClosedPlaces.Text(s.Settings.Closed));
            r.Summary = "Запретов нет, Windows спрашивает разрешение и обновляется";
        }

        public static void Hosts(Snapshot s, CheckResult r)
        {
            var blocked = new List<string>();
            var redirected = new List<string>();
            foreach (string line in s.Settings.Hosts)
            {
                string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string name in parts.Skip(1))
                {
                    if (Catalog.ProtectedSite.IsMatch(name)) blocked.Add(line);
                    else if (Catalog.PersonalSite.IsMatch(name) && Judgement.IsPublic(parts[0])) redirected.Add(line);
                }
            }
            if (blocked.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Danger, Title = "Закрыт доступ к антивирусам или обновлениям", Why = "В файле hosts записано, что эти сайты открывать нельзя. Так делают вирусы", Advice = "Удалите эти строки из файла hosts и запустите полную проверку антивируса" }.With(blocked.Distinct().Take(15).ToArray()));
            if (redirected.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Danger, Title = "Известные сайты ведут на чужой адрес", Why = "Вместо настоящего сайта может открываться подделка, которая крадёт пароли", Advice = "Не вводите пароли на этих сайтах, пока не удалите строки из файла hosts" }.With(redirected.Distinct().Take(15).ToArray()));
            r.Summary = s.Settings.Hosts.Count == 0 ? "Подмены адресов сайтов нет" : "Своих записей в hosts: " + s.Settings.Hosts.Count + ", антивирусы и известные сайты не затронуты";
        }

        public static void Accounts(Snapshot s, CheckResult r)
        {
            List<AccountFact> enabled = s.Accounts.Where(a => a.Enabled).ToList();
            foreach (AccountFact a in enabled)
            {
                bool secret = a.HiddenFromLogon || (a.Name ?? "").EndsWith("$", StringComparison.Ordinal);
                bool guest = (a.Sid ?? "").EndsWith("-501", StringComparison.Ordinal);
                bool builtInAdmin = (a.Sid ?? "").EndsWith("-500", StringComparison.Ordinal);
                if (secret && !a.Admin && Regex.IsMatch(a.Name, "^CodexSandbox(Offline|Online)$"))
                    r.Findings.Add(new Finding { Level = Level.Info, Title = "Служебная запись программы Codex: " + a.Name, Why = "Помощник с ИИ Codex создаёт её, чтобы выполнять команды с урезанными правами. Прав администратора у неё нет", Advice = "Если вы не ставили Codex, отключите эту запись" });
                else if (secret)
                    r.Findings.Add(new Finding { Level = a.Admin ? Level.Danger : Level.Warning, Title = "Скрытая учётная запись: " + a.Name, Why = "Её не видно на экране входа" + (a.Admin ? ", но у неё полные права" : ""), Advice = "Если вы или ваша программа её не создавали, отключите запись и смените свой пароль" });
                else if (guest)
                    r.Findings.Add(new Finding { Level = Level.Warning, Title = "Включена гостевая запись", Why = "По ней можно зайти без пароля. По умолчанию она выключена", Advice = "Выключите запись «Гость»" });
                else if (builtInAdmin)
                    r.Findings.Add(new Finding { Level = Level.Warning, Title = "Включена встроенная запись администратора", Why = "По умолчанию она выключена. На неё не действуют запросы разрешений", Advice = "Если вы не включали её сами, выключите" });
            }
            r.Summary = "Могут войти: " + string.Join(", ", enabled.Select(a => a.Name + (a.Admin ? " (администратор)" : "")).DefaultIfEmpty("нет локальных записей"));
            if (enabled.Count(a => a.Admin) > 1 && r.Findings.All(f => f.Level < Level.Warning))
                r.Findings.Add(new Finding { Level = Level.Info, Title = "Администраторов несколько: " + enabled.Count(a => a.Admin), Why = "У каждого из них полные права на компьютере", Advice = "Проверьте, всех ли вы знаете" }.With(enabled.Where(a => a.Admin).Select(a => a.Name).ToArray()));
        }

        public static void Proxy(Snapshot s, CheckResult r)
        {
            foreach (string proxy in s.Settings.Proxies.Distinct())
            {
                bool local = Regex.IsMatch(proxy, @"(127\.0\.0\.1|localhost|\[::1\])", RegexOptions.IgnoreCase);
                r.Findings.Add(new Finding
                {
                    Level = local ? Level.Info : Level.Warning,
                    Title = local ? "Интернет идёт через программу на этом компьютере" : "Интернет идёт через чужой сервер",
                    Why = local ? "Обычно это VPN или блокировщик рекламы" : "Владелец сервера видит, какие сайты вы открываете",
                    Identity = new Identity("прокси|" + proxy),
                    Advice = local ? "Если у вас нет VPN, найдите, какая программа это включила" : "Если вы не настраивали прокси, выключите: Параметры, Сеть и Интернет, Прокси",
                }.With("Прокси: " + proxy));
            }
            if (s.Settings.ForcedExtensions.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = "Расширения браузера установлены принудительно", Why = "Их нельзя удалить обычным способом. Так ставят расширения на работе, и так же делают рекламные вирусы", Advice = "Если компьютер личный, проверьте эти расширения в браузере", Identity = OfList("расширения", s.Settings.ForcedExtensions.Distinct()) }.With(s.Settings.ForcedExtensions.Distinct().Take(10).ToArray()));
            if (s.Settings.Closed.Count > 0) r.Note(Collect.ClosedPlaces.Text(s.Settings.Closed));
            r.Summary = "Прокси и навязанных расширений браузера нет";
        }
    }
}
