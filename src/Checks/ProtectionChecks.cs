using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;
using static PcCheck.Model.Lang;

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
                    Title = T("Защитнику Windows пытались запретить работать"),
                    Why = d.Available
                        ? T("Запрет записан в параметрах Windows, но сейчас защита включена. Его оставляют вирусы, активаторы и программы для настройки Windows")
                        : T("Запрет записан в параметрах Windows, но сейчас защита не отвечает. Его оставляют вирусы, активаторы и программы для настройки Windows"),
                    Advice = T("Если вы не выключали Защитник сами, запустите полную проверку"),
                }.With(F($"Параметры: {string.Join(", ", d.DisablingPolicies.Distinct())}")));
            else if (d.DisablingPolicies.Count > 0 && other.Length == 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = T("Защитник Windows выключен политикой"),
                    Why = T("Кто-то запретил Защитнику работать. Это делают вирусы, активаторы и программы для отключения защиты"),
                    Advice = T("Если вы не выключали его сами, запустите автономную проверку Защитника или загрузочный диск с антивирусом"),
                }.With(F($"Параметры: {string.Join(", ", d.DisablingPolicies.Distinct())}")));
            else if (other.Length == 0 && off)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = T("Антивирус не работает"),
                    Why = T("Защита в реальном времени выключена, другого антивируса Windows не видит"),
                    Advice = T("Включите: Безопасность Windows, Защита от вирусов и угроз"),
                });
            else if (other.Length == 0 && d.SignatureAgeDays > 7)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Антивирус давно не обновлялся"), Why = F($"Базам дней: {d.SignatureAgeDays}. Новых угроз он не знает"), Advice = T("Откройте Безопасность Windows и нажмите «Проверить наличие обновлений»") });

            if (other.Length == 0 && d.Available && (d.LastFullScan == null || d.LastFullScan < s.TakenAt.AddDays(-90)))
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = T("Полной проверки антивирусом давно не было"),
                    Why = T("Быстрая проверка смотрит только основные места, полная просматривает все файлы"),
                    Advice = T("Запустите её на ночь: Безопасность Windows, Параметры сканирования, Полное сканирование"),
                }.With(d.LastFullScan == null ? T("Полная: не найдена") : F($"Полная: {Words.Date(d.LastFullScan.Value)}"),
                    d.LastQuickScan == null ? T("Быстрая: не найдена") : F($"Быстрая: {Words.Date(d.LastQuickScan.Value)}")));

            if (d.OthersUnread != null) r.Note(d.OthersUnread);
            r.Summary = other.Length > 0 ? F($"Работает {other}") : T("Защитник Windows включён, базы свежие");
        }

        /// <summary>Молчание Защитника не значит, что он выключен, но и хорошего из него вывести нельзя.</summary>
        private static void NoAnswer(Snapshot s, CheckResult r)
        {
            r.Blind = true;
            if (s.Defender.OtherActiveAntivirus.Count > 0) r.Note(F($"Эти сведения есть только в самом антивирусе: {string.Join(", ", s.Defender.OtherActiveAntivirus.Distinct())}"));
            else if (!s.Partial.ContainsKey("defender") && !s.Failed.ContainsKey("defender")) r.Note(T("Защитник Windows не ответил"));
        }

        public static void Exclusions(Snapshot s, CheckResult r)
        {
            if (!s.Defender.Available) NoAnswer(s, r);
            else if (!s.Defender.ExclusionsReadable)
            {
                r.Note(T("Нужны права администратора"));
                r.Blind = true;
            }
            List<string> risky = s.Defender.Exclusions.Where(IsRiskyExclusion).ToList();
            List<string> rest = s.Defender.Exclusions.Except(risky).ToList();
            if (risky.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = T("Антивирусу запрещено смотреть в опасные места"),
                    Why = T("Майнеры и трояны добавляют такие исключения, чтобы их не нашли"),
                    Advice = T("Удалите исключения, которые не добавляли сами, и запустите полную проверку"),
                }.With(risky.Take(20).ToArray()));
            if (rest.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = F($"У антивируса есть исключения: {rest.Count}"),
                    Why = T("Файлы в этих местах он не проверяет"),
                    Advice = T("Проверьте, вы ли их добавили. Ненужные удалите в Безопасности Windows"),
                    Identity = OfList("исключения", rest),
                }.With(rest.Take(20).ToArray()));
            r.Summary = T("Исключений у антивируса нет");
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
                bool mild = IsMild(latest);
                bool recent = last != null && last > s.TakenAt.AddDays(-60);
                r.Findings.Add(new Finding
                {
                    Identity = active && mild ? OfUnwanted(latest) : null,
                    Level = active ? (mild ? Level.Warning : Level.Danger) : recent && !mild ? Level.Warning : Level.Info,
                    Title = !active ? F($"Антивирус поймал: {latest.Name}") : mild ? F($"Нежелательная программа не удалена: {latest.Name}") : F($"Угроза не обезврежена: {latest.Name}"),
                    Why = mild ? T("Обычно это не троян: так Защитник помечает установщики с рекламой, активаторы, взломщики игр и навязчивые программы")
                        : active ? T("Защитник Windows считает, что эта угроза ещё на компьютере")
                        : unknown ? T("Защитник помнит эту находку, но не сообщает, чем она кончилась") : T("Угроза обезврежена, но важно понять, откуда она взялась"),
                    Advice = active ? T("Откройте Безопасность Windows и выполните предложенное действие. Если файл вам не нужен, удалите его") : T("Вспомните, что вы скачивали или открывали в этот день"),
                }.With(last == null ? null : F($"Когда: {Words.Date(last.Value)}"))
                    .With(latest.Resources.Take(6).Select(x => F($"Где: {Secrets.Short(Regex.Replace(x, @"^[a-z]+:_", ""), 300)}")).ToArray()));
            }
            if (!s.Defender.Available) NoAnswer(s, r);
            r.Summary = T("Защитник Windows не находил угроз");
        }

        private static bool IsMild(ThreatFact threat) => Regex.IsMatch(threat.Name ?? "", @"^(HackTool|PUA|PUADlManager|PUABundler|App|Program):", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Насколько тревожна одна находка Защитника в истории. Чем кончилось, он говорит не всегда.</summary>
        internal static Level LevelOf(ThreatFact threat) => threat.Active == true ? (IsMild(threat) ? Level.Warning : Level.Danger) : IsMild(threat) ? Level.Info : Level.Warning;

        private static Identity OfList(string subject, IEnumerable<string> items) => new Identity(subject, items.OrderBy(i => i, StringComparer.OrdinalIgnoreCase).ToArray());

        /// <summary>
        /// Защитник пишет место так: file:_C:\папка\файл, webfile:_C:\файл|адрес, containerfile:_C:\архив.
        /// Находку вне файла, например в реестре, сверить в следующий раз не с чем.
        /// </summary>
        private static Identity OfUnwanted(ThreatFact threat)
        {
            List<string> files = threat.Resources.Select(x => Regex.Match(x, @"^[a-z]+:_([a-z]:\\[^|>:]+?)(->|\||$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)).Select(m => m.Success ? m.Groups[1].Value : null)
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
            return files.Count == 0 || files.Contains(null) ? null : new Identity(threat.Name, files.ToArray()) { Files = files.ToArray(), WithoutOpening = true };
        }

        public static void Firewall(Snapshot s, CheckResult r)
        {
            if (s.Settings.FirewallStopped || s.Settings.FirewallOff.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = T("Брандмауэр Windows выключен"),
                    Why = T("Он закрывает компьютер от подключений снаружи. Иногда его заменяет другой антивирус"),
                    Advice = T("Включите: Безопасность Windows, Брандмауэр и безопасность сети"),
                }.With(s.Settings.FirewallStopped ? T("Служба брандмауэра Windows не работает") : F($"Где выключен: {string.Join(", ", s.Settings.FirewallOff)}")));
            r.Summary = T("Брандмауэр включён для всех сетей");
        }

        public static void Restrictions(Snapshot s, CheckResult r)
        {
            if (s.Settings.BlockedTools.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Danger, Title = T("Запрещены системные инструменты"), Why = T("Вирусы отключают их, чтобы их не нашли и не закрыли. На рабочем компьютере это мог сделать администратор"), Advice = T("Если компьютер личный, запустите автономную проверку Защитника Windows") }
                    .With(s.Settings.BlockedTools.Distinct().ToArray()));
            if (!s.Settings.UacEnabled || s.Settings.UacSilent)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Windows не спрашивает разрешения на изменения"), Why = T("Контроль учётных записей выключен: любая программа может получить полные права без вопроса"), Advice = T("Найдите в поиске Windows «Изменение параметров контроля учётных записей» и поднимите ползунок") });
            if (s.Settings.UpdatesDisabled)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Обновления Windows отключены"), Why = T("Служба обновлений выключена. Это делают вручную, но и майнеры тоже"), Advice = T("Без обновлений старые дыры остаются открытыми. Включите службу «Центр обновления Windows»") });
            if (s.Settings.UpdatesForbidden)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Обновления Windows отключены"), Why = T("Windows запрещено обновляться самой. Так настраивают вручную и на рабочих компьютерах, но так делают и майнеры"), Advice = T("Если компьютер личный, запустите автономную проверку Защитника Windows") }
                    .With(@"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU: NoAutoUpdate"));
            if (s.Settings.UpdatesPausedUntil > s.TakenAt)
                r.Findings.Add(new Finding
                {
                    // Сама Windows даёт остановить обновления недель на пять. Больше выходит только правкой реестра.
                    Level = s.Settings.UpdatesPausedUntil > s.TakenAt.AddDays(60) ? Level.Warning : Level.Info,
                    Title = F($"Обновления Windows остановлены до: {Words.Day(s.Settings.UpdatesPausedUntil.Value)}"),
                    Why = T("Пока они остановлены, старые дыры остаются открытыми"),
                    Advice = T("Если вы их не останавливали, возобновите: Параметры, Центр обновления Windows"),
                });
            if (s.Settings.Closed.Count > 0) r.Note(Collect.ClosedPlaces.Text(s.Settings.Closed));
            r.Summary = T("Запретов нет, Windows спрашивает разрешение, обновления не отключены");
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
                r.Findings.Add(new Finding { Level = Level.Danger, Title = T("Закрыт доступ к антивирусам или обновлениям"), Why = T("В файле hosts записано, что эти сайты открывать нельзя. Так делают вирусы"), Advice = T("Удалите эти строки из файла hosts и запустите полную проверку антивируса") }.With(blocked.Distinct().Take(15).ToArray()));
            if (redirected.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Danger, Title = T("Известные сайты ведут на чужой адрес"), Why = T("Вместо настоящего сайта может открываться подделка, которая крадёт пароли"), Advice = T("Не вводите пароли на этих сайтах, пока не удалите строки из файла hosts") }.With(redirected.Distinct().Take(15).ToArray()));
            if (s.Settings.HostsMoved != null)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Windows берёт адреса сайтов из другого файла hosts"), Why = T("Место этого файла сменили в реестре Windows. Так прячут подмену сайтов: в обычном файле hosts её не видно"), Advice = T("Если компьютер личный, запустите автономную проверку Защитника Windows"), FilePath = s.Settings.HostsMoved }.With(F($"Файл: {s.Settings.HostsMoved}")));
            r.Summary = s.Settings.Hosts.Count == 0 ? T("Подмены адресов сайтов нет") : F($"Своих записей в hosts: {s.Settings.Hosts.Count}, антивирусы и известные сайты не затронуты");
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
                    r.Findings.Add(new Finding { Level = Level.Info, Title = F($"Служебная запись программы Codex: {a.Name}"), Why = T("Помощник с ИИ Codex создаёт её, чтобы выполнять команды с урезанными правами. Прав администратора у неё нет"), Advice = T("Если вы не ставили Codex, отключите эту запись") });
                else if (secret)
                    r.Findings.Add(new Finding { Level = a.Admin ? Level.Danger : Level.Warning, Title = F($"Скрытая учётная запись: {a.Name}"), Why = a.Admin ? T("Её не видно на экране входа, но у неё полные права") : T("Её не видно на экране входа"), Advice = T("Если вы или ваша программа её не создавали, отключите запись и смените свой пароль") });
                else if (guest)
                    r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Включена гостевая запись"), Why = T("По ней можно зайти без пароля. По умолчанию она выключена"), Advice = T("Выключите запись «Гость»") });
                else if (builtInAdmin)
                    r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Включена встроенная запись администратора"), Why = T("По умолчанию она выключена. На неё не действуют запросы разрешений"), Advice = T("Если вы не включали её сами, выключите") });
            }
            r.Summary = enabled.Count == 0 ? T("Могут войти: нет локальных записей") : F($"Могут войти: {string.Join(", ", enabled.Select(a => a.Admin ? F($"{a.Name} (администратор)") : a.Name))}");
            if (enabled.Count(a => a.Admin) > 1 && r.Findings.All(f => f.Level < Level.Warning))
                r.Findings.Add(new Finding { Level = Level.Info, Title = F($"Администраторов несколько: {enabled.Count(a => a.Admin)}"), Why = T("У каждого из них полные права на компьютере"), Advice = T("Проверьте, всех ли вы знаете") }.With(enabled.Where(a => a.Admin).Select(a => a.Name).ToArray()));
        }

        private static readonly Regex OwnServer = new Regex(@"^(\w+=)?(\w+://)?([^/@\s]*@)?(127(\.\d{1,3}){3}|localhost|\[::1\])(:\d+)?(/|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Для каждого вида связи может быть свой сервер: http=127.0.0.1:8080;https=чужой:443. Своим прокси считается, только когда свои все.</summary>
        internal static bool IsOwnProxy(string proxy)
        {
            bool script = proxy.StartsWith(StoredText.Script, StringComparison.Ordinal);
            string text = script ? proxy.Substring(StoredText.Script.Length) : proxy.StartsWith(StoredText.Services, StringComparison.Ordinal) ? proxy.Substring(StoredText.Services.Length) : proxy;
            string[] servers = script ? new[] { text.Trim() } : text.Split(new[] { ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            return servers.Length > 0 && servers.All(OwnServer.IsMatch);
        }

        public static void Proxy(Snapshot s, CheckResult r)
        {
            foreach (string proxy in s.Settings.Proxies.Distinct())
            {
                bool services = proxy.StartsWith(StoredText.Services, StringComparison.Ordinal);
                bool local = IsOwnProxy(proxy);
                r.Findings.Add(new Finding
                {
                    Level = local ? Level.Info : Level.Warning,
                    Title = local ? T("Интернет идёт через программу на этом компьютере") : T("Интернет идёт через чужой сервер"),
                    Why = local ? T("Обычно это VPN или блокировщик рекламы") : T("Владелец сервера видит, какие сайты вы открываете"),
                    Identity = new Identity("прокси|" + proxy),
                    Advice = local ? T("Если у вас нет VPN, найдите, какая программа это включила")
                        : services ? T("Если вы не настраивали прокси, откройте командную строку от имени администратора и выполните: netsh winhttp reset proxy") : T("Если вы не настраивали прокси, выключите: Параметры, Сеть и Интернет, Прокси"),
                }.With(F($"Прокси: {StoredText.Shown(Secrets.Hide(proxy))}")));
            }
            if (s.Settings.ForcedExtensions.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Warning, Title = T("Расширения браузера установлены принудительно"), Why = T("Их нельзя удалить обычным способом. Так ставят расширения на работе, и так же делают рекламные вирусы"), Advice = T("Если компьютер личный, проверьте эти расширения в браузере"), Identity = OfList("расширения", s.Settings.ForcedExtensions.Distinct()) }.With(s.Settings.ForcedExtensions.Distinct().Take(10).Select(StoredText.Shown).ToArray()));
            if (s.Settings.Closed.Count > 0) r.Note(Collect.ClosedPlaces.Text(s.Settings.Closed));
            r.Summary = T("Прокси нет, списки принудительных расширений пусты. Проверены Chrome, Edge, Яндекс Браузер и Brave");
        }
    }
}
