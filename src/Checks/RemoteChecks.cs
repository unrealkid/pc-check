using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    internal static class RemoteChecks
    {
        private static string CutOff => T("Если это не вы и не человек, которому вы разрешили доступ, отключите интернет и смените пароли с другого устройства");

        public static void Sessions(Snapshot s, CheckResult r)
        {
            foreach (SessionFact session in s.Sessions.Where(x => x.Remote))
                r.Findings.Add(new Finding
                {
                    Level = session.Active ? Level.Danger : Level.Warning,
                    Title = session.Active ? T("Прямо сейчас к компьютеру подключены удалённо") : T("Удалённый сеанс отключён, но не завершён"),
                    Why = F($"Открыт сеанс удалённого рабочего стола Windows под именем {session.User}"),
                    Advice = CutOff,
                }.With(session.ClientName == null ? T("Компьютер: неизвестен") : F($"Компьютер: {session.ClientName}"), session.ClientAddress == null ? null : F($"Адрес: {session.ClientAddress}")));

            List<string> local = s.Sessions.Where(x => !x.Remote).Select(x => x.User).Distinct().ToList();
            r.Summary = local.Count == 0 ? T("Удалённых сеансов Windows нет, за компьютером: никого") : F($"Удалённых сеансов Windows нет, за компьютером: {string.Join(", ", local)}");
        }

        public static void Tools(Snapshot s, CheckResult r)
        {
            // Чего не прочитали, про то нельзя сказать «не запущена».
            bool complete = !new[] { "processes", "services", "run", "tasks" }.Any(s.Failed.ContainsKey);
            foreach (KnownTool tool in Catalog.RemoteTools)
            {
                List<ProcessFact> running = s.Processes.Where(p => Judgement.Matches(tool, p.Name, p.File?.OriginalName, p.File?.Description)).ToList();
                List<AutostartFact> listed = s.Services.Concat(s.RunEntries).Concat(s.Tasks)
                    .Where(a => Judgement.Matches(tool, a.Name, a.Location, Judgement.FileName(a.File?.Path), a.File?.OriginalName)).ToList();
                List<AutostartFact> automatic = listed.Where(a => !a.Disabled).ToList();
                InstalledProgram installed = s.Installed.FirstOrDefault(i => Judgement.Matches(tool, i.Name));
                if (running.Count == 0 && listed.Count == 0 && installed == null) continue;

                bool live = running.Count > 0 || automatic.Count > 0;
                string path = running.Select(p => p.Path).Concat(listed.Select(a => a.File?.Path)).FirstOrDefault(p => p != null);
                var finding = new Finding
                {
                    Level = !live ? Level.Info : tool.OftenAbused || Judgement.ZoneOf(path) == Zone.Unusual ? Level.Danger : Level.Warning,
                    Title = running.Count > 0 ? F($"{tool.Title}: работает сейчас") : live ? F($"{tool.Title}: запускается вместе с Windows") : complete ? F($"{tool.Title}: установлена, но не запущена") : tool.Title,
                    Why = tool.Note ?? (tool.OftenAbused
                        ? T("Через неё можно видеть экран и управлять мышью. Такие программы часто ставят скрытно")
                        : T("Через неё можно видеть экран и управлять мышью")),
                    Advice = T("Если вы её не ставили и никого не просили подключиться, удалите её и смените пароли с другого устройства"),
                    FilePath = path,
                };
                DateTime? started = running.Select(p => p.Started).FirstOrDefault(t => t != null);
                finding.With(
                    path == null ? null : F($"Файл: {path}"),
                    running.Count == 0 ? null : started == null ? T("Запущена: время неизвестно") : F($"Запущена: {Words.Date(started.Value)}"),
                    automatic.Count == 0 ? null : F($"Автозапуск: {string.Join(", ", automatic.Select(a => StoredText.Shown(a.Name)).Distinct().Take(3))}"),
                    installed?.InstallDate == null ? null : F($"Установлена: {InstallDate(installed.InstallDate)}"));
                r.Findings.Add(finding);
            }
            r.Summary = F($"Известных программ удалённого доступа нет. Проверено по списку: {Catalog.RemoteTools.Length}");
        }

        private static string InstallDate(string value) =>
            DateTime.TryParseExact(value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date) ? Words.Day(date) : value;

        public static void RemoteDesktop(Snapshot s, CheckResult r)
        {
            RemoteDesktopFact rdp = s.RemoteDesktop;
            const string policy = @"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
            if (rdp.ShadowMode == 2 || rdp.ShadowMode == 4)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = T("За экраном разрешено следить без спроса"),
                    Why = rdp.ShadowMode == 2 ? T("Включено скрытое подключение к вашему сеансу с управлением мышью") : T("Включён скрытый просмотр вашего экрана"),
                    Advice = T("На домашнем компьютере такой настройки быть не должно. На рабочем спросите системного администратора"),
                }.With(F($"Параметр Shadow в {policy}")));

            if (rdp.Enabled)
                r.Findings.Add(new Finding
                {
                    Level = rdp.PasswordlessAllowed ? Level.Danger : Level.Warning,
                    Title = T("Удалённый рабочий стол Windows включён"),
                    Why = rdp.PasswordlessAllowed ? T("К компьютеру можно подключиться по сети даже без пароля") : T("Тот, кто знает пароль, может подключиться к компьютеру по сети. По умолчанию это выключено"),
                    Advice = T("Если вы этим не пользуетесь, выключите: Параметры, Система, Удалённый рабочий стол"),
                }.With(F($"Порт: {rdp.Port}")));

            r.Summary = T("Удалённый рабочий стол Windows выключен");
        }

        public static void Ports(Snapshot s, CheckResult r)
        {
            Dictionary<int, string> known = Catalog.RemotePorts;
            foreach (var group in s.Connections.Where(c => c.Listening && known.ContainsKey(c.LocalPort) && !IsLoopback(c.LocalAddress)).GroupBy(c => new { c.LocalPort, c.ProcessId }))
            {
                ConnectionFact port = group.First();
                ProcessFact owner = s.Processes.FirstOrDefault(p => p.Id == port.ProcessId);
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = F($"Компьютер ждёт подключений по {known[port.LocalPort]}"),
                    Why = F($"Через {known[port.LocalPort]} можно зайти на компьютер с другого устройства и выполнять команды"),
                    Advice = T("Если вы это не настраивали, отключите соответствующую службу"),
                    FilePath = owner?.Path,
                }.With(F($"Порт: {port.LocalPort}"), port.ProcessId == Judgement.Kernel ? T("Программа: системная") : owner == null ? T("Программа: неизвестна") : F($"Программа: {owner.Path ?? owner.Name}")));
            }
            r.Summary = T("SSH, Telnet, VNC, Radmin и WinRM не принимают подключений из сети");
        }

        private static bool IsLoopback(string address) => address == "::1" || address.StartsWith("127.", StringComparison.Ordinal);

        public static void History(Snapshot s, CheckResult r)
        {
            List<Logon> desktop = Logon.Desktop(s, out List<JournalFact> network);
            foreach (var same in desktop.GroupBy(l => l.Address)) AddDesktop(s, same.ToList(), r);
            foreach (var same in network.GroupBy(j => j.Address))
            {
                string address = same.First().Address;
                bool outside = Judgement.IsOutside(s, address), unsure = outside && Judgement.MayBeHome(address);
                r.Findings.Add(new Finding
                {
                    Level = !outside ? Level.Info : unsure ? Level.Warning : Level.Danger,
                    Title = outside ? T("Вход по сети из интернета") : T("Вход по сети из домашней сети"),
                    Why = !outside ? T("Обычно так открывают общие папки с другого устройства в той же сети")
                        : T("Кто-то вошёл с этого адреса с верным паролем. Через такой вход открывают общие папки и запускают программы на расстоянии") + Unsure(unsure),
                    Advice = outside ? CutOff : T("Проверьте, знакомо ли вам устройство с этим адресом"),
                }.With(Visits(address, same.Select(j => j.User), same.Count(), same.Max(j => j.When))));
            }

            List<JournalFact> failed = s.Journal.Where(j => j.Kind == JournalKind.FailedLogon).ToList();
            bool stranger = failed.Any(j => Judgement.IsOutside(s, j.Address));
            if (failed.Count >= 20)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = stranger ? T("Кто-то подбирает пароль по сети") : F($"Неудачные попытки войти по сети: {failed.Count}"),
                    Why = stranger ? F($"За 30 дней неудачных попыток входа: {failed.Count}")
                        : T("Все они из вашей сети. Чаще всего это своё устройство, которое помнит старый пароль, но подбор пароля выглядит так же"),
                    Advice = stranger ? T("Выключите удалённый рабочий стол, если он не нужен, и поставьте длинный пароль") : T("Проверьте, знакомо ли вам устройство с этим адресом"),
                }.With(F($"Адреса: {string.Join(", ", failed.GroupBy(j => j.Address).OrderByDescending(g => g.Count()).Take(5).Select(g => g.First().Address))}"), F($"Последняя попытка: {Words.Date(failed.Max(j => j.When))}")));

            foreach (RemoteToolLog log in s.RemoteToolLogs.Where(l => l.Refused.Count > 0))
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Через {log.Tool} пытались подключиться, но доступ не получили"),
                    Why = T("Программа сама ведёт журнал подключений. Ниже его последние строки: время и номер того, кто подключался"),
                    Advice = T("Сверьте даты с теми днями, когда вы сами просили помощи"),
                    FilePath = log.Path,
                }.With(log.Refused.Select(l => Judgement.Short(l, 200)).ToArray()));

            foreach (RemoteToolLog log in s.RemoteToolLogs.Where(l => l.LastLines.Count > 0))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = F($"Через {log.Tool} подключались к этому компьютеру"),
                    Why = T("Программа сама ведёт журнал подключений. Ниже его последние строки: время и номер того, кто подключался"),
                    Advice = T("Сверьте даты с теми днями, когда вы сами просили помощи"),
                    FilePath = log.Path,
                }.With(log.LastLines.Select(l => Judgement.Short(l, 200)).ToArray()));

            r.Summary = T("Никто не заходил на компьютер по сети") + ". " + Judgement.Since(s, r, "rdplog", "security");
        }

        private static void AddDesktop(Snapshot s, List<Logon> all, CheckResult r)
        {
            string address = all[0].Address, entrance = T("удалённый рабочий стол");
            bool outside = Judgement.IsOutside(s, address), unsure = outside && Judgement.MayBeHome(address), entered = all.Any(l => l.Entered);
            List<Logon> logons = all.Where(l => l.Entered == entered).ToList();
            r.Findings.Add(new Finding
            {
                Level = outside && entered && !unsure ? Level.Danger : Level.Warning,
                Title = entered
                    ? (outside ? T("На компьютер заходили через удалённый рабочий стол из интернета") : T("На компьютер заходили через удалённый рабочий стол из домашней сети"))
                    : (outside ? F($"К компьютеру подключались из интернета через {entrance}") : F($"К компьютеру подключались из вашей сети через {entrance}")),
                Why = (entered ? T("Во время такого сеанса другой человек видит экран и управляет компьютером")
                    : T("Через этот вход управляют компьютером или выполняют на нём команды. Даже неудачная попытка выглядит так же")) + Unsure(unsure),
                Advice = outside ? CutOff : T("Проверьте, знакомо ли вам устройство с этим адресом"),
            }.With(Visits(address, logons.SelectMany(l => l.Users), logons.Count, logons.Max(l => l.When))));
        }

        private static string Unsure(bool unsure) => unsure ? ". " + T("Но по такому адресу (IPv6) не всегда видно, чужой он или ваш: у домашних устройств адреса того же вида, и провайдер их меняет") : "";

        private static string[] Visits(string address, IEnumerable<string> users, int count, DateTime last)
        {
            string names = string.Join(", ", users.Where(u => !string.IsNullOrEmpty(u)).Distinct().Take(4));
            return new[] { F($"Адрес: {address}"), F($"Пользователь: {names}"), F($"Сколько раз за 30 дней: {count}"), F($"Последний раз: {Words.Date(last)}") };
        }

        public static void InputTools(Snapshot s, CheckResult r)
        {
            foreach (KnownTool tool in Catalog.InputTools)
            {
                ProcessFact process = s.Processes.FirstOrDefault(p => Judgement.Matches(tool, p.Name, p.File?.OriginalName));
                if (process == null) continue;
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"{tool.Title} может двигать мышь за вас"),
                    Why = tool.Note,
                    Advice = T("Вспомните, работала ли эта программа, когда вам показалось, что компьютером управляют"),
                    FilePath = process.Path,
                }.With(process.Started == null ? null : F($"Запущена: {Words.Date(process.Started.Value)}"), process.Path == null ? null : F($"Файл: {process.Path}")));
            }
            r.Summary = T("Программ, которые сами двигают мышь, не запущено");
        }
    }
}
