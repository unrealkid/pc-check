using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    internal static class RemoteChecks
    {
        private const string CutOff = "Если это не вы и не человек, которому вы разрешили доступ, отключите интернет и смените пароли с другого устройства";

        public static void Sessions(Snapshot s, CheckResult r)
        {
            foreach (SessionFact session in s.Sessions.Where(x => x.Remote))
                r.Findings.Add(new Finding
                {
                    Level = session.Active ? Level.Danger : Level.Warning,
                    Title = session.Active ? "Прямо сейчас к компьютеру подключены удалённо" : "Удалённый сеанс отключён, но не завершён",
                    Why = "Открыт сеанс удалённого рабочего стола Windows под именем " + session.User,
                    Advice = CutOff,
                }.With("Компьютер: " + (session.ClientName ?? "неизвестен"), session.ClientAddress == null ? null : "Адрес: " + session.ClientAddress));

            r.Summary = "Удалённых сеансов Windows нет, за компьютером: " + string.Join(", ", s.Sessions.Where(x => !x.Remote).Select(x => x.User).Distinct().DefaultIfEmpty("никого"));
        }

        public static void Tools(Snapshot s, CheckResult r)
        {
            foreach (KnownTool tool in Catalog.RemoteTools)
            {
                List<ProcessFact> running = s.Processes.Where(p => Judgement.Matches(tool, p.Name, p.File?.OriginalName, p.File?.Description)).ToList();
                List<AutostartFact> automatic = s.Services.Concat(s.RunEntries).Concat(s.Tasks)
                    .Where(a => Judgement.Matches(tool, a.Name, a.Location, Judgement.FileName(a.File?.Path), a.File?.OriginalName)).ToList();
                InstalledProgram installed = s.Installed.FirstOrDefault(i => Judgement.Matches(tool, i.Name));
                if (running.Count == 0 && automatic.Count == 0 && installed == null) continue;

                bool live = running.Count > 0 || automatic.Count > 0;
                string path = running.Select(p => p.Path).Concat(automatic.Select(a => a.File?.Path)).FirstOrDefault(p => p != null);
                var finding = new Finding
                {
                    Level = !live ? Level.Info : tool.OftenAbused || Judgement.ZoneOf(path) == Zone.Unusual ? Level.Danger : Level.Warning,
                    Title = tool.Name + (running.Count > 0 ? ": работает сейчас" : live ? ": запускается вместе с Windows" : ": установлена, но не запущена"),
                    Why = tool.Note ?? (tool.OftenAbused
                        ? "Через неё можно видеть экран и управлять мышью. Такие программы часто ставят скрытно"
                        : "Через неё можно видеть экран и управлять мышью"),
                    Advice = "Если вы её не ставили и никого не просили подключиться, удалите её и смените пароли с другого устройства",
                    FilePath = path,
                };
                finding.With(
                    path == null ? null : "Файл: " + path,
                    running.Count == 0 ? null : "Запущена: " + running.Where(p => p.Started != null).Select(p => Words.Date(p.Started.Value)).DefaultIfEmpty("время неизвестно").First(),
                    automatic.Count == 0 ? null : "Автозапуск: " + string.Join(", ", automatic.Select(a => a.Name).Distinct().Take(3)),
                    installed?.InstallDate == null ? null : "Установлена: " + InstallDate(installed.InstallDate));
                r.Findings.Add(finding);
            }
            r.Summary = "Ни одной из " + Catalog.RemoteTools.Length + " известных программ удалённого доступа нет";
        }

        private static string InstallDate(string value) =>
            DateTime.TryParseExact(value, "yyyyMMdd", null, System.Globalization.DateTimeStyles.None, out DateTime date) ? date.ToString("dd.MM.yyyy") : value;

        public static void RemoteDesktop(Snapshot s, CheckResult r)
        {
            RemoteDesktopFact rdp = s.RemoteDesktop;
            if (rdp.ShadowMode == 2 || rdp.ShadowMode == 4)
                r.Findings.Add(new Finding
                {
                    Level = Level.Danger,
                    Title = "За экраном разрешено следить без спроса",
                    Why = rdp.ShadowMode == 2 ? "Включено скрытое подключение к вашему сеансу с управлением мышью" : "Включён скрытый просмотр вашего экрана",
                    Advice = "На домашнем компьютере такой настройки быть не должно. На рабочем спросите системного администратора",
                }.With(@"Параметр Shadow в HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"));

            if (rdp.Enabled)
                r.Findings.Add(new Finding
                {
                    Level = rdp.PasswordlessAllowed ? Level.Danger : Level.Warning,
                    Title = "Удалённый рабочий стол Windows включён",
                    Why = rdp.PasswordlessAllowed ? "К компьютеру можно подключиться по сети даже без пароля" : "Тот, кто знает пароль, может подключиться к компьютеру по сети. По умолчанию это выключено",
                    Advice = "Если вы этим не пользуетесь, выключите: Параметры, Система, Удалённый рабочий стол",
                }.With("Порт: " + rdp.Port));

            r.Summary = "Удалённый рабочий стол Windows выключен";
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
                    Title = "Компьютер ждёт подключений по " + known[port.LocalPort],
                    Why = "Через " + known[port.LocalPort] + " можно зайти на компьютер с другого устройства и выполнять команды",
                    Advice = "Если вы это не настраивали, отключите соответствующую службу",
                    FilePath = owner?.Path,
                }.With("Порт: " + port.LocalPort, "Программа: " + (owner == null ? "системная" : owner.Path ?? owner.Name)));
            }
            r.Summary = "SSH, Telnet, VNC, Radmin и WinRM не принимают подключений из сети";
        }

        private static bool IsLoopback(string address) => address == "::1" || address.StartsWith("127.", StringComparison.Ordinal);

        public static void History(Snapshot s, CheckResult r)
        {
            foreach (var group in s.Journal.Where(j => j.Kind == JournalKind.RemoteDesktopLogon || j.Kind == JournalKind.NetworkLogon).GroupBy(j => new { j.Address, Desktop = j.Kind == JournalKind.RemoteDesktopLogon || j.Text == "10" }))
            {
                bool outside = Judgement.IsPublic(group.First().Address);
                bool desktop = group.First().Kind == JournalKind.RemoteDesktopLogon || group.First().Text == "10";
                r.Findings.Add(new Finding
                {
                    Level = outside ? Level.Danger : desktop ? Level.Warning : Level.Info,
                    Title = (desktop ? "На компьютер заходили через удалённый рабочий стол" : "Вход по сети") + (outside ? " из интернета" : " из домашней сети"),
                    Why = desktop ? "Во время такого сеанса другой человек видит экран и управляет компьютером" : "Обычно так открывают общие папки с другого устройства в той же сети",
                    Advice = outside ? CutOff : "Проверьте, знакомо ли вам устройство с этим адресом",
                }.With("Адрес: " + group.First().Address,
                    "Пользователь: " + string.Join(", ", group.Select(j => j.User).Where(u => u != null).Distinct().Take(4)),
                    "Сколько раз за 30 дней: " + group.Count(),
                    "Последний раз: " + Words.Date(group.Max(j => j.When))));
            }

            List<JournalFact> failed = s.Journal.Where(j => j.Kind == JournalKind.FailedLogon).ToList();
            if (failed.Count >= 20)
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Кто-то подбирает пароль по сети",
                    Why = "За 30 дней неудачных попыток входа: " + failed.Count,
                    Advice = "Выключите удалённый рабочий стол, если он не нужен, и поставьте длинный пароль",
                }.With("Адреса: " + string.Join(", ", failed.GroupBy(j => j.Address).OrderByDescending(g => g.Count()).Take(5).Select(g => g.First().Address)), "Последняя попытка: " + Words.Date(failed.Max(j => j.When))));

            foreach (RemoteToolLog log in s.RemoteToolLogs.Where(l => l.LastLines.Count > 0))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = "Через " + log.Tool + " подключались к этому компьютеру",
                    Why = "Программа сама ведёт журнал подключений. Ниже его последние строки: время и номер того, кто подключался",
                    Advice = "Сверьте даты с теми днями, когда вы сами просили помощи",
                    FilePath = log.Path,
                }.With(log.LastLines.Select(l => Judgement.Short(l, 200)).ToArray()));

            r.Summary = Judgement.Since(s, r, "rdplog", "security") + " никто не заходил на компьютер по сети";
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
                    Title = tool.Name + " может двигать мышь за вас",
                    Why = tool.Note,
                    Advice = "Вспомните, работала ли эта программа, когда вам показалось, что компьютером управляют",
                    FilePath = process.Path,
                }.With(process.Started == null ? null : "Запущена: " + Words.Date(process.Started.Value), process.Path == null ? null : "Файл: " + process.Path));
            }
            r.Summary = "Программ, которые сами двигают мышь, не запущено";
        }
    }
}
