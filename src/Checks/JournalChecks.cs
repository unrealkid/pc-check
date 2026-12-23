using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    internal static class JournalChecks
    {
        public static void Cleared(Snapshot s, CheckResult r)
        {
            List<JournalFact> cleared = s.Journal.Where(j => j.Kind == JournalKind.LogCleared).OrderByDescending(j => j.When).ToList();
            if (cleared.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = cleared.Any(j => j.Text == "Security" || j.Text == "System") ? Level.Danger : Level.Warning,
                    Title = "Журналы Windows очищали",
                    Why = "Так заметают следы. Но их чистят и программы для очистки компьютера",
                    Advice = "Если вы не запускали чистильщик в это время, отнеситесь к этому серьёзно",
                }.With(cleared.Take(12).Select(j => Words.Date(j.When) + ", " + (j.Text ?? "журнал не указан") + (j.User == null ? "" : ", " + j.User)).ToArray()));
            r.Summary = Judgement.Since(s, r, "systemlog", "security") + " журналы никто не очищал";
        }

        public static void NewServices(Snapshot s, CheckResult r)
        {
            List<JournalFact> added = s.Journal.Where(j => j.Kind == JournalKind.ServiceInstalled).OrderByDescending(j => j.When).ToList();
            var ordinary = new List<JournalFact>();
            foreach (var group in added.GroupBy(j => j.Text ?? j.Command))
            {
                JournalFact j = group.First();
                Level command = Judgement.Command(j.File?.Path, j.Command, out string why, out _);
                bool remote = Catalog.RemoteTools.Any(t => t.OftenAbused && Judgement.Matches(t, j.Text, Judgement.FileName(j.File?.Path)));
                bool unusual = Judgement.ZoneOf(j.File?.Path ?? j.Command) == Zone.Unusual && (j.File == null || !j.File.Trusted);
                if (command == Level.Ok && !remote && !unusual) { ordinary.Add(j); continue; }
                r.Findings.Add(new Finding
                {
                    Level = command == Level.Danger || remote ? Level.Danger : Level.Warning,
                    Title = "Появилась подозрительная служба: " + j.Text,
                    Why = why ?? (remote ? "Это программа для удалённого управления" : "Файл службы " + Judgement.ZoneText(j.File?.Path ?? j.Command)),
                    Advice = "Если вы ничего не устанавливали в это время, запустите полную проверку антивируса",
                    FilePath = j.File?.Path,
                }.With("Когда: " + Words.Date(j.When), "Команда: " + Judgement.Short(j.Command, 300), Judgement.SignatureText(j.File)));
            }
            string since = Judgement.Since(s, r, "systemlog");
            if (ordinary.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = since + " установлено служб и драйверов: " + ordinary.Count,Why = "Их добавляют обычные установщики программ и игр", Advice = "Сверьте даты с тем, что вы ставили" }
                    .With(ordinary.Take(20).Select(j => Words.Date(j.When) + ", " + j.Text).ToArray()));
            Judgement.NoteUnverified(r, added.Select(j => j.File));
            r.Summary = since + " новых служб не появлялось";
        }

        public static void AccountChanges(Snapshot s, CheckResult r)
        {
            foreach (JournalFact j in s.Journal.Where(j => j.Kind == JournalKind.AccountCreated || j.Kind == JournalKind.AdminAdded).OrderByDescending(j => j.When).Take(10))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = j.Kind == JournalKind.AccountCreated ? "Создана учётная запись: " + j.User : "Кому-то выдали права администратора",
                    Why = "Чужую запись создают, чтобы вернуться на компьютер позже",
                    Advice = "Если это сделали не вы, отключите запись и смените свой пароль",
                }.With("Когда: " + Words.Date(j.When), "Кто сделал: " + j.Text, j.Kind == JournalKind.AdminAdded ? "Кому: " + j.User : null));
            r.Summary = Judgement.Since(s, r, "security") + " новых учётных записей и администраторов не появлялось";
        }

        public static void Devices(Snapshot s, CheckResult r)
        {
            // Если программу закрыли аварийно, отметка «используется» остаётся в Windows навсегда.
            List<DeviceUseFact> now = s.DeviceUse.Where(d => d.InUse && IsRunning(s, d)).ToList();
            foreach (DeviceUseFact use in now)
                r.Findings.Add(new Finding { Level = Level.Info, Title = use.Device + " используется прямо сейчас", Why = "Её включила программа, указанная ниже", Advice = "Если вы не в звонке и ничего не записываете, закройте эту программу" }
                    .With("Программа: " + use.App, "С какого времени: " + Words.Date(use.LastStart)));

            List<DeviceUseFact> past = s.DeviceUse.Except(now).OrderByDescending(d => d.LastStart).Take(12).ToList();
            if (past.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = "Кто последним включал камеру и микрофон", Why = "Список ведёт сама Windows", Advice = "Незнакомая программа в списке: повод проверить её на VirusTotal" }
                    .With(past.Select(d => Words.Date(d.LastStart) + ", " + d.Device.ToLowerInvariant() + ": " + d.App).ToArray()));
            r.Summary = "Камеру и микрофон никто не включал";
        }

        private static bool IsRunning(Snapshot s, DeviceUseFact use)
        {
            // У программ из пакетов Windows хранит не путь, а имя пакета вида «Имя_код».
            string[] package = use.App.Contains("\\") ? null : use.App.Split('_');
            return s.Processes.Any(p => p.Path != null && (p.Started == null || p.Started <= use.LastStart) && (package == null
                ? p.Path.Equals(use.App, StringComparison.OrdinalIgnoreCase)
                : p.Path.IndexOf("\\" + package[0] + "_", StringComparison.OrdinalIgnoreCase) >= 0 && p.Path.IndexOf("_" + package.Last() + "\\", StringComparison.OrdinalIgnoreCase) >= 0));
        }

        public static void Power(Snapshot s, CheckResult r)
        {
            List<JournalFact> power = s.Journal.Where(j => j.Kind == JournalKind.PowerOn || j.Kind == JournalKind.Wake).OrderByDescending(j => j.When).ToList();
            if (power.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = "Когда компьютер включался за неделю", Why = "Помогает понять, работал ли он без вас", Advice = "Сравните с тем, когда вы сами были за компьютером" }
                    .With(power.Take(25).Select(j => Words.Date(j.When) + (j.Kind == JournalKind.PowerOn ? ", включён" : ", вышел из сна" + (string.IsNullOrWhiteSpace(j.Text) ? "" : ": " + Judgement.Short(j.Text, 80)))).ToArray()));
            r.Summary = "За неделю компьютер не включали и не будили";
        }
    }
}
