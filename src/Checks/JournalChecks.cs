using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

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
                    Title = T("Журналы Windows очищали"),
                    Why = T("Так заметают следы. Но их чистят и программы для очистки компьютера"),
                    Advice = T("Если вы не запускали чистильщик в это время, отнеситесь к этому серьёзно"),
                }.With(cleared.Take(12).Select(j => Words.Date(j.When) + ", " + (j.Text ?? T("журнал не указан")) + (j.User == null ? "" : ", " + j.User)).ToArray()));
            r.Summary = T("Журналы никто не очищал") + ". " + Judgement.Since(s, r, "systemlog", "security");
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
                    Title = F($"Появилась подозрительная служба: {j.Text}"),
                    // Если команда не дала причины и это не удалённое управление, сюда попадает только служба из необычного места.
                    Why = why ?? (remote ? T("Это программа для удалённого управления") : T("Файл службы лежит в необычном для программ месте")),
                    Advice = T("Если вы ничего не устанавливали в это время, запустите полную проверку антивируса"),
                    FilePath = j.File?.Path,
                }.With(F($"Когда: {Words.Date(j.When)}"), F($"Команда: {Judgement.Short(j.Command, 300)}"), Judgement.SignatureText(j.File)));
            }
            string since = Judgement.Since(s, r, "systemlog");
            if (ordinary.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = F($"Установлено служб и драйверов: {ordinary.Count}") + ". " + since, Why = T("Их добавляют обычные установщики программ и игр"), Advice = T("Сверьте даты с тем, что вы ставили") }
                    .With(ordinary.Take(20).Select(j => Words.Date(j.When) + ", " + j.Text).ToArray()));
            Judgement.NoteUnverified(r, added.Select(j => j.File));
            r.Summary = T("Новых служб не появлялось") + ". " + since;
        }

        public static void AccountChanges(Snapshot s, CheckResult r)
        {
            foreach (JournalFact j in s.Journal.Where(j => j.Kind == JournalKind.AccountCreated || j.Kind == JournalKind.AdminAdded).OrderByDescending(j => j.When).Take(10))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = j.Kind == JournalKind.AccountCreated ? F($"Создана учётная запись: {j.User}") : T("Кому-то выдали права администратора"),
                    Why = T("Чужую запись создают, чтобы вернуться на компьютер позже"),
                    Advice = T("Если это сделали не вы, отключите запись и смените свой пароль"),
                }.With(F($"Когда: {Words.Date(j.When)}"), F($"Кто сделал: {j.Text}"), j.Kind == JournalKind.AdminAdded ? F($"Кому: {j.User}") : null));
            r.Summary = T("Новых учётных записей и администраторов не появлялось") + ". " + Judgement.Since(s, r, "security");
        }

        public static void Devices(Snapshot s, CheckResult r)
        {
            // Если программу закрыли аварийно, отметка «используется» остаётся в Windows навсегда.
            List<DeviceUseFact> now = s.DeviceUse.Where(d => d.InUse && IsRunning(s, d)).ToList();
            foreach (DeviceUseFact use in now)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = use.Camera ? T("Камера используется прямо сейчас") : T("Микрофон используется прямо сейчас"),
                    Why = use.Camera ? T("Её включила программа, указанная ниже") : T("Его включила программа, указанная ниже"),
                    Advice = T("Если вы не в звонке и ничего не записываете, закройте эту программу"),
                }.With(F($"Программа: {use.App}"), F($"С какого времени: {Words.Date(use.LastStart)}")));

            List<DeviceUseFact> past = s.DeviceUse.Except(now).OrderByDescending(d => d.LastStart).Take(12).ToList();
            if (past.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = T("Кто последним включал камеру и микрофон"), Why = T("Список ведёт сама Windows"), Advice = T("Незнакомая программа в списке: повод проверить её на VirusTotal") }
                    .With(past.Select(d => d.Camera ? F($"{Words.Date(d.LastStart)}, камера: {d.App}") : F($"{Words.Date(d.LastStart)}, микрофон: {d.App}")).ToArray()));
            r.Summary = T("Камеру и микрофон никто не включал");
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
            List<JournalFact> power = s.Journal.Where(j => (j.Kind == JournalKind.PowerOn || j.Kind == JournalKind.Wake) && j.When > s.TakenAt.AddDays(-7)).OrderByDescending(j => j.When).ToList();
            if (power.Count > 0)
                r.Findings.Add(new Finding { Level = Level.Info, Title = T("Когда компьютер включался за неделю"), Why = T("Помогает понять, работал ли он без вас"), Advice = T("Сравните с тем, когда вы сами были за компьютером") }
                    .With(power.Take(25).Select(PowerLine).ToArray()));
            r.Summary = T("За неделю компьютер не включали и не будили");
        }

        private static string PowerLine(JournalFact j)
        {
            if (j.Kind == JournalKind.PowerOn) return F($"{Words.Date(j.When)}, включён");
            return string.IsNullOrWhiteSpace(j.Text) ? F($"{Words.Date(j.When)}, вышел из сна") : F($"{Words.Date(j.When)}, вышел из сна: {Judgement.Short(j.Text, 80)}");
        }
    }
}
