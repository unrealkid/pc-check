using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>История компьютера: журналы Windows, следы запусков и записи наблюдения, сложенные по времени.</summary>
    public static class Timeline
    {
        public const int Days = 30;

        /// <summary>Чужая попытка войти приходит десятками в минуту, поэтому за день они складываются в одну строку.</summary>
        private const int ManyFailures = 10;

        /// <summary>От новых событий к старым.</summary>
        public static List<PastEvent> Build(Snapshot s)
        {
            var events = new List<PastEvent>();
            events.AddRange(Journal(s));
            events.AddRange(Logons(s));
            events.AddRange(Threats(s));
            events.AddRange(Devices(s));
            events.AddRange(s.Watch.Days.SelectMany(d => Watched(d, s)));
            events.AddRange(Launches(s));

            List<Absence> absences = s.Watch.Days.SelectMany(d => d.Absences).ToList();
            foreach (PastEvent e in events) e.WithoutOwner = absences.Any(a => a.From <= e.When && e.When < a.To);
            events.AddRange(absences.Select(Away));

            DateTime from = s.TakenAt.AddDays(-Days);
            return events.Where(e => e.When > from && e.When <= s.TakenAt.AddMinutes(1)).OrderByDescending(e => e.When).ThenByDescending(e => e.Level).ToList();
        }

        private static IEnumerable<PastEvent> Journal(Snapshot s)
        {
            foreach (JournalFact j in s.Journal)
                switch (j.Kind)
                {
                    case JournalKind.PowerOn:
                        yield return new PastEvent { When = j.When, Title = T("Компьютер включился") };
                        break;
                    case JournalKind.PowerOff:
                        yield return new PastEvent { When = j.When, Title = T("Компьютер выключился") };
                        break;
                    case JournalKind.Sleep:
                        yield return new PastEvent { When = j.When, Title = T("Компьютер уснул") };
                        break;
                    case JournalKind.Wake:
                        yield return new PastEvent { When = j.When, Title = T("Компьютер проснулся"), Detail = string.IsNullOrWhiteSpace(j.Text) ? null : F($"Что разбудило: {Judgement.Short(j.Text, 80)}") };
                        break;
                    case JournalKind.Crash:
                        yield return new PastEvent { When = j.When, Title = T("В прошлый раз компьютер выключился аварийно"), Detail = T("Пропало питание, система зависла или её выключили кнопкой") };
                        break;
                    case JournalKind.LocalLogon:
                        yield return new PastEvent { When = j.When, Title = F($"Вход в Windows: {j.User}") };
                        break;
                    case JournalKind.ProtectionOff:
                        yield return new PastEvent { When = j.When, Level = Level.Warning, Title = T("Защита Windows в реальном времени выключилась") };
                        break;
                    case JournalKind.ProtectionOn:
                        yield return new PastEvent { When = j.When, Title = T("Защита Windows в реальном времени включилась") };
                        break;
                    case JournalKind.ExclusionAdded:
                        yield return new PastEvent { When = j.When, Level = ProtectionChecks.IsRiskyExclusion(j.Text) ? Level.Danger : Level.Warning, Title = F($"Антивирусу запретили проверять: {j.Text}") };
                        break;
                    case JournalKind.LogCleared:
                        bool main = j.Text == "Security" || j.Text == "System";
                        yield return new PastEvent { When = j.When, Level = main ? Level.Danger : Level.Warning, Title = F($"Очистили журнал Windows: {j.Text}"), Detail = j.User == null ? null : F($"Кто: {j.User}") };
                        break;
                    case JournalKind.ServiceInstalled:
                        yield return Service(j);
                        break;
                    case JournalKind.AccountCreated:
                        yield return new PastEvent { When = j.When, Level = Level.Warning, Title = F($"Создана учётная запись: {j.User}"), Detail = j.Text == null ? null : F($"Кто: {j.Text}") };
                        break;
                    case JournalKind.AdminAdded:
                        yield return new PastEvent { When = j.When, Level = Level.Warning, Title = F($"Выданы права администратора: {j.User}"), Detail = j.Text == null ? null : F($"Кто: {j.Text}") };
                        break;
                }
        }

        private static PastEvent Service(JournalFact j)
        {
            Level command = Judgement.Command(j.File?.Path, j.Command, out string why, out _);
            bool remote = Catalog.RemoteTools.Any(t => t.OftenAbused && Judgement.Matches(t, j.Text, Judgement.FileName(j.File?.Path)));
            bool odd = Judgement.ZoneOf(j.File?.Path ?? j.Command) == Zone.Unusual && (j.File == null || !j.File.Trusted);
            Level level = command == Level.Danger || remote ? Level.Danger : command != Level.Ok || odd ? Level.Warning : Level.Info;
            return new PastEvent
            {
                When = j.When, Level = level, Title = F($"Установлена служба или драйвер: {j.Text}"),
                Detail = level != Level.Info ? (why == null ? "" : why + "\n") + Secrets.Short(j.Command, 200) : j.File == null ? null : Secrets.Hide(j.File.Path),
            };
        }

        private static IEnumerable<PastEvent> Logons(Snapshot s)
        {
            string entrance = T("удалённый рабочий стол");
            List<Logon> desktop = Logon.Desktop(s, out List<JournalFact> network);
            foreach (Logon l in desktop)
                yield return new PastEvent
                {
                    When = l.When, Level = Level.Warning, Detail = F($"Адрес: {l.Address}"),
                    Title = l.Entered ? F($"Вход через удалённый рабочий стол: {l.User}")
                        : Judgement.IsPublic(l.Address) ? F($"К компьютеру подключались из интернета через {entrance}") : F($"К компьютеру подключались из вашей сети через {entrance}"),
                };
            foreach (var same in network.GroupBy(j => j.When.Date + "|" + j.User + "|" + j.Address))
            {
                JournalFact first = same.OrderBy(x => x.When).First();
                yield return new PastEvent
                {
                    When = first.When, Until = same.Max(x => x.When), Level = Judgement.IsPublic(first.Address) ? Level.Warning : Level.Info,
                    Title = F($"Вход по сети: {first.User}"), Detail = F($"Адрес: {first.Address}, раз: {same.Count()}"),
                };
            }
            foreach (var same in s.Journal.Where(j => j.Kind == JournalKind.FailedLogon).GroupBy(j => j.When.Date + "|" + j.Address))
            {
                JournalFact first = same.OrderBy(x => x.When).First();
                yield return new PastEvent
                {
                    When = first.When, Until = same.Max(x => x.When), Level = Judgement.IsPublic(first.Address) || same.Count() >= ManyFailures ? Level.Warning : Level.Info,
                    Title = F($"Неудачные попытки войти по сети: {same.Count()}"),
                    Detail = F($"Адрес: {first.Address}") + "\n" + F($"Имена: {Words.List(same.Select(x => x.User).Where(u => !string.IsNullOrEmpty(u)).Distinct().ToList())}"),
                };
            }
        }

        private static IEnumerable<PastEvent> Threats(Snapshot s) => s.Defender.Threats.Where(t => t.When != null).Select(t => new PastEvent
        {
            When = t.When.Value, Level = t.Active == false ? Level.Warning : Level.Danger, Title = F($"Защитник Windows нашёл угрозу: {t.Name}"), Detail = string.Join("\n", t.Resources.Take(5).Select(Secrets.Hide)),
        });

        private static IEnumerable<PastEvent> Devices(Snapshot s) => s.DeviceUse.Select(d => new PastEvent
        {
            When = d.LastStart, Ordinary = true, Title = d.Camera ? F($"Включалась камера: {Judgement.FileName(d.App)}") : F($"Включался микрофон: {Judgement.FileName(d.App)}"), Detail = d.App.IndexOf('\\') < 0 ? null : d.App,
        });

        private static IEnumerable<PastEvent> Watched(WatchDay day, Snapshot s)
        {
            foreach (Episode e in day.Episodes)
            {
                // То же самое Защитник записал в свой журнал.
                if (e.Kind == EpisodeKind.Protection && s.Journal.Any(j => (j.Kind == JournalKind.ProtectionOff || j.Kind == JournalKind.ExclusionAdded) && (j.Text ?? "") == e.Subject && (j.When - e.From).Duration() < TimeSpan.FromMinutes(10))) continue;
                Finding finding = WatchChecks.Judge(e);
                yield return new PastEvent { When = e.From, Until = e.To, Level = finding.Level, Title = finding.Title, Detail = finding.Why + (finding.Details.Count == 0 ? "" : "\n" + string.Join("\n", finding.Details)) };
            }
            foreach (WatchedProgram p in day.Programs.Where(p => p.Starts > 0))
                yield return new PastEvent
                {
                    When = p.First, Until = p.Last, Ordinary = true, Title = p.Starts == 1 ? F($"Запускалась программа: {Judgement.FileName(p.Path)}") : F($"Запускалась программа: {Judgement.FileName(p.Path)}, раз: {p.Starts}"),
                    Detail = p.Unsigned ? F($"{p.Path}, без подписи издателя") : p.Path,
                };
        }

        /// <summary>Windows помнит только последний запуск программы. Если этот день вело наблюдение, оно знает больше.</summary>
        private static IEnumerable<PastEvent> Launches(Snapshot s)
        {
            var seen = new HashSet<string>(s.Watch.Days.SelectMany(d => d.Programs.Where(p => p.Starts > 0).Select(p => Key(d.Date, Judgement.FileName(p.Path)))), StringComparer.OrdinalIgnoreCase);
            foreach (var same in s.Launches.Where(l => l.When != null).GroupBy(l => Key(l.When.Value, l.Name), StringComparer.OrdinalIgnoreCase))
            {
                LaunchFact launch = same.OrderByDescending(l => l.Path != null).ThenByDescending(l => l.When).First();
                Trait trait = Traits.Of(launch.Path ?? launch.Name, launch.File);
                KnownTool tool = trait == Trait.None ? Catalog.RemoteTools.FirstOrDefault(t => Judgement.Matches(t, launch.Name)) : null;
                if (trait == Trait.None && tool == null && seen.Contains(same.Key)) continue;
                DateTime when = same.Max(l => l.When.Value);
                if (trait != Trait.None) yield return new PastEvent { When = when, Level = Traits.LevelOf(trait), Title = Traits.Title(trait, launch.Name), Detail = Traits.Why(trait) + (launch.Path == null ? "" : "\n" + launch.Path) };
                else if (tool != null) yield return new PastEvent { When = when, Level = Level.Warning, Title = F($"Работала программа удалённого доступа: {tool.Title}"), Detail = launch.Path };
                else yield return new PastEvent { When = when, Ordinary = true, Title = F($"Запускалась программа: {launch.Name}"), Detail = launch.Path };
            }
        }

        private static string Key(DateTime day, string name) => day.ToString("yyyyMMdd") + "|" + name;

        private static PastEvent Away(Absence absence) => new PastEvent
        {
            When = absence.From, Until = absence.To, Title = absence.Locked ? T("Вас не было, экран был заблокирован") : T("Вас не было за компьютером"),
        };
    }
}
