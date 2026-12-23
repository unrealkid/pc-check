using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>Что попалось наблюдению, пока шла обычная работа или никого не было.</summary>
    public static class WatchChecks
    {
        private const int Listed = 15;
        private static readonly TimeSpan Enough = TimeSpan.FromHours(1);

        /// <summary>Журнал пополняется раз в минуту. Дольше этого без записей работающее наблюдение молчать не должно.</summary>
        public static readonly TimeSpan Silence = TimeSpan.FromMinutes(5);

        private const string CutOff = "Если это не вы и не человек, которому вы разрешили доступ, отключите интернет и смените пароли с другого устройства";
        private const string Offline = "Если программа вам незнакома, проверьте файл на VirusTotal и запустите автономную проверку Защитника Windows";

        public static void Seen(Snapshot s, CheckResult r)
        {
            if (s.Failed.ContainsKey("watch")) return;
            List<WatchDay> days = s.Watch.Days;
            if (days.Count == 0)
            {
                if (s.Watch.Running) r.Note("Журнал наблюдения: он пока пуст или принадлежит другому пользователю");
                else
                    r.Findings.Add(new Finding
                    {
                        Level = Level.Info,
                        Title = "Наблюдение выключено",
                        Why = "Проверка видит только то, что работает сейчас. Майнер, который включается без вас, и короткое чужое подключение она может не застать",
                        Advice = "Нажмите «Наблюдение» слева внизу и включите его на несколько дней, потом повторите проверку",
                    });
                return;
            }

            var ordinary = new List<string>();
            foreach (var group in days.SelectMany(d => d.Episodes).GroupBy(e => e.Kind + "|" + Judge(e).Title))
            {
                List<Episode> same = group.OrderByDescending(e => e.From).ToList();
                Episode worst = same.OrderByDescending(e => Judge(e).Level).First();
                Finding finding = Judge(worst);
                if (finding.Level == Level.Info)
                {
                    ordinary.Add(finding.Title + ". " + When(same[0]) + (same.Count > 1 ? ", всего раз: " + same.Count : ""));
                    continue;
                }
                r.Findings.Add(finding.With(same.Take(Listed).Select(When).ToArray()).With(same.Count > Listed ? "И ещё " + (same.Count - Listed) : null));
            }
            AddPrograms(days, r);
            if (ordinary.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = "Замечено при наблюдении, похоже на обычную работу: " + ordinary.Count,
                    Why = "Игры, раздачи и обслуживание Windows ведут себя так же. Просмотрите список: всё ли вам знакомо",
                    Advice = "Подробности есть в журнале наблюдения: кнопка «Наблюдение» слева внизу",
                }.With(ordinary.Take(Listed).ToArray()).With(ordinary.Count > Listed ? "И ещё " + (ordinary.Count - Listed) : null));

            foreach (var same in days.SelectMany(d => d.Problems.Select(p => new { Text = p, d.Date })).GroupBy(p => p.Text))
                r.Note("Журнал за " + Words.List(same.Select(p => p.Date.ToString("dd.MM.yyyy")).ToList()) + ": " + same.Key);
            DateTime? saved = days.Max(d => d.SavedAt);
            if (s.Watch.Running && !(saved >= s.TakenAt - Silence))
                r.Note("Наблюдение включено, но свежих записей в журнале нет" + (saved == null ? "" : ", последняя сделана " + Words.Date(saved.Value)) + ". Если вы включили его только что, повторите проверку через несколько минут");
            TimeSpan watched = TimeSpan.FromSeconds(days.Sum(d => d.Watched.TotalSeconds));
            if (watched < Enough) r.Note("Наблюдение шло всего " + Length(watched) + ", для вывода этого мало");
            r.Summary = "За " + Words.Count(days.Count, "день", "дня", "дней") + " наблюдения (" + Length(watched) + ") подозрительного нет"
                + (s.Watch.Running ? "" : ". Сейчас наблюдение выключено");
        }

        private static void AddPrograms(List<WatchDay> days, CheckResult r)
        {
            List<WatchedProgram> seen = days.SelectMany(d => d.Programs).Where(p => p.Starts > 0 || p.OnlineAway).ToList();
            List<WatchedProgram> unsigned = Latest(seen.Where(p => p.Unsigned)), unverified = Latest(seen.Where(p => p.Unverified && !p.Unsigned));
            Add(unsigned.Where(p => Judgement.ZoneOf(p.Path) == Zone.Unusual).ToList(), Level.Warning, r,
                "При наблюдении запускались программы без подписи из необычных мест",
                "Временные и общие папки: любимое место вирусов, но так работают и некоторые установщики");
            Add(unsigned.Where(p => p.OnlineAway && Judgement.ZoneOf(p.Path) != Zone.Unusual).ToList(), Level.Info, r,
                "Без вас выходили в интернет программы без подписи",
                "Многие честные программы обходятся без подписи. Важно, знакомы ли они вам");
            Add(unverified, Level.Info, r,
                "При наблюдении запускались программы, чью подпись проверить не удалось",
                "Файл закрыт от чтения, уже стёрт или лежит на другом компьютере. Стирают за собой и установщики, и вирусы");

            if (unverified.Count > 0) r.Note("Не удалось проверить подпись у программ из журнала: " + unverified.Count);
            List<string> silent = seen.Where(p => p.HiddenCommand).Select(p => Judgement.FileName(p.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (silent.Count > 0) r.Note("При наблюдении не видны команды запуска, программы закрылись слишком быстро или защищены Windows: " + Words.List(silent));
        }

        /// <summary>Каждая программа один раз, с последнего дня. Важнее дни, когда она выходила в интернет без хозяина.</summary>
        private static List<WatchedProgram> Latest(IEnumerable<WatchedProgram> programs) => programs
            .GroupBy(p => p.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(p => p.OnlineAway).ThenByDescending(p => p.Last).First()).ToList();

        private static void Add(List<WatchedProgram> programs, Level level, CheckResult r, string title, string why)
        {
            if (programs.Count == 0) return;
            r.Findings.Add(new Finding { Level = level, Title = title + ": " + programs.Count, Why = why, Advice = "Незнакомый файл проверьте на VirusTotal", FilePath = programs[0].Path }
                .With(programs.Take(Listed).Select(p => p.Path + ", последний раз " + Words.Date(p.Last) + (p.OnlineAway ? ", выходила в интернет без вас: " + string.Join(", ", p.Addresses) : "")).ToArray())
                .With(programs.Count > Listed ? "И ещё " + (programs.Count - Listed) : null));
        }

        /// <summary>Общая оценка события: по ней и пишется отчёт, и решается, показывать ли уведомление.</summary>
        public static Finding Judge(Episode e)
        {
            string name = Judgement.FileName(e.Subject);
            var finding = new Finding { Level = Level.Warning, Advice = Offline, FilePath = e.Kind == EpisodeKind.RemoteSession ? null : e.Subject };
            switch (e.Kind)
            {
                case EpisodeKind.RemoteSession:
                    finding.Title = "Кто-то работал на компьютере удалённо: " + e.Subject;
                    finding.Why = "Был открыт сеанс удалённого рабочего стола Windows" + (string.IsNullOrEmpty(e.Detail) ? "" : ", адрес " + e.Detail);
                    finding.Advice = CutOff;
                    break;
                case EpisodeKind.RemoteTool:
                    finding.Title = "Работала программа удалённого доступа: " + e.Detail;
                    finding.Why = "Через неё можно видеть экран и управлять мышью";
                    finding.Advice = CutOff;
                    break;
                case EpisodeKind.Incoming:
                    Incoming(e, name, finding);
                    break;
                case EpisodeKind.Load:
                    Load(e, name, finding);
                    break;
                case EpisodeKind.Command:
                    finding.Level = e.Severe ? Level.Danger : Level.Warning;
                    finding.Title = "Запускалась подозрительная команда: " + name;
                    finding.Why = "Она " + (e.Severe ? "похожа на то, как вирусы скачивают себя или отключают защиту" : "скрыта от глаз или запускает сценарий из необычного места");
                    finding.With((e.Detail ?? "").Split('\n').Select(c => "Команда: " + c).ToArray());
                    break;
                default:
                    finding.Level = Level.Danger;
                    finding.Title = "Работал майнер: " + name;
                    finding.Why = "Название или команда совпадают с известными программами для добычи криптовалюты";
                    finding.Advice = "Если вы его не ставили, запустите полную проверку антивируса";
                    break;
            }
            if (finding.FilePath != null && finding.FilePath.IndexOf('\\') > 0) finding.With("Файл: " + e.Subject + (e.Unsigned ? ", без подписи издателя" : e.Unverified ? ", подпись проверить не удалось" : ""));
            else finding.FilePath = null;
            return finding;
        }

        private static void Incoming(Episode e, string name, Finding finding)
        {
            string[] parts = (e.Detail ?? "").Split(' ');
            int.TryParse(parts[0], out int port);
            string entrance = port == 3389 ? "удалённый рабочий стол" : Catalog.RemotePorts.TryGetValue(port, out string known) ? known : null;
            bool outside = parts.Skip(1).Any(Judgement.IsPublic);
            finding.Level = entrance == null ? Level.Info : Level.Warning;
            finding.Title = "К компьютеру подключались " + (outside ? "из интернета" : "из вашей сети") + (entrance == null ? ": " + name : " через " + entrance);
            finding.Why = entrance == null ? "Другие компьютеры соединялись с программой " + name + ". Так работают игры и раздачи"
                : "Через этот вход управляют компьютером или выполняют на нём команды. Даже неудачная попытка выглядит так же";
            finding.Advice = entrance == null ? Offline : CutOff;
            finding.With("Порт: " + parts[0] + (parts.Length > 1 ? ", адреса: " + string.Join(", ", parts.Skip(1)) : ""));
        }

        private static void Load(Episode e, string name, Finding finding)
        {
            bool idle = Catalog.IdleSystemNames.Contains(name);
            bool doubtful = idle || (e.Unsigned || e.Unverified) && (e.StoppedOnReturn || Judgement.ZoneOf(e.Subject) != Zone.Normal);
            finding.Level = !doubtful ? Level.Info : e.StoppedOnReturn && Judgement.ZoneOf(e.Subject) == Zone.Unusual ? Level.Danger : Level.Warning;
            finding.Title = name + " нагружала компьютер без вас" + (e.StoppedOnReturn ? " и затихла, когда вы вернулись" : "");
            finding.Why = idle ? "Эта системная программа обычно почти ничего не делает. Долгая нагрузка бывает, когда внутри неё прячется майнер"
                : doubtful ? "Так ведут себя майнеры, которые прячутся от хозяина. " + (e.Unsigned ? "У программы нет подписи издателя" : "Подпись программы проверить не удалось")
                : e.ByMicrosoft ? "Windows сама обслуживает компьютер, когда за ним никого нет" : "Для обновлений, обработки видео и резервных копий это нормально";
            finding.With("Процессор: " + Math.Round(e.Cpu) + " %, видеокарта: " + Math.Round(e.Gpu) + " %");
        }

        public static string When(Episode e) =>
            e.From.ToString("dd.MM.yyyy HH:mm") + (e.To - e.From < TimeSpan.FromMinutes(1) ? "" : " - " + e.To.ToString("HH:mm"));

        public static string Length(TimeSpan time) =>
            time.TotalHours >= 1 ? (int)time.TotalHours + " ч " + time.Minutes + " мин" : Math.Max(1, (int)time.TotalMinutes) + " мин";
    }
}
