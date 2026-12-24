using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Складывает показания в журнал дня: соседние мгновения сливаются в события с началом и концом.</summary>
    internal sealed class WatchRecorder
    {
        public static readonly TimeSpan AwayAfter = TimeSpan.FromMinutes(3);

        /// <summary>Короче этого отлучка в истории не показывается.</summary>
        public static readonly TimeSpan LongAbsence = TimeSpan.FromMinutes(15);

        private static readonly TimeSpan Asleep = TimeSpan.FromMinutes(1);
        private static readonly TimeSpan SameEpisode = TimeSpan.FromMinutes(10);
        private const int LoadWindows = 6, MaxEpisodes = 300, MaxPrograms = 3000, MaxAddresses = 5, MaxCommands = 10, BlindGpuWindows = 30;

        private readonly Func<DateTime, WatchDay> _open;
        private readonly Func<string, FileFacts> _inspect;
        private readonly Func<int, string> _commandOf;
        private readonly Dictionary<string, Known> _programs = new Dictionary<string, Known>(StringComparer.OrdinalIgnoreCase);
        /// <summary>Программы, которые запустились при наблюдении. Полночь начинает новый день журнала, но они продолжают работать.</summary>
        private readonly HashSet<string> _started = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private readonly Dictionary<string, Episode> _episodes = new Dictionary<string, Episode>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Heat> _heat = new Dictionary<string, Heat>(StringComparer.OrdinalIgnoreCase);
        private List<string> _suspects = new List<string>();
        private DateTime? _last, _returned;
        private bool _wasAway;
        private int _blindGpu;
        private Absence _absence;

        /// <param name="open">Отдаёт журнал дня. Если за этот день уже что-то записано, запись продолжается.</param>
        public WatchRecorder(Func<DateTime, WatchDay> open, Func<string, FileFacts> inspect, Func<int, string> commandOf)
        {
            _open = open;
            _inspect = inspect;
            _commandOf = commandOf;
        }

        public WatchDay Day { get; private set; }

        /// <summary>День закончился, его пора записать в последний раз.</summary>
        public event Action<WatchDay> DayFinished;

        /// <summary>Началось что-то, о чём хозяину лучше узнать сразу.</summary>
        public event Action<Episode> Noticed;

        /// <summary>Показания снять не удалось: в журнале должно остаться, что здесь пробел.</summary>
        public void Complain(DateTime when, string problem)
        {
            Turn(when);
            Day.Note(problem);
        }

        /// <summary>То, что видно не по показаниям, а сравнением настроек: новое в автозапуске или выключенная защита.</summary>
        public void Accept(Episode change, DateTime now)
        {
            Turn(now);
            // Узнали уже после полуночи, а случилось до неё: вчерашний день закрыт, поэтому запись идёт в новый.
            DateTime when = change.From.Date == now.Date && change.From < now ? change.From : now;
            Touch(change.Kind, change.Subject, change.Detail, when, null, true, e =>
            {
                e.Unsigned = change.Unsigned;
                e.Severe = change.Severe;
            }, change.Detail, change.Severe);
        }

        public void Accept(WatchSample sample)
        {
            Turn(sample.When);
            TimeSpan step = _last == null ? TimeSpan.Zero : sample.When - _last.Value;
            if (step > TimeSpan.Zero && step < Asleep) Day.Watched += step;

            Absent(sample);
            foreach (KeyValuePair<int, string> process in sample.Programs) See(process.Key, process.Value, sample);
            Connections(sample);
            foreach (string site in (sample.DnsNames ?? new List<string>()).Select(n => n.TrimEnd('.')).Where(n => Catalog.MiningPool.IsMatch(n)).Distinct(StringComparer.OrdinalIgnoreCase))
                Touch(EpisodeKind.Pool, site, "", sample.When);
            foreach (SessionFact session in sample.Sessions.Where(s => s.Remote && s.Active))
                Touch(EpisodeKind.RemoteSession, string.IsNullOrEmpty(session.ClientName) ? session.User : F($"{session.User}, компьютер {session.ClientName}"), session.ClientAddress, sample.When);
            if (sample.Cpu != null) Load(sample);
            _last = sample.When;
        }

        private void Turn(DateTime when)
        {
            if (Day != null && when.Date == Day.Date) return;
            WatchDay finished = Day;
            Day = _open(when.Date);
            _programs.Clear();
            _episodes.Clear();
            _heat.Clear();
            _absence = null;
            if (finished != null) DayFinished?.Invoke(finished);
        }

        private void Absent(WatchSample sample)
        {
            if (sample.Idle < AwayAfter)
            {
                _absence = null;
                return;
            }
            DateTime left = sample.When - sample.Idle;
            if (_absence == null) _absence = new Absence { From = left < Day.Date ? Day.Date : left };
            _absence.To = sample.When;
            _absence.Locked |= sample.Locked;
            if (_absence.To - _absence.From >= LongAbsence && !Day.Absences.Contains(_absence)) Day.Absences.Add(_absence);
        }

        private void See(int id, string path, WatchSample sample)
        {
            bool started = sample.Fresh.Contains(id);
            bool known = _programs.TryGetValue(path, out Known program);
            if (!known)
            {
                program = Remember(path, sample.When);
                if (program == null) return;
            }
            program.Row.Last = sample.When;
            if (started || !known)
            {
                // Файл могли подменить между запусками.
                if (known) Look(program, path);
                if (started && _last != null)
                {
                    program.Row.Starts++;
                    _started.Add(path);
                }
                Command(id, path, program, sample.When, started && _last != null);
            }
            if (program.Tool != null) Touch(EpisodeKind.RemoteTool, path, program.Tool.Name, sample.When, program.File, _started.Contains(path));
            if (program.Trait == Trait.Miner) Touch(EpisodeKind.Miner, path, "", sample.When, program.File);
            else if (program.Trait != Trait.None) Touch(EpisodeKind.Disguise, path, program.Trait.ToString(), sample.When, program.File);
        }

        private Known Remember(string path, DateTime when)
        {
            WatchedProgram row = Day.Programs.FirstOrDefault(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
            if (row == null)
            {
                if (Day.Programs.Count >= MaxPrograms)
                {
                    Day.Note(F($"Слишком много разных программ, записаны только первые: {MaxPrograms}"));
                    return null;
                }
                Day.Programs.Add(row = new WatchedProgram { Path = path, First = when });
            }
            if (row.Starts > 0) _started.Add(path);
            var program = new Known { Row = row };
            Look(program, path);
            return _programs[path] = program;
        }

        private void Look(Known program, string path)
        {
            FileFacts file = program.File = _inspect(path);
            program.Row.Unsigned |= file.Unsigned;
            program.Row.Unverified |= !IsVerified(file);
            program.Tool = Catalog.RemoteTools.FirstOrDefault(t => Judgement.Matches(t, Judgement.FileName(path), file.OriginalName, file.Description));
            if (program.Trait != Trait.Miner) program.Trait = Traits.Of(path, file);
        }

        private static bool IsVerified(FileFacts file) => file.Exists && !file.Remote && !file.Unverified;

        private void Command(int id, string path, Known program, DateTime when, bool started)
        {
            string name = Judgement.FileName(path), command = _commandOf(id);
            if (command == null)
            {
                // Работавшую до наблюдения программу видит обычная проверка, а эту без команды уже никто не разберёт.
                program.Row.HiddenCommand |= started && Judgement.NeedsCommand(name, program.File);
                return;
            }
            if (Catalog.MinerCommand.IsMatch(command)) program.Trait = Trait.Miner;
            Level level = Judgement.Passing(name, command, out string readable);
            if (level == Level.Ok) return;

            // Команды одной программы складываются в одно событие: редакторы кода запускают такие десятками.
            bool severe = level == Level.Danger;
            Episode enriched = null;
            bool isNew = Touch(EpisodeKind.Command, path, "", when, program.File, true, e =>
            {
                e.Severe = severe;
                string text = Secrets.Short(readable, 300);
                List<string> all = e.Detail.Split('\n').Where(l => l.Length > 0).ToList();
                if (all.Contains(text) || all.Count > MaxCommands) return;
                all.Add(all.Count == MaxCommands ? T("и другие, они не записаны") : text);
                e.Detail = string.Join("\n", all);
                enriched = e;
            }, severe ? "severe" : "odd", severe);
            // Ещё одна опасная команда той же программы попала в начатое событие, а хозяин слышал только о первой.
            if (severe && !isNew && enriched != null) Noticed?.Invoke(enriched);
        }

        private void Connections(WatchSample sample)
        {
            var open = new HashSet<int>(sample.Connections.Where(c => c.Listening).Select(c => c.LocalPort));
            foreach (ConnectionFact c in sample.Connections.Where(c => !c.Listening))
            {
                bool outside = Judgement.IsOutside(c);
                Known program = sample.Programs.TryGetValue(c.ProcessId, out string path) && _programs.TryGetValue(path, out Known known) ? known : null;
                if (outside && program != null)
                {
                    if (program.Row.Addresses.Count < MaxAddresses && !program.Row.Addresses.Contains(c.RemoteAddress)) program.Row.Addresses.Add(c.RemoteAddress);
                    program.Row.OnlineAway |= sample.Idle >= AwayAfter && !IsShown(sample, path);
                    if (Catalog.MiningPorts.Contains(c.RemotePort) && !program.File.Trusted) Online(EpisodeKind.Pool, path, c, sample.When, program.File);
                    // Во временных папках живут и установщики. Сказать сразу стоит, только когда такая программа выходит в интернет.
                    if (program.File.Unsigned && _started.Contains(path) && Judgement.ZoneOf(path) == Zone.Unusual) Online(EpisodeKind.Stranger, path, c, sample.When, program.File);
                }

                // Внутри дома к компьютеру подключаются телевизор и телефон, поэтому там важны только порты удалённого доступа.
                bool entrance = c.LocalPort == 3389 || Catalog.RemotePorts.ContainsKey(c.LocalPort);
                if (!open.Contains(c.LocalPort) || IsSelf(c) || !(outside || entrance)) continue;
                string port = c.LocalPort.ToString();
                // Подключение из интернета это отдельное событие: о нём нужно сказать, даже если к тому же порту уже подключались из дома.
                Touch(EpisodeKind.Incoming, path ?? "Windows", port, sample.When, program?.File, true, e =>
                {
                    e.Home = !outside;
                    string[] parts = e.Detail.Split(' ');
                    if (parts.Length <= MaxAddresses && !parts.Contains(c.RemoteAddress)) e.Detail += " " + c.RemoteAddress;
                }, port + (outside ? " outside" : ""));
            }
        }

        private void Online(EpisodeKind kind, string path, ConnectionFact c, DateTime when, FileFacts file) => Touch(kind, path, "", when, file, true, e =>
        {
            List<string> all = e.Detail.Split(' ').Where(a => a.Length > 0).ToList();
            string address = c.RemoteAddress + ":" + c.RemotePort;
            if (all.Count < MaxAddresses && !all.Contains(address)) e.Detail = string.Join(" ", all.Concat(new[] { address }));
        });

        private static bool IsSelf(ConnectionFact c) =>
            c.RemoteAddress == c.LocalAddress || (IPAddress.TryParse(c.RemoteAddress ?? "", out IPAddress ip) && IPAddress.IsLoopback(ip));

        /// <summary>
        /// Нагрузка записывается, только пока никого нет: при хозяине её видно и так. Пропала сразу после его возвращения:
        /// так ведут себя майнеры, которые прячутся.
        /// </summary>
        private void Load(WatchSample sample)
        {
            bool away = sample.Idle >= AwayAfter;
            _blindGpu = sample.Gpu == null ? _blindGpu + 1 : 0;
            if (_blindGpu >= BlindGpuWindows) Day.Note(T("Windows не отдаёт загрузку видеокарты"));

            var load = new Dictionary<string, Busy>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<int, string> process in sample.Programs)
            {
                if (!load.TryGetValue(process.Value, out Busy busy)) load[process.Value] = busy = new Busy();
                busy.Cpu += Of(sample.Cpu, process.Key);
                busy.Gpu = Math.Min(100, busy.Gpu + Of(sample.Gpu, process.Key));
            }

            if (away) Heavy(sample, load);
            else if (_wasAway)
            {
                _returned = sample.When;
                _suspects = _heat.Where(h => h.Value.Windows >= LoadWindows && sample.When - h.Value.Last <= TimeSpan.FromSeconds(30)).Select(h => h.Key).ToList();
                _heat.Clear();
            }
            else if (_returned != null && sample.When - _returned.Value >= TimeSpan.FromSeconds(15))
            {
                foreach (string path in _suspects.Where(p => !load.TryGetValue(p, out Busy now) || (now.Cpu < 5 && now.Gpu < 5)))
                {
                    if (!_episodes.TryGetValue(EpisodeKind.Load + "|" + path, out Episode episode)) continue;
                    episode.StoppedOnReturn = true;
                    Noticed?.Invoke(episode);
                }
                _returned = null;
            }
            _wasAway = away;
        }

        private void Heavy(WatchSample sample, Dictionary<string, Busy> load)
        {
            foreach (KeyValuePair<string, Busy> program in load.Where(l => l.Value.Cpu >= 25 || l.Value.Gpu >= 30))
            {
                if (IsShown(sample, program.Key)) continue;
                if (!_heat.TryGetValue(program.Key, out Heat heat) || sample.When - heat.Last > Asleep) _heat[program.Key] = heat = new Heat { From = sample.When };
                heat.Windows++;
                heat.Cpu += program.Value.Cpu;
                heat.Gpu += program.Value.Gpu;
                heat.Last = sample.When;
                if (heat.Windows < LoadWindows) continue;
                _programs.TryGetValue(program.Key, out Known known);
                Touch(EpisodeKind.Load, program.Key, "", sample.When, known?.File, true, e =>
                {
                    if (heat.From < e.From) e.From = heat.From;
                    e.Cpu = heat.Cpu / heat.Windows;
                    e.Gpu = heat.Gpu / heat.Windows;
                });
            }
        }

        /// <summary>
        /// Программа на переднем плане: кто-то смотрит в ней фильм или играет с геймпада, не трогая мышь.
        /// Без подписи верить этому нельзя: майнер тоже может открыть окно. К программам Windows это не относится:
        /// Проводник впереди всегда, когда остальное закрыто.
        /// </summary>
        private bool IsShown(WatchSample sample, string path) =>
            sample.Programs.TryGetValue(sample.Front, out string front) && front.Equals(path, StringComparison.OrdinalIgnoreCase)
            && _programs.TryGetValue(path, out Known known) && known.File.Trusted && !known.File.ByMicrosoft;

        private static double Of(Dictionary<int, double> values, int id) => values != null && values.TryGetValue(id, out double value) ? value : 0;

        /// <summary>Продолжает начатое событие или открывает новое, если прошлое закончилось давно.</summary>
        /// <param name="variety">Чем различаются события одного вида у одной программы.</param>
        /// <param name="always">Записать, даже если таких событий уже слишком много.</param>
        /// <returns>true: началось новое событие.</returns>
        private bool Touch(EpisodeKind kind, string subject, string detail, DateTime when, FileFacts file = null, bool tell = true, Action<Episode> update = null, string variety = null, bool always = false)
        {
            string id = kind + "|" + subject + (variety == null ? "" : "|" + variety);
            bool known = _episodes.TryGetValue(id, out Episode episode) && when - episode.To <= SameEpisode && when >= episode.From;
            if (!known)
            {
                // Предел у каждого вида свой: иначе поток мелочей вытеснил бы удалённый сеанс или майнер.
                if (!always && Day.Episodes.Count(e => e.Kind == kind) >= MaxEpisodes)
                {
                    Day.Note(F($"Слишком много однотипных событий за день, записаны только первые: {MaxEpisodes}"));
                    return false;
                }
                episode = new Episode
                {
                    Kind = kind, Subject = subject, Detail = detail ?? "", From = when,
                    Unsigned = file != null && file.Unsigned, Unverified = file != null && !IsVerified(file), ByMicrosoft = file != null && file.ByMicrosoft,
                };
                _episodes[id] = episode;
                Day.Episodes.Add(episode);
            }
            episode.To = when;
            update?.Invoke(episode);
            if (!known && tell) Noticed?.Invoke(episode);
            return !known;
        }

        private sealed class Known
        {
            public WatchedProgram Row;
            public FileFacts File;
            public KnownTool Tool;
            public Trait Trait;
        }

        private sealed class Busy
        {
            public double Cpu, Gpu;
        }

        private sealed class Heat
        {
            public DateTime From, Last;
            public int Windows;
            public double Cpu, Gpu;
        }
    }
}
