using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    public sealed class Check
    {
        private readonly Action<Snapshot, CheckResult> _evaluate;

        public Check(string id, string section, string title, Action<Snapshot, CheckResult> evaluate, params string[] needs)
        {
            Id = id;
            Section = section;
            Title = title;
            Needs = needs;
            _evaluate = evaluate;
        }

        public string Id { get; }
        public string Section { get; }
        public string Title { get; }

        /// <summary>Шаги сбора для проверки. Первый главный: без него смотреть не на что.</summary>
        public string[] Needs { get; }

        /// <summary>Ошибка в одной проверке не срывает остальные, но видна в отчёте.</summary>
        public CheckResult TryRun(Snapshot snapshot)
        {
            try
            {
                return Run(snapshot);
            }
            catch (Exception error)
            {
                return new CheckResult
                {
                    Id = Id, Section = Section, Title = Title, Level = Level.Skipped, Blind = true,
                    Summary = T("Посмотреть не удалось"), Gap = F($"Ошибка программы: {error.GetType().Name}, {error.Message.Trim()}"),
                };
            }
        }

        public CheckResult Run(Snapshot snapshot)
        {
            var result = new CheckResult { Id = Id, Section = Section, Title = Title };
            _evaluate(snapshot, result);

            List<string> gaps = Needs.Select(n => snapshot.Failed.TryGetValue(n, out string text) ? text : null)
                .Concat(new[] { result.Gap })
                .Concat(Needs.Select(n => snapshot.Partial.TryGetValue(n, out string text) ? text : null))
                .Where(g => g != null).Distinct().ToList();
            result.Gap = gaps.Count == 0 ? null : string.Join(". ", gaps);
            result.Blind |= snapshot.Failed.ContainsKey(Needs[0]);

            if (result.Findings.Count > 0) result.Settle();
            else if (result.Gap != null)
            {
                // «Ничего не нашли» нельзя говорить там, куда не смогли посмотреть.
                result.Level = Level.Skipped;
                result.Summary = result.Blind ? T("Посмотреть не удалось") : T("Проверено не полностью, в видимой части чисто");
            }
            return result;
        }
    }

    public static class CheckList
    {
        public static readonly string News = T("Что нового");
        public static readonly string Remote = T("Удалённое управление");
        public static readonly string Miners = T("Майнеры");
        public static readonly string Programs = T("Программы и автозапуск");
        public static readonly string Protection = T("Защита Windows");
        public static readonly string Traces = T("Следы и журналы");

        public static readonly string[] Sections = { News, Remote, Miners, Programs, Protection, Traces };

        public static readonly IReadOnlyList<Check> All = new[]
        {
            new Check("changes", News, T("Новое с прошлых проверок"), ChangeChecks.News, "history", "known", "run", "tasks", "services", "installed", "accounts"),
            new Check("watch", News, T("Наблюдение"), WatchChecks.Seen, "watch"),

            new Check("sessions", Remote, T("Кто подключён сейчас"), RemoteChecks.Sessions, "sessions"),
            new Check("remote-tools", Remote, T("Программы удалённого доступа"), RemoteChecks.Tools, "processes", "services", "run", "tasks", "installed"),
            new Check("remote-desktop", Remote, T("Удалённый рабочий стол"), RemoteChecks.RemoteDesktop, "rdp"),
            new Check("remote-ports", Remote, T("Открытые входы в компьютер"), RemoteChecks.Ports, "network", "processes"),
            new Check("remote-history", Remote, T("Входы по сети за 30 дней"), RemoteChecks.History, "rdplog", "toollogs", "security"),
            new Check("input-tools", Remote, T("Кто может двигать мышь"), RemoteChecks.InputTools, "processes"),

            new Check("miner-programs", Miners, T("Известные майнеры"), MinerChecks.Programs, "processes", "run", "tasks", "services"),
            new Check("miner-network", Miners, T("Связь с пулами"), MinerChecks.Network, "network", "processes", "dns"),
            new Check("load", Miners, T("Нагрузка на процессор и видеокарту"), MinerChecks.Load, "load", "processes"),
            new Check("drivers", Miners, T("Драйверы"), MinerChecks.Drivers, "drivers"),

            new Check("masquerade", Programs, T("Подделки под Windows"), ProgramChecks.Masquerade, "processes"),
            new Check("unusual", Programs, T("Подозрительные программы"), ProgramChecks.Unusual, "processes"),
            new Check("hidden", Programs, T("Спрятанные процессы"), LaunchChecks.Hidden, "hidden"),
            new Check("memory", Programs, T("Чужой код внутри программ"), MemoryChecks.Inside, "memory"),
            new Check("internet", Programs, T("Кто выходит в интернет"), ProgramChecks.Internet, "network", "processes"),
            new Check("run", Programs, T("Автозагрузка"), ProgramChecks.RunEntries, "run"),
            new Check("tasks", Programs, T("Планировщик заданий"), ProgramChecks.Tasks, "tasks"),
            new Check("services", Programs, T("Службы"), ProgramChecks.Services, "services"),
            new Check("hijacks", Programs, T("Подмена системных программ"), ProgramChecks.Hijacks, "hijacks"),
            new Check("wmi", Programs, T("Скрытые запуски по событиям"), ProgramChecks.Wmi, "wmi"),
            new Check("run-dialog", Programs, T("Команды из окна «Выполнить»"), ProgramChecks.RunDialog, "settings"),

            new Check("antivirus", Protection, T("Антивирус"), ProtectionChecks.Antivirus, "defender"),
            new Check("exclusions", Protection, T("Исключения антивируса"), ProtectionChecks.Exclusions, "defender"),
            new Check("threats", Protection, T("Найденные угрозы"), ProtectionChecks.Threats, "defender"),
            new Check("firewall", Protection, T("Брандмауэр"), ProtectionChecks.Firewall, "firewall"),
            new Check("restrictions", Protection, T("Запреты и обновления"), ProtectionChecks.Restrictions, "settings"),
            new Check("hosts", Protection, T("Подмена сайтов"), ProtectionChecks.Hosts, "hosts"),
            new Check("proxy", Protection, T("Прокси и расширения браузера"), ProtectionChecks.Proxy, "settings"),
            new Check("accounts", Protection, T("Учётные записи"), ProtectionChecks.Accounts, "accounts"),

            new Check("launches", Traces, T("Недавние запуски"), LaunchChecks.Recent, "launches", "processes"),
            new Check("cleared", Traces, T("Очистка журналов"), JournalChecks.Cleared, "systemlog", "security"),
            new Check("new-services", Traces, T("Новые службы"), JournalChecks.NewServices, "systemlog"),
            new Check("account-changes", Traces, T("Новые пользователи"), JournalChecks.AccountChanges, "security"),
            new Check("devices", Traces, T("Камера и микрофон"), JournalChecks.Devices, "devices", "processes"),
            new Check("power", Traces, T("Включения компьютера"), JournalChecks.Power, "systemlog"),
        };
    }
}
