using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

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
                    Summary = "Посмотреть не удалось", Gap = "Ошибка программы: " + error.GetType().Name + ", " + error.Message.Trim(),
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
                result.Summary = result.Blind ? "Посмотреть не удалось" : "Проверено не полностью, в видимой части чисто";
            }
            return result;
        }
    }

    public static class CheckList
    {
        public const string News = "Что нового";
        public const string Remote = "Удалённое управление";
        public const string Miners = "Майнеры";
        public const string Programs = "Программы и автозапуск";
        public const string Protection = "Защита Windows";
        public const string Traces = "Следы и журналы";

        public static readonly string[] Sections = { News, Remote, Miners, Programs, Protection, Traces };

        public static readonly IReadOnlyList<Check> All = new[]
        {
            new Check("changes", News, "Новое с прошлых проверок", ChangeChecks.News, "history", "known", "run", "tasks", "services", "installed", "accounts"),
            new Check("watch", News, "Наблюдение", WatchChecks.Seen, "watch"),

            new Check("sessions", Remote, "Кто подключён сейчас", RemoteChecks.Sessions, "sessions"),
            new Check("remote-tools", Remote, "Программы удалённого доступа", RemoteChecks.Tools, "processes", "services", "run", "installed"),
            new Check("remote-desktop", Remote, "Удалённый рабочий стол", RemoteChecks.RemoteDesktop, "rdp"),
            new Check("remote-ports", Remote, "Открытые входы в компьютер", RemoteChecks.Ports, "network"),
            new Check("remote-history", Remote, "Входы по сети за 30 дней", RemoteChecks.History, "rdplog", "toollogs", "security"),
            new Check("input-tools", Remote, "Кто может двигать мышь", RemoteChecks.InputTools, "processes"),

            new Check("miner-programs", Miners, "Известные майнеры", MinerChecks.Programs, "processes", "run", "tasks", "services"),
            new Check("miner-network", Miners, "Связь с пулами", MinerChecks.Network, "network", "processes"),
            new Check("load", Miners, "Нагрузка на процессор и видеокарту", MinerChecks.Load, "load", "processes"),
            new Check("drivers", Miners, "Драйверы", MinerChecks.Drivers, "drivers"),

            new Check("masquerade", Programs, "Подделки под Windows", ProgramChecks.Masquerade, "processes"),
            new Check("unusual", Programs, "Подозрительные программы", ProgramChecks.Unusual, "processes"),
            new Check("hidden", Programs, "Спрятанные процессы", LaunchChecks.Hidden, "hidden"),
            new Check("memory", Programs, "Чужой код внутри программ", MemoryChecks.Inside, "memory"),
            new Check("internet", Programs, "Кто выходит в интернет", ProgramChecks.Internet, "network", "processes"),
            new Check("run", Programs, "Автозагрузка", ProgramChecks.RunEntries, "run"),
            new Check("tasks", Programs, "Планировщик заданий", ProgramChecks.Tasks, "tasks"),
            new Check("services", Programs, "Службы", ProgramChecks.Services, "services"),
            new Check("hijacks", Programs, "Подмена системных программ", ProgramChecks.Hijacks, "hijacks"),
            new Check("wmi", Programs, "Скрытые запуски по событиям", ProgramChecks.Wmi, "wmi"),
            new Check("run-dialog", Programs, "Команды из окна «Выполнить»", ProgramChecks.RunDialog, "settings"),

            new Check("antivirus", Protection, "Антивирус", ProtectionChecks.Antivirus, "defender"),
            new Check("exclusions", Protection, "Исключения антивируса", ProtectionChecks.Exclusions, "defender"),
            new Check("threats", Protection, "Найденные угрозы", ProtectionChecks.Threats, "defender"),
            new Check("firewall", Protection, "Брандмауэр", ProtectionChecks.Firewall, "settings"),
            new Check("restrictions", Protection, "Запреты и обновления", ProtectionChecks.Restrictions, "settings"),
            new Check("hosts", Protection, "Подмена сайтов", ProtectionChecks.Hosts, "settings"),
            new Check("proxy", Protection, "Прокси и расширения браузера", ProtectionChecks.Proxy, "settings"),
            new Check("accounts", Protection, "Учётные записи", ProtectionChecks.Accounts, "accounts"),

            new Check("launches", Traces, "Недавние запуски", LaunchChecks.Recent, "launches", "processes"),
            new Check("cleared", Traces, "Очистка журналов", JournalChecks.Cleared, "systemlog", "security"),
            new Check("new-services", Traces, "Новые службы", JournalChecks.NewServices, "systemlog"),
            new Check("account-changes", Traces, "Новые пользователи", JournalChecks.AccountChanges, "security"),
            new Check("devices", Traces, "Камера и микрофон", JournalChecks.Devices, "devices", "processes"),
            new Check("power", Traces, "Включения компьютера", JournalChecks.Power, "systemlog"),
        };
    }
}
