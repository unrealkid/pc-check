using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using PcCheck.Checks;
using PcCheck.Model;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>Запускает шаги сбора, а затем каждую проверку, как только готовы её данные.</summary>
    public sealed class Scanner
    {
        private readonly string _folder;
        private readonly Snapshot _snapshot = new Snapshot();
        private readonly FileInspector _files;
        private readonly KnownStore _known;
        private readonly HashSet<string> _ready = new HashSet<string>();
        private readonly HashSet<string> _reported = new HashSet<string>();
        private readonly List<CheckResult> _results = new List<CheckResult>();

        /// <summary>Сколько ждать шаг, пока ничего не происходит. На медленном диске тысячи файлов проверяются дольше, но это работа, а не зависание.</summary>
        internal TimeSpan StepLimit { get; set; } = TimeSpan.FromSeconds(90);

        /// <param name="folder">Папка программы: оттуда берутся список с прошлой проверки, отметки «Я это знаю» и журнал наблюдения.</param>
        /// <param name="files">Сведения о файлах, если их кто-то уже копит. Иначе свои на один осмотр.</param>
        public Scanner(string folder, FileInspector files = null)
        {
            // Часовой пояс .NET запоминает при запуске, а программа могла простоять открытой всю дорогу.
            TimeZoneInfo.ClearCachedData();
            _folder = folder;
            _files = files ?? new FileInspector();
            _known = new KnownStore(folder, AdminFolder.Default);
        }

        public static bool IsElevated
        {
            get
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        public async Task<ScanReport> RunAsync(IProgress<CheckResult> progress, CancellationToken stop)
        {
            var clock = Stopwatch.StartNew();
            _snapshot.Elevated = IsElevated;
            _snapshot.Machine = Environment.MachineName;
            _snapshot.User = Environment.UserName;
            _snapshot.Windows = WindowsName();
            _snapshot.OwnAddresses = ProcessCollector.OwnAddresses();

            // Отметки нужны каждой проверке, поэтому читаются раньше всего.
            await RunSteps(progress, stop, Step("known", () => _known.Load(_snapshot.Elevated)));

            // Нагрузку меряем до проверки подписей: иначе программа увидит саму себя и антивирус.
            await RunSteps(progress, stop,
                Step("load", () => ProcessCollector.Load(_snapshot)),
                Step("history", () => new HistoryStore(_folder, AdminFolder.Default).Load(_snapshot)),
                Step("watch", () => WatchStore.Collect(_snapshot, _folder, WatchControl.IsWatching, WatchControl.OtherOwner)),
                Step("sessions", () => RemoteCollector.Sessions(_snapshot)),
                Step("rdp", () => RemoteCollector.RemoteDesktop(_snapshot)),
                Step("rdplog", () => JournalCollector.RemoteDesktop(_snapshot)),
                Step("toollogs", () => RemoteCollector.ToolLogs(_snapshot)),
                Step("installed", () => RemoteCollector.Installed(_snapshot)),
                Step("settings", () => ProtectionCollector.Settings(_snapshot)),
                Step("hosts", () => ProtectionCollector.Hosts(_snapshot)),
                Step("firewall", () => ProtectionCollector.Firewall(_snapshot)),
                Step("devices", () => ProtectionCollector.DeviceUse(_snapshot)),
                Step("defender", () => ProtectionCollector.Defender(_snapshot)));

            await RunSteps(progress, stop,
                Step("processes", () => ProcessCollector.Processes(_snapshot, _files)),
                Step("hidden", () => ProcessCollector.Hidden(_snapshot, _files)),
                Step("memory", () => MemoryCollector.Memory(_snapshot, _files)),
                Step("launches", () => LaunchCollector.Launches(_snapshot, _files)),
                Step("network", () => ProcessCollector.Network(_snapshot)),
                Step("dns", () => ProcessCollector.Sites(_snapshot)),
                Step("run", () => AutostartCollector.RunEntries(_snapshot, _files)),
                Step("services", () => ServiceCollector.Services(_snapshot, _files)),
                Step("tasks", () => AutostartCollector.Tasks(_snapshot, _files)),
                Step("drivers", () => ServiceCollector.Drivers(_snapshot, _files)),
                Step("hijacks", () => ServiceCollector.Hijacks(_snapshot, _files)),
                Step("wmi", () => ServiceCollector.WmiConsumers(_snapshot)),
                Step("accounts", () => ProtectionCollector.Accounts(_snapshot)),
                Step("systemlog", () => JournalCollector.SystemLog(_snapshot, _files)),
                Step("defenderlog", () => JournalCollector.DefenderLog(_snapshot, TimeSpan.FromDays(Timeline.Days))),
                Step("security", () => JournalCollector.SecurityLog(_snapshot)));

            var order = CheckList.All.Select((c, i) => new { c.Id, i }).ToDictionary(x => x.Id, x => x.i);
            return new ScanReport { Snapshot = _snapshot, Seconds = clock.Elapsed.TotalSeconds, Results = _results.OrderBy(r => order[r.Id]).ToList() };
        }

        /// <summary>Только то, из чего складывается история компьютера: без проверок и без замера нагрузки, поэтому это секунды.</summary>
        public async Task<Snapshot> PastAsync()
        {
            _snapshot.Elevated = IsElevated;
            _snapshot.OwnAddresses = ProcessCollector.OwnAddresses();
            await Task.WhenAll(new[]
            {
                Step("watch", () => WatchStore.Collect(_snapshot, _folder, WatchControl.IsWatching, WatchControl.OtherOwner)),
                Step("rdplog", () => JournalCollector.RemoteDesktop(_snapshot)),
                Step("devices", () => ProtectionCollector.DeviceUse(_snapshot)),
                Step("defender", () => ProtectionCollector.Defender(_snapshot)),
                Step("defenderlog", () => JournalCollector.DefenderLog(_snapshot, TimeSpan.FromDays(Timeline.Days))),
                Step("launches", () => LaunchCollector.Launches(_snapshot, _files)),
                Step("systemlog", () => JournalCollector.SystemLog(_snapshot, _files)),
                Step("security", () => JournalCollector.SecurityLog(_snapshot)),
            }.Select(RunStep));
            return _snapshot;
        }

        /// <summary>То, что наблюдение сравнивает раз в несколько минут: кто запускается сам, кто может войти и включена ли защита.</summary>
        /// <param name="age">За какое время смотреть журнал Защитника.</param>
        public async Task<Snapshot> SetupAsync(TimeSpan age)
        {
            _snapshot.Elevated = IsElevated;
            await Task.WhenAll(new[]
            {
                Step("run", () => AutostartCollector.RunEntries(_snapshot, _files)),
                Step("services", () => ServiceCollector.Services(_snapshot, _files)),
                Step("tasks", () => AutostartCollector.Tasks(_snapshot, _files)),
                Step("accounts", () => ProtectionCollector.Accounts(_snapshot)),
                Step("defender", () => ProtectionCollector.Defender(_snapshot)),
                Step("defenderlog", () => JournalCollector.DefenderLog(_snapshot, age)),
            }.Select(RunStep));
            // Не зная, работает ли другой антивирус, о выключенном Защитнике судить нельзя: он мог просто уступить место.
            if (_snapshot.Defender.OthersUnread != null) _snapshot.Failed["defender"] = _snapshot.Defender.OthersUnread;
            return _snapshot;
        }

        private static KeyValuePair<string, Action> Step(string id, Action run) => new KeyValuePair<string, Action>(id, run);

        internal async Task RunSteps(IProgress<CheckResult> progress, CancellationToken stop, params KeyValuePair<string, Action>[] steps)
        {
            // Шаг сам возвращает своё имя: мгновенно готовые задачи без результата .NET выдаёт одним и тем же объектом.
            List<Task<string>> running = steps.Select(RunStep).ToList();
            Task stopped = Task.Delay(Timeout.Infinite, stop);
            while (running.Count > 0)
            {
                Task<Task<string>> next = Task.WhenAny(running);
                await Task.WhenAny(next, stopped);
                stop.ThrowIfCancellationRequested();
                Task<string> done = await next;
                running.Remove(done);
                _ready.Add(await done);
                foreach (Check check in CheckList.All.Where(c => !_reported.Contains(c.Id) && c.Needs.All(_ready.Contains)).ToList())
                {
                    _reported.Add(check.Id);
                    CheckResult result = await Task.Run(() =>
                    {
                        CheckResult fresh = check.TryRun(_snapshot);
                        _known.Apply(fresh);
                        return fresh;
                    });
                    _results.Add(result);
                    progress?.Report(result);
                }
            }
        }

        private async Task<string> RunStep(KeyValuePair<string, Action> step)
        {
            Task work = Task.Factory.StartNew(step.Value, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            int inspected;
            do inspected = _files.Inspected;
            while (await Task.WhenAny(work, Task.Delay(StepLimit)) != work && _files.Inspected != inspected);
            if (!work.IsCompleted)
            {
                _snapshot.Failed[step.Key] = F($"Windows не ответила за отведённое время, секунд: {(int)StepLimit.TotalSeconds}");
                return step.Key;
            }
            // Один сломанный источник не должен срывать весь осмотр, но причина обязана попасть в отчёт.
            if (work.Exception != null)
                _snapshot.Failed[step.Key] = F($"Ошибка чтения: {work.Exception.GetBaseException().Message.Trim()}");
            return step.Key;
        }

        private static string WindowsName()
        {
            using (RegistryKey key = Hives.OpenMachine(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
            {
                string name = key?.GetValue("ProductName") as string ?? "Windows";
                string build = key?.GetValue("CurrentBuild") as string;
                // Windows 11 по-прежнему называет себя в реестре десятой.
                if (int.TryParse(build, out int number) && number >= 22000) name = name.Replace("Windows 10", "Windows 11");
                return name + " " + key?.GetValue("DisplayVersion") + " (" + build + ")";
            }
        }
    }
}
