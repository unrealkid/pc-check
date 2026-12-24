using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace PcCheck.Model
{
    public enum Signature { Unknown, Valid, NotSigned, Changed, Untrusted }

    public sealed class FileFacts
    {
        public string Path { get; set; }
        public bool Exists { get; set; }
        public Signature Signature { get; set; }
        public string Signer { get; set; }
        public string Description { get; set; }
        public string OriginalName { get; set; }
        public bool HiddenFile { get; set; }
        public DateTime? Created { get; set; }

        /// <summary>Подписан не сам файл, а пакет Windows, в котором он установлен.</summary>
        public bool Packaged { get; set; }

        /// <summary>Файл на другом компьютере. К нему не обращаемся: программа обещала не выходить в сеть.</summary>
        public bool Remote { get; set; }

        /// <summary>Внутри есть слова, по которым узнают майнеры. Пусто: внутрь не смотрели, это делается только для работающих программ без подписи.</summary>
        public bool? MinerInside { get; set; }

        /// <summary>Файл слишком большой: внутри просмотрено только начало, и слов майнера там нет.</summary>
        public bool SearchedPartly { get; set; }

        /// <summary>Windows не дала посмотреть на файл. Считать его исчезнувшим нельзя, даже если <see cref="Exists"/> молчит.</summary>
        public bool Unreadable { get; set; }

        public bool Unverified => Unreadable || (Exists && Signature == Signature.Unknown);
        public bool Trusted => Signature == Signature.Valid;
        public bool Unsigned => Exists && Signature != Signature.Valid && Signature != Signature.Unknown;

        /// <summary>Драйверы других фирм подписывает «Microsoft Windows Hardware Compatibility Publisher», но пишет их не Microsoft.</summary>
        public bool ByMicrosoft => Trusted && Signer != null && Signer.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)
            && Signer.IndexOf("Compatibility", StringComparison.OrdinalIgnoreCase) < 0;
    }

    public sealed class ProcessFact
    {
        public int Id { get; set; }
        public int ParentId { get; set; }
        public string Name { get; set; }
        public string CommandLine { get; set; }
        public DateTime? Started { get; set; }
        public FileFacts File { get; set; }

        /// <summary>Файл, который запускает системная программа вроде rundll32: сама она подписана, а он может быть чужим.</summary>
        public FileFacts Payload { get; set; }

        public string Path => File?.Path;
    }

    /// <summary>Что лежит в памяти работающей программы, кроме неё самой.</summary>
    public sealed class MemoryFact
    {
        public int ProcessId { get; set; }
        public FileFacts Program { get; set; }

        /// <summary>Загруженные файлы, чью подпись подтвердить не удалось. Подписанные сюда не попадают.</summary>
        public List<FileFacts> Libraries { get; set; } = new List<FileFacts>();

        /// <summary>Файла самой программы в её памяти нет.</summary>
        public bool Replaced { get; set; }

        /// <summary>Сколько байт кода не принадлежит ни одному файлу.</summary>
        public long LooseCode { get; set; }

        /// <summary>Библиотека, которая создаёт код на ходу: с ней код без файла обычен.</summary>
        public string Compiler { get; set; }
    }

    public sealed class LoadFact
    {
        public int ProcessId { get; set; }
        public double Cpu { get; set; }
        public double Gpu { get; set; }

        /// <summary>Записан сразу при замере: к концу осмотра программа может закрыться.</summary>
        public string Path { get; set; }
    }

    /// <summary>След того, что программу запускали. Сама она могла давно закрыться.</summary>
    public sealed class LaunchFact
    {
        public string Name { get; set; }
        public string Path { get; set; }
        public DateTime? When { get; set; }
        public string Source { get; set; }
        public FileFacts File { get; set; }
    }

    public sealed class ConnectionFact
    {
        public int ProcessId { get; set; }
        public string LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public bool Listening { get; set; }
    }

    public enum AutostartKind { Registry, Folder, Task, Service, ServiceDll }

    public sealed class AutostartFact
    {
        public AutostartKind Kind { get; set; }

        /// <summary>Чья это запись, если она личная. Одно и то же имя у разных людей: разные записи.</summary>
        public string User { get; set; }

        public string Name { get; set; }
        public string Location { get; set; }
        public string Command { get; set; }
        public string Arguments { get; set; }
        public FileFacts File { get; set; }
        public FileFacts Payload { get; set; }
        public bool Hidden { get; set; }
        public bool Running { get; set; }

        /// <summary>Запуск выключен в диспетчере задач: запись осталась, но не работает.</summary>
        public bool Disabled { get; set; }
    }

    public sealed class DriverFact
    {
        public string Name { get; set; }
        public FileFacts File { get; set; }
    }

    /// <summary>Место в системе, где программу Windows можно незаметно подменить другой.</summary>
    public sealed class HijackFact
    {
        public string Kind { get; set; }
        public string Target { get; set; }
        public string Value { get; set; }
        public string Arguments { get; set; }
        public string Expected { get; set; }
        public string Location { get; set; }
        public FileFacts File { get; set; }
    }

    public sealed class WmiConsumerFact
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Command { get; set; }
    }

    public sealed class SessionFact
    {
        public int Id { get; set; }
        public string User { get; set; }
        public string ClientName { get; set; }
        public string ClientAddress { get; set; }
        public bool Remote { get; set; }
        public bool Active { get; set; }
    }

    public sealed class RemoteDesktopFact
    {
        public bool Enabled { get; set; }
        public int Port { get; set; }
        public int ShadowMode { get; set; }
        public bool PasswordlessAllowed { get; set; }
    }

    public sealed class InstalledProgram
    {
        public string Name { get; set; }
        public string Publisher { get; set; }
        public string Location { get; set; }
        public string InstallDate { get; set; }
    }

    public sealed class RemoteToolLog
    {
        public string Tool { get; set; }
        public string Path { get; set; }
        public List<string> LastLines { get; set; } = new List<string>();

        /// <summary>Последние попытки, которым отказали. Это не подключения.</summary>
        public List<string> Refused { get; set; } = new List<string>();
    }

    public sealed class DefenderFacts
    {
        public bool Available { get; set; }

        /// <summary>Служба Защитника не работает или её вовсе нет. Это не то же самое, что «не ответил».</summary>
        public bool Stopped { get; set; }

        public bool RealTime { get; set; }
        public int SignatureAgeDays { get; set; }
        public DateTime? LastQuickScan { get; set; }
        public DateTime? LastFullScan { get; set; }
        public bool ExclusionsReadable { get; set; }
        public List<string> Exclusions { get; } = new List<string>();
        public List<string> DisablingPolicies { get; } = new List<string>();
        public List<ThreatFact> Threats { get; } = new List<ThreatFact>();
        public List<string> OtherActiveAntivirus { get; } = new List<string>();

        /// <summary>Почему не прочитался список других антивирусов. null: прочитался. Пустой список тогда ничего не значит.</summary>
        public string OthersUnread { get; set; }
    }

    public sealed class ThreatFact
    {
        public string Name { get; set; }
        public DateTime? When { get; set; }
        public List<string> Resources { get; set; } = new List<string>();

        /// <summary>Пусто, когда Защитник помнит находку, но не говорит, чем она кончилась.</summary>
        public bool? Active { get; set; }
    }

    public sealed class AccountFact
    {
        public string Name { get; set; }
        public string Sid { get; set; }
        public bool Enabled { get; set; }
        public bool Admin { get; set; }
        public bool HiddenFromLogon { get; set; }
        public bool PasswordRequired { get; set; }
    }

    public enum JournalKind
    {
        RemoteDesktopLogon, NetworkLogon, FailedLogon, LogCleared, ServiceInstalled, AccountCreated, AdminAdded, PowerOn, Wake,
        PowerOff, Sleep, Crash, LocalLogon, ProtectionOff, ProtectionOn, ExclusionAdded
    }

    public sealed class JournalFact
    {
        public JournalKind Kind { get; set; }
        public DateTime When { get; set; }
        public string User { get; set; }
        public string Address { get; set; }

        /// <summary>Windows записала подключение, но не говорит, вошёл ли человек.</summary>
        public bool Unconfirmed { get; set; }

        public string Text { get; set; }
        public FileFacts File { get; set; }
        public string Command { get; set; }
    }

    public sealed class DeviceUseFact
    {
        /// <summary>Камера. Иначе микрофон.</summary>
        public bool Camera { get; set; }

        public string App { get; set; }
        public DateTime LastStart { get; set; }
        public bool InUse { get; set; }
    }

    public sealed class SettingsFacts
    {
        public bool UacEnabled { get; set; } = true;
        public bool UacSilent { get; set; }
        public List<string> BlockedTools { get; } = new List<string>();
        public List<string> FirewallOff { get; } = new List<string>();

        /// <summary>Служба брандмауэра не работает, поэтому он выключен для всех сетей.</summary>
        public bool FirewallStopped { get; set; }

        public bool UpdatesDisabled { get; set; }

        /// <summary>Политика запрещает Windows обновляться самой.</summary>
        public bool UpdatesForbidden { get; set; }

        public DateTime? UpdatesPausedUntil { get; set; }
        public List<string> Hosts { get; } = new List<string>();

        /// <summary>Откуда Windows берёт hosts, если не из своей папки. null: из своей.</summary>
        public string HostsMoved { get; set; }

        public List<string> Proxies { get; } = new List<string>();
        public List<string> ForcedExtensions { get; } = new List<string>();
        public List<string> RunDialogHistory { get; } = new List<string>();

        /// <summary>Что из реестра не прочиталось. Брандмауэра и файла hosts это не касается, поэтому пробел пишут сами проверки.</summary>
        public List<string> Closed { get; } = new List<string>();
    }

    /// <summary>Всё, что прочитано с компьютера. Правила работают только с этим объектом.</summary>
    public sealed class Snapshot
    {
        private readonly object _journalGate = new object();

        public DateTime TakenAt { get; set; } = DateTime.Now;
        public bool Elevated { get; set; }
        public string Machine { get; set; }
        public string User { get; set; }
        public string Windows { get; set; }

        public List<ProcessFact> Processes { get; set; } = new List<ProcessFact>();
        public List<ProcessFact> HiddenProcesses { get; set; } = new List<ProcessFact>();
        public List<MemoryFact> Memory { get; set; } = new List<MemoryFact>();

        /// <summary>Сколько программ Windows закрывает от всех, даже от администратора: внедриться в них тоже нельзя.</summary>
        public int GuardedPrograms { get; set; }

        public List<string> RootkitTraces { get; } = new List<string>();
        public List<LaunchFact> Launches { get; set; } = new List<LaunchFact>();
        public List<LoadFact> Load { get; set; } = new List<LoadFact>();
        public bool GpuMeasured { get; set; }
        public List<ConnectionFact> Connections { get; set; } = new List<ConnectionFact>();
        public List<string> DnsNames { get; set; } = new List<string>();
        public List<AutostartFact> RunEntries { get; set; } = new List<AutostartFact>();
        public List<AutostartFact> Tasks { get; set; } = new List<AutostartFact>();
        public List<string> TasksWithoutDescriptor { get; set; } = new List<string>();
        public List<AutostartFact> Services { get; set; } = new List<AutostartFact>();
        public List<DriverFact> Drivers { get; set; } = new List<DriverFact>();
        public List<HijackFact> Hijacks { get; set; } = new List<HijackFact>();
        public List<WmiConsumerFact> WmiConsumers { get; set; } = new List<WmiConsumerFact>();
        public List<SessionFact> Sessions { get; set; } = new List<SessionFact>();
        public RemoteDesktopFact RemoteDesktop { get; set; } = new RemoteDesktopFact();
        public List<InstalledProgram> Installed { get; set; } = new List<InstalledProgram>();
        public List<RemoteToolLog> RemoteToolLogs { get; set; } = new List<RemoteToolLog>();
        public DefenderFacts Defender { get; set; } = new DefenderFacts();
        public SettingsFacts Settings { get; set; } = new SettingsFacts();
        public List<AccountFact> Accounts { get; set; } = new List<AccountFact>();
        public List<JournalFact> Journal { get; private set; } = new List<JournalFact>();
        public List<DeviceUseFact> DeviceUse { get; set; } = new List<DeviceUseFact>();

        /// <summary>Список с прошлой проверки. null: сравнивать не с чем.</summary>
        public History Previous { get; set; }

        /// <summary>Прошлый список есть, но не открылся. Новый поверх него не пишется: он может быть цел.</summary>
        public bool KeepHistory { get; set; }

        public WatchFact Watch { get; set; } = new WatchFact();

        /// <summary>Дата самой старой записи в журнале шага: раньше неё ничего утверждать нельзя.</summary>
        public ConcurrentDictionary<string, DateTime> JournalFrom { get; } = new ConcurrentDictionary<string, DateTime>();

        /// <summary>
        /// Журналы читают несколько шагов сразу, а проверки в это время уже смотрят в список,
        /// поэтому он не дополняется, а заменяется новым.
        /// </summary>
        public void AddJournal(IEnumerable<JournalFact> facts)
        {
            lock (_journalGate) Journal = new List<JournalFact>(Journal.Concat(facts));
        }

        /// <summary>Шаг сбора, который не удался целиком: идентификатор шага и причина.</summary>
        public ConcurrentDictionary<string, string> Failed { get; } = new ConcurrentDictionary<string, string>();

        /// <summary>Шаг сработал, но часть данных недоступна.</summary>
        public ConcurrentDictionary<string, string> Partial { get; } = new ConcurrentDictionary<string, string>();

        /// <summary>Куда именно не удалось заглянуть: код пользователя, папка или задание. Прежние записи оттуда нельзя считать исчезнувшими.</summary>
        public ConcurrentDictionary<string, KnownKind> Closed { get; } = new ConcurrentDictionary<string, KnownKind>();

        /// <summary>Добавляет пробел к уже записанным, а не вместо них.</summary>
        public void Note(string step, string gap) =>
            Partial.AddOrUpdate(step, gap, (_, old) => old.Contains(gap) ? old : old + ". " + gap);
    }
}
