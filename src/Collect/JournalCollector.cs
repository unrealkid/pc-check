using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class JournalCollector
    {
        private const long Month = 30L * 24 * 3600 * 1000;

        private static readonly Regex Exclusion = new Regex(@"\\Windows Defender\\Exclusions\\(Paths|Processes|Extensions|TemporaryPaths)\\(.+?)\s*=\s*0x[0-9a-f]+\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void RemoteDesktop(Snapshot snapshot)
        {
            const string sessions = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
            var found = new List<JournalFact>();
            foreach (Entry entry in Read(snapshot, "rdplog", sessions, "(EventID=21 or EventID=25)", null, Month))
            {
                bool remote = IsRemote(entry["Address"]);
                found.Add(new JournalFact { Kind = remote ? JournalKind.RemoteDesktopLogon : JournalKind.LocalLogon, When = entry.When, User = entry["User"], Address = remote ? Plain(entry["Address"]) : null });
            }

            foreach (Entry entry in Read(snapshot, "rdplog", "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "(EventID=1149)", null, Month))
                if (IsRemote(entry["Param3"]))
                    found.Add(new JournalFact { Kind = JournalKind.RemoteDesktopLogon, When = entry.When, User = entry["Param1"], Address = Plain(entry["Param3"]), Unconfirmed = true });
            snapshot.AddJournal(found);

            // Сюда Windows пишет и обычный вход хозяина, поэтому пустым этот журнал сам по себе не бывает.
            if (!RememberStart(snapshot, "rdplog", sessions)) snapshot.Note("rdplog", T("Журнал сеансов Windows пуст или выключен"));
        }

        public static void SystemLog(Snapshot snapshot, FileInspector files)
        {
            var found = new List<JournalFact>();
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=104) and Provider[@Name='Microsoft-Windows-Eventlog']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.LogCleared, When = entry.When, User = entry["SubjectUserName"], Text = entry["Channel"] });

            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=7045) and Provider[@Name='Service Control Manager']", null, Month))
            {
                CommandLines.Split(entry["ImagePath"], LocalFiles.Exists, out string path, out _);
                found.Add(new JournalFact { Kind = JournalKind.ServiceInstalled, When = entry.When, Text = entry["ServiceName"], Command = entry["ImagePath"], File = files.Get(path) });
            }

            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=12) and Provider[@Name='Microsoft-Windows-Kernel-General']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.PowerOn, When = entry.When });
            // Быстрый запуск Windows не считает включением и записывает отдельно.
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=27) and Provider[@Name='Microsoft-Windows-Kernel-Boot']", "Data[@Name='BootType']='1'", Month))
                found.Add(new JournalFact { Kind = JournalKind.PowerOn, When = entry.When });
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=1) and Provider[@Name='Microsoft-Windows-Power-Troubleshooter']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.Wake, When = entry.When, Text = entry["WakeSourceText"] });
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=13) and Provider[@Name='Microsoft-Windows-Kernel-General']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.PowerOff, When = entry.When });
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=42) and Provider[@Name='Microsoft-Windows-Kernel-Power']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.Sleep, When = entry.When });
            foreach (Entry entry in Read(snapshot, "systemlog", "System", "(EventID=41) and Provider[@Name='Microsoft-Windows-Kernel-Power']", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.Crash, When = entry.When });
            snapshot.AddJournal(found);
            if (!RememberStart(snapshot, "systemlog", "System")) snapshot.Note("systemlog", T("Системный журнал Windows пуст или выключен"));
        }

        /// <summary>Журнал Защитника открыт и без прав администратора: по нему видно, когда защиту выключали и что ей запретили проверять.</summary>
        public static void DefenderLog(Snapshot snapshot, TimeSpan age)
        {
            const string log = "Microsoft-Windows-Windows Defender/Operational";
            var found = new List<JournalFact>();
            foreach (Entry entry in Read(snapshot, "defenderlog", log, "(EventID=5001)", null, (long)age.TotalMilliseconds))
                found.Add(new JournalFact { Kind = JournalKind.ProtectionOff, When = entry.When });
            foreach (Entry entry in Read(snapshot, "defenderlog", log, "(EventID=5000)", null, (long)age.TotalMilliseconds))
                found.Add(new JournalFact { Kind = JournalKind.ProtectionOn, When = entry.When });
            foreach (Entry entry in Read(snapshot, "defenderlog", log, "(EventID=5007)", null, (long)age.TotalMilliseconds, 5000))
                if (ExclusionIn(entry["New Value"]) is string exclusion) found.Add(new JournalFact { Kind = JournalKind.ExclusionAdded, When = entry.When, Text = exclusion });
            snapshot.AddJournal(found);
        }

        /// <summary>Новое значение настройки выглядит так: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Games = 0x0.</summary>
        internal static string ExclusionIn(string setting)
        {
            Match match = Exclusion.Match(setting ?? "");
            if (!match.Success) return null;
            string value = match.Groups[2].Value;
            return match.Groups[1].Value.Equals("Extensions", StringComparison.OrdinalIgnoreCase) ? "*." + value.TrimStart('*', '.') : value;
        }

        public static void SecurityLog(Snapshot snapshot)
        {
            if (!snapshot.Elevated)
            {
                snapshot.Failed["security"] = T("Нужны права администратора");
                return;
            }
            var found = new List<JournalFact>();
            foreach (Entry entry in Read(snapshot, "security", "Security", "(EventID=4624)", "Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3'", Month, 10000))
                if (IsRemote(entry["IpAddress"]))
                    found.Add(new JournalFact { Kind = JournalKind.NetworkLogon, When = entry.When, User = entry["TargetUserName"], Address = Plain(entry["IpAddress"]), Text = entry["LogonType"] });
            foreach (Entry entry in Read(snapshot, "security", "Security", "(EventID=4625)", null, Month, 10000))
                if (IsRemote(entry["IpAddress"]))
                    found.Add(new JournalFact { Kind = JournalKind.FailedLogon, When = entry.When, User = entry["TargetUserName"], Address = Plain(entry["IpAddress"]) });
            foreach (Entry entry in Read(snapshot, "security", "Security", "(EventID=1102)", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.LogCleared, When = entry.When, User = entry["SubjectUserName"], Text = "Security" });
            foreach (Entry entry in Read(snapshot, "security", "Security", "(EventID=4720)", null, Month))
                found.Add(new JournalFact { Kind = JournalKind.AccountCreated, When = entry.When, User = entry["TargetUserName"], Text = entry["SubjectUserName"] });
            foreach (Entry entry in Read(snapshot, "security", "Security", "(EventID=4732)", "Data[@Name='TargetSid']='S-1-5-32-544'", Month))
                found.Add(new JournalFact { Kind = JournalKind.AdminAdded, When = entry.When, User = entry["MemberSid"], Text = entry["SubjectUserName"] });
            snapshot.AddJournal(found);
            if (!RememberStart(snapshot, "security", "Security")) snapshot.Note("security", T("Журнал безопасности Windows пуст или выключен"));
        }

        public static bool IsRemote(string address)
        {
            if (!IPAddress.TryParse((address ?? "").Trim(), out IPAddress ip)) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            return !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any);
        }

        /// <summary>Один и тот же адрес Windows пишет то обычным, то завёрнутым в IPv6: ::ffff:192.168.1.5.</summary>
        internal static string Plain(string address) => IPAddress.TryParse((address ?? "").Trim(), out IPAddress ip) && ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : address;

        /// <summary>Старые записи Windows стирает по мере заполнения. За что журнал уже не отвечает, должно быть видно в выводе.</summary>
        private static bool RememberStart(Snapshot snapshot, string step, string log)
        {
            try
            {
                using (var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName)))
                using (EventRecord first = reader.ReadEvent())
                {
                    if (first?.TimeCreated == null) return false;
                    snapshot.JournalFrom[step] = first.TimeCreated.Value;
                    return true;
                }
            }
            catch (EventLogNotFoundException)
            {
                return false;
            }
        }

        private static List<Entry> Read(Snapshot snapshot, string step, string log, string system, string data, long age, int limit = 400)
        {
            string query = "*[System[" + system + " and TimeCreated[timediff(@SystemTime) <= " + age + "]]" + (data == null ? "" : " and EventData[" + data + "]") + "]";
            var result = new List<Entry>();
            try
            {
                using (var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, query) { ReverseDirection = true }))
                {
                    for (EventRecord record = reader.ReadEvent(); record != null; record = reader.ReadEvent())
                        using (record)
                        {
                            if (result.Count == limit)
                            {
                                snapshot.Note(step, F($"Записей в журнале слишком много, просмотрено последних: {limit}"));
                                break;
                            }
                            result.Add(new Entry(record));
                        }
                }
            }
            catch (EventLogNotFoundException)
            {
                // В домашних редакциях журнала сервера удалённых рабочих столов может не быть.
            }
            return result;
        }

        private sealed class Entry
        {
            private readonly Dictionary<string, string> _values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            public Entry(EventRecord record)
            {
                When = record.TimeCreated ?? DateTime.MinValue;
                foreach (XElement body in XElement.Parse(record.ToXml()).Elements().Where(e => e.Name.LocalName == "EventData" || e.Name.LocalName == "UserData"))
                    foreach (XElement item in body.Descendants().Where(e => !e.HasElements))
                        _values[item.Attribute("Name")?.Value ?? item.Name.LocalName] = item.Value;
            }

            public DateTime When { get; }

            public string this[string name] => _values.TryGetValue(name, out string value) ? value : null;
        }
    }
}
