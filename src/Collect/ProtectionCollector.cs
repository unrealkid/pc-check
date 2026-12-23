using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class ProtectionCollector
    {
        private const string DefenderScope = @"root\Microsoft\Windows\Defender";

        private static readonly Dictionary<string, string> Browsers = new Dictionary<string, string>
        {
            ["Chrome"] = @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
            ["Edge"] = @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
            [StoredText.Yandex] = @"SOFTWARE\Policies\YandexBrowser\ExtensionInstallForcelist",
            ["Brave"] = @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist",
        };

        /// <summary>Параметры, которые действительно выключают защиту. Имена других тоже начинаются с Disable, но некоторые её усиливают.</summary>
        private static readonly HashSet<string> Disabling = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable",
        };

        public static void Defender(Snapshot snapshot)
        {
            DefenderFacts facts = snapshot.Defender;
            foreach (ManagementBaseObject row in Wmi.Query("SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct", @"root\SecurityCenter2"))
            {
                string file = Environment.ExpandEnvironmentVariables(row["pathToSignedProductExe"] as string ?? "").Trim('"');
                bool active = ((Convert.ToInt32(row["productState"]) >> 12) & 0xF) == 1;
                bool builtIn = file.StartsWith("windowsdefender", StringComparison.OrdinalIgnoreCase);
                // После удаления антивируса запись о нём остаётся, поэтому проверяем и сам файл.
                if (active && !builtIn && LocalFiles.Exists(file)) facts.OtherActiveAntivirus.Add(row["displayName"] as string ?? "");
            }

            var closed = new ClosedPlaces();
            foreach (string path in new[] { @"SOFTWARE\Policies\Microsoft\Windows Defender", @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" })
                using (RegistryKey key = Hives.OpenMachine(path, closed: closed.Add))
                    foreach (string name in key?.GetValueNames() ?? new string[0])
                        if (Disabling.Contains(name) && Hives.Number(key, name, 0) == 1) facts.DisablingPolicies.Add(name);
            closed.NoteIn(snapshot, "defender");

            List<ManagementBaseObject> service = Wmi.Query("SELECT State FROM Win32_Service WHERE Name = 'WinDefend'");
            facts.Stopped = service.Count == 0 || (service[0]["State"] as string) != "Running";

            try
            {
                foreach (ManagementBaseObject row in Wmi.Query("SELECT * FROM MSFT_MpComputerStatus", DefenderScope))
                {
                    facts.Available = true;
                    facts.RealTime = (bool)row["RealTimeProtectionEnabled"];
                    facts.SignatureAgeDays = (int)Math.Min(9999, Convert.ToUInt32(row["AntivirusSignatureAge"]));
                    facts.LastQuickScan = Wmi.Date(row["QuickScanEndTime"]);
                    facts.LastFullScan = Wmi.Date(row["FullScanEndTime"]);
                }
                if (facts.Available) ReadExclusions(snapshot, facts);
                if (facts.Available) ReadThreats(facts);
            }
            catch (ManagementException error)
            {
                snapshot.Note("defender", F($"Защитник Windows не ответил: {error.Message.Trim()}"));
            }
        }

        private static void ReadExclusions(Snapshot snapshot, DefenderFacts facts)
        {
            facts.ExclusionsReadable = snapshot.Elevated;
            if (!snapshot.Elevated) return;
            foreach (ManagementBaseObject row in Wmi.Query("SELECT * FROM MSFT_MpPreference", DefenderScope))
                foreach (string property in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
                    foreach (string value in row[property] as string[] ?? new string[0])
                        facts.Exclusions.Add(property == "ExclusionExtension" ? "*." + value.TrimStart('*', '.') : value);
        }

        private static void ReadThreats(DefenderFacts facts)
        {
            var known = new Dictionary<long, Tuple<string, bool>>();
            foreach (ManagementBaseObject row in Wmi.Query("SELECT ThreatID, ThreatName, IsActive FROM MSFT_MpThreat", DefenderScope))
                known[Convert.ToInt64(row["ThreatID"])] = Tuple.Create(row["ThreatName"] as string, (bool)row["IsActive"]);
            foreach (ManagementBaseObject row in Wmi.Query("SELECT ThreatID, InitialDetectionTime, Resources FROM MSFT_MpThreatDetection", DefenderScope))
            {
                known.TryGetValue(Convert.ToInt64(row["ThreatID"]), out Tuple<string, bool> threat);
                facts.Threats.Add(new ThreatFact
                {
                    Name = threat?.Item1 ?? F($"Угроза {row["ThreatID"]}"),
                    Active = threat?.Item2,
                    When = Wmi.Date(row["InitialDetectionTime"]),
                    Resources = (row["Resources"] as string[] ?? new string[0]).ToList(),
                });
            }
        }

        public static void Settings(Snapshot snapshot)
        {
            SettingsFacts facts = snapshot.Settings;
            var closed = new ClosedPlaces();
            using (RegistryKey key = Hives.OpenMachine(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", closed: closed.Add))
            {
                facts.UacEnabled = Hives.Number(key, "EnableLUA", 1) != 0;
                facts.UacSilent = Hives.Number(key, "ConsentPromptBehaviorAdmin", 5) == 0;
            }
            foreach (string sid in Hives.OpenUsers(closed.AddUser)) UserSettings(facts, sid, closed);
            foreach (var browser in Browsers)
                using (RegistryKey key = Hives.OpenMachine(browser.Value, closed: closed.Add)) AddExtensions(facts, key, browser.Key);

            using (RegistryKey key = Hives.OpenMachine(@"SYSTEM\CurrentControlSet\Services\wuauserv", closed: closed.Add))
                facts.UpdatesDisabled = Hives.Number(key, "Start", 3) == 4;
            facts.Closed.AddRange(closed.Names);

            string hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
            if (File.Exists(hosts))
                facts.Hosts.AddRange(File.ReadAllLines(hosts).Select(l => l.Split('#')[0].Trim()).Where(l => l.Length > 0));

            Firewall(facts);
        }

        private static void UserSettings(SettingsFacts facts, string sid, ClosedPlaces closed)
        {
            using (RegistryKey key = Hives.OpenUser(sid, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", closed.Add))
            {
                if (Hives.Number(key, "DisableTaskMgr", 0) != 0) facts.BlockedTools.Add(T("Диспетчер задач"));
                if (Hives.Number(key, "DisableRegistryTools", 0) != 0) facts.BlockedTools.Add(T("Редактор реестра"));
            }
            using (RegistryKey key = Hives.OpenUser(sid, @"SOFTWARE\Policies\Microsoft\Windows\System", closed.Add))
                if (Hives.Number(key, "DisableCMD", 0) != 0) facts.BlockedTools.Add(T("Командная строка"));

            using (RegistryKey key = Hives.OpenUser(sid, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings", closed.Add))
            {
                if (Hives.Number(key, "ProxyEnable", 0) == 1 && key.GetValue("ProxyServer") is string proxy) facts.Proxies.Add(proxy);
                if (key?.GetValue("AutoConfigURL") is string script && script.Length > 0) facts.Proxies.Add(StoredText.Script + script);
            }

            using (RegistryKey key = Hives.OpenUser(sid, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", closed.Add))
                foreach (string name in key?.GetValueNames() ?? new string[0])
                    if (name.Length == 1 && key.GetValue(name) is string command)
                        facts.RunDialogHistory.Add(command.EndsWith("\\1", StringComparison.Ordinal) ? command.Substring(0, command.Length - 2) : command);

            foreach (var browser in Browsers)
                using (RegistryKey key = Hives.OpenUser(sid, browser.Value, closed.Add)) AddExtensions(facts, key, browser.Key);
        }

        private static void AddExtensions(SettingsFacts facts, RegistryKey key, string browser)
        {
            foreach (string name in key?.GetValueNames() ?? new string[0])
                facts.ForcedExtensions.Add(browser + ": " + key.GetValue(name));
        }

        private static void Firewall(SettingsFacts facts)
        {
            dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            try
            {
                int current = policy.CurrentProfileTypes;
                var profiles = new[]
                {
                    Tuple.Create(1, T("доменная сеть"), T("доменная сеть (используется сейчас)")),
                    Tuple.Create(2, T("частная сеть"), T("частная сеть (используется сейчас)")),
                    Tuple.Create(4, T("общедоступная сеть"), T("общедоступная сеть (используется сейчас)")),
                };
                foreach (var profile in profiles)
                    if (!(bool)policy.FirewallEnabled[profile.Item1])
                        facts.FirewallOff.Add((current & profile.Item1) != 0 ? profile.Item3 : profile.Item2);
            }
            finally
            {
                Marshal.FinalReleaseComObject(policy);
            }
        }

        public static void Accounts(Snapshot snapshot)
        {
            var hidden = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var closed = new ClosedPlaces();
            using (RegistryKey key = Hives.OpenMachine(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList", closed: closed.Add))
                foreach (string name in key?.GetValueNames() ?? new string[0])
                    if (Hives.Number(key, name, 1) == 0) hidden.Add(name);
            closed.NoteIn(snapshot, "accounts");

            var admins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ManagementBaseObject group in Wmi.Query("SELECT Domain, Name FROM Win32_Group WHERE LocalAccount = TRUE AND SID = 'S-1-5-32-544'"))
            {
                string query = "ASSOCIATORS OF {Win32_Group.Domain='" + group["Domain"] + "',Name='" + group["Name"] + "'} WHERE AssocClass = Win32_GroupUser ResultClass = Win32_UserAccount";
                foreach (ManagementBaseObject member in Wmi.Query(query)) admins.Add(member["SID"] as string);
            }

            snapshot.Accounts = Wmi.Query("SELECT Name, SID, Disabled, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount = TRUE").Select(r => new AccountFact
            {
                Name = r["Name"] as string,
                Sid = r["SID"] as string,
                Enabled = !(bool)r["Disabled"],
                PasswordRequired = (bool)r["PasswordRequired"],
                Admin = admins.Contains(r["SID"] as string),
                HiddenFromLogon = hidden.Contains(r["Name"] as string),
            }).ToList();
        }

        /// <summary>Windows сама записывает, какая программа и когда включала камеру и микрофон.</summary>
        public static void DeviceUse(Snapshot snapshot)
        {
            const string root = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\";
            var closed = new ClosedPlaces();
            foreach (string sid in Hives.OpenUsers(closed.AddUser))
                foreach (var device in new[] { Tuple.Create("webcam", true), Tuple.Create("microphone", false) })
                    using (RegistryKey key = Hives.OpenUser(sid, root + device.Item1, closed.Add))
                    {
                        AddDeviceUse(snapshot, key, device.Item2, n => n, closed);
                        if (key == null) continue;
                        using (RegistryKey desktop = Hives.Open(key, "NonPackaged", closed.Add))
                            AddDeviceUse(snapshot, desktop, device.Item2, n => n.Replace('#', '\\'), closed);
                    }
            closed.NoteIn(snapshot, "devices");
        }

        private static void AddDeviceUse(Snapshot snapshot, RegistryKey key, bool camera, Func<string, string> title, ClosedPlaces closed)
        {
            foreach (string name in key?.GetSubKeyNames() ?? new string[0])
                using (RegistryKey app = Hives.Open(key, name, closed.Add))
                {
                    if (!(app?.GetValue("LastUsedTimeStart") is long start) || start <= 0) continue;
                    snapshot.DeviceUse.Add(new DeviceUseFact
                    {
                        Camera = camera,
                        App = title(name),
                        LastStart = DateTime.FromFileTime(start),
                        InUse = app.GetValue("LastUsedTimeStop") is long stop && stop == 0,
                    });
                }
        }
    }
}
