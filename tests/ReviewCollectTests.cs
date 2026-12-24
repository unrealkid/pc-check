using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Сбой одного источника не отнимает остальные и не выдаётся за хорошую или плохую новость.</summary>
    public class ReviewCollectTests : IDisposable
    {
        private readonly string _home = Path.Combine(Path.GetTempPath(), "PcCheck.Tests " + Guid.NewGuid());

        public ReviewCollectTests() => Directory.CreateDirectory(_home);

        public void Dispose() => Directory.Delete(@"\\?\" + _home, true);

        private string At(string name) => Path.Combine(_home, name);

        private static string Explorer => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");

        [Fact]
        public void Computer_without_security_center_still_shows_the_rest()
        {
            var asked = new List<string>();
            var s = new Snapshot();
            ProtectionCollector.Defender(s, (query, scope) =>
            {
                asked.Add(query);
                if (scope.EndsWith("SecurityCenter2", StringComparison.Ordinal)) throw new ManagementException("Недопустимое пространство имён");
                return new List<ManagementBaseObject>();
            });
            Assert.Contains("Недопустимое пространство имён", s.Defender.OthersUnread);
            Assert.True(s.Defender.Stopped);
            Assert.Contains(asked, q => q.Contains("MSFT_MpComputerStatus"));
            Assert.Contains("Недопустимое пространство имён", s.Check("antivirus").Gap);
        }

        [Theory]
        [InlineData(null, true)]
        [InlineData("Kaspersky", false)]
        public void Silence_of_defender_is_a_gap_only_when_nobody_replaced_it(string other, bool gap)
        {
            var s = new Snapshot();
            if (other != null) s.Defender.OtherActiveAntivirus.Add(other);
            ProtectionCollector.Defender(s, (query, scope) =>
            {
                if (scope.EndsWith("Defender", StringComparison.Ordinal)) throw new COMException("Сервер RPC недоступен", unchecked((int)0x800706BA));
                return new List<ManagementBaseObject>();
            });
            Assert.Equal(gap, s.Partial.ContainsKey("defender"));
            if (!gap) Assert.Null(s.Check("antivirus").Gap);
        }

        [Fact]
        public async Task Watch_does_not_judge_defender_without_the_list_of_antiviruses()
        {
            Snapshot s = await new Scanner(_home).SetupAsync(TimeSpan.FromMinutes(1));
            Assert.Equal(s.Defender.OthersUnread != null, s.Failed.ContainsKey("defender"));
        }

        [Theory]
        [InlineData("Stopped", true)]
        [InlineData(null, true)]
        [InlineData("Running", false)]
        public void Stopped_firewall_service_is_a_switched_off_firewall(string service, bool stopped)
        {
            Snapshot s = Sample.CleanPc();
            ProtectionCollector.Firewall(s.Settings, service);
            Assert.Equal(stopped, s.Settings.FirewallStopped);
            if (stopped) Assert.Equal(Level.Warning, s.Check("firewall").Level);
        }

        [Fact]
        public void Hosts_is_read_from_the_folder_windows_uses()
        {
            File.WriteAllText(At("hosts"), "# заметка\r\n203.0.113.9 online.sberbank.ru # подмена\r\n");
            var moved = new SettingsFacts();
            ProtectionCollector.Hosts(moved, _home + "\\");
            Assert.Equal(At("hosts"), moved.HostsMoved);
            Assert.Equal(new[] { "203.0.113.9 online.sberbank.ru" }, moved.Hosts);

            var usual = new SettingsFacts();
            ProtectionCollector.Hosts(usual, @"%SystemRoot%\System32\drivers\etc");
            Assert.Null(usual.HostsMoved);
            ProtectionCollector.Hosts(new SettingsFacts(), At("нет такой папки"));
        }

        [Fact]
        public void Closed_hosts_is_not_an_empty_one()
        {
            using (new FileStream(At("hosts"), FileMode.Create, FileAccess.Write, FileShare.None))
                Assert.Throws<IOException>(() => ProtectionCollector.Hosts(new SettingsFacts(), _home));
            Assert.Throws<IOException>(() => ProtectionCollector.Hosts(new SettingsFacts(), @"\\server\share"));
        }

        [Fact]
        public void Settings_of_this_computer_are_read_in_separate_steps()
        {
            var s = new Snapshot();
            ProtectionCollector.Settings(s);
            ProtectionCollector.Hosts(s);
            ProtectionCollector.Firewall(s);
            Assert.False(s.Settings.FirewallStopped);
            Assert.Null(s.Settings.HostsMoved);
        }

        /// <summary>Прежнее чтение через WScript.Shell теряло буквы, которых нет в кодовой странице Windows.</summary>
        [Fact]
        public void Shortcut_keeps_letters_of_any_script()
        {
            string target = At("Программа 漢字 ŋ Ω.exe"), folder = At("Автозагрузка");
            Directory.CreateDirectory(folder);
            File.Copy(typeof(ReviewCollectTests).Assembly.Location, target);
            Shortcut.Create(Path.Combine(folder, "Ярлык ŋ.lnk"), target, "проверка");
            AutostartFact entry = Assert.Single(Folder(folder));
            Assert.Equal(target, entry.File.Path);
            Assert.Equal(Signature.NotSigned, entry.File.Signature);
            Assert.False(entry.Disabled);
        }

        [Fact]
        public void Shortcut_gives_its_arguments_and_the_folders_of_its_owner()
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            dynamic link = shell.CreateShortcut(At("a.lnk"));
            link.TargetPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            link.Arguments = @"/c %APPDATA%\run.bat";
            link.Save();
            Marshal.FinalReleaseComObject(link);
            Marshal.FinalReleaseComObject(shell);
            var found = new List<AutostartFact>();
            AutostartCollector.AddFolder(found, _home, new Snapshot(), @"C:\Users\Другой", new HashSet<string>());
            Assert.Equal("\"" + Path.Combine(Environment.SystemDirectory, "cmd.exe") + "\" /c C:\\Users\\Другой\\AppData\\Roaming\\run.bat", Assert.Single(found).Command, true);
        }

        [Fact]
        public void Startup_folder_on_another_computer_is_a_gap()
        {
            const string folder = @"\\server.example\Startup";
            var snapshot = new Snapshot();
            AutostartCollector.AddFolder(new List<AutostartFact>(), folder, snapshot, null, new HashSet<string>());
            Assert.Contains(folder, snapshot.Closed.Keys);
            Assert.Contains(folder, snapshot.Partial["run"]);
        }

        [Fact]
        public void Broken_shortcut_is_a_gap_and_not_an_unsigned_program()
        {
            File.WriteAllText(At("сломан.lnk"), "это не ярлык");
            var s = Sample.CleanPc();
            s.RunEntries = Folder(_home);
            Assert.Single(s.RunEntries);
            CheckResult result = s.Check("run");
            Assert.Empty(result.Findings);
            Assert.Contains("сломан.lnk", result.Gap);
        }

        [Fact]
        public void File_switched_off_in_the_task_manager_stays_in_the_list()
        {
            File.WriteAllText(At("a.bat"), "");
            File.WriteAllText(At("b.bat"), "");
            List<AutostartFact> found = Folder(_home, "A.BAT");
            Assert.Equal(new[] { true, false }, found.OrderBy(e => e.Name).Select(e => e.Disabled));
        }

        private static List<AutostartFact> Folder(string path, params string[] off)
        {
            var found = new List<AutostartFact>();
            AutostartCollector.AddFolder(found, path, new Snapshot(), null, new HashSet<string>(off, StringComparer.OrdinalIgnoreCase));
            AutostartCollector.Resolve(found, new FileInspector());
            AutostartCollector.NoteUnreadShortcuts(found);
            return found;
        }

        [Fact]
        public void Switched_off_entries_of_this_computer_are_marked()
        {
            var s = new Snapshot();
            AutostartCollector.RunEntries(s, new FileInspector());
            using (RegistryKey approved = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"))
                foreach (AutostartFact entry in s.RunEntries.Where(e => e.Location == @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" && e.User == System.Security.Principal.WindowsIdentity.GetCurrent().User.Value))
                    Assert.Equal(approved?.GetValue(entry.Name) is byte[] state && (state[0] & 1) == 1, entry.Disabled);
        }

        [Fact]
        public void File_behind_a_very_long_path_is_seen_with_its_signature()
        {
            string folder = @"\\?\" + _home;
            for (int i = 0; i < 6; i++) Directory.CreateDirectory(folder += "\\" + new string((char)('a' + i), 60));
            string plain = folder.Substring(4) + @"\explorer.exe";
            Assert.True(plain.Length > 300);
            File.Copy(Explorer, folder + @"\explorer.exe");
            File.Copy(typeof(ReviewCollectTests).Assembly.Location, folder + @"\своя.exe");

            var files = new FileInspector();
            FileFacts signed = files.Get(plain), own = files.Get(folder.Substring(4) + @"\своя.exe"), missing = files.Get(folder.Substring(4) + @"\нет.exe");
            Assert.True(signed.ByMicrosoft, signed.Signature + " " + signed.Signer);
            Assert.Equal(plain, signed.Path);
            Assert.NotNull(signed.Description);
            Assert.Equal(Signature.NotSigned, own.Signature);
            Assert.False(missing.Exists || missing.Unreadable);
            Assert.True(LocalFiles.Exists(plain));
            Assert.NotNull(FileInspector.Stamp(plain));
            Assert.False(MinerWords.AreIn(plain));
            Assert.Equal(FilePrint.Of(Explorer), FilePrint.Of(plain));
        }

        [Fact]
        public void Path_windows_refuses_to_look_at_is_not_a_missing_file()
        {
            FileFacts odd = new FileInspector().Get(@"C:\Windows\a<b.exe");
            Assert.True(odd.Unreadable && odd.Unverified);
            Assert.False(odd.Unsigned);
        }

        [Fact]
        public void Journal_that_refuses_leaves_a_gap_and_does_not_stop_the_step()
        {
            var s = new Snapshot();
            Assert.Empty(JournalCollector.Read(s, "rdplog", "System", "(EventID=", null, 1000));
            Assert.Contains("System", s.Partial["rdplog"]);
            Assert.Empty(JournalCollector.Read(s, "systemlog", "Нет такого журнала", "(EventID=1)", null, 1000));
            Assert.False(s.Partial.ContainsKey("systemlog"));
        }

        [Fact]
        public void One_bad_record_is_skipped_and_counted()
        {
            var s = new Snapshot();
            var result = new List<int>();
            int at = 0;
            JournalCollector.Take(s, "security", result, () => ++at > 5 ? null : new MemoryStream(), r => at == 2 ? throw new System.Xml.XmlException() : at, 100);
            Assert.Equal(new[] { 1, 3, 4, 5 }, result);
            Assert.EndsWith(": 1", s.Partial["security"]);

            result.Clear();
            at = 0;
            Assert.Throws<EventLogException>(() => JournalCollector.Take(s, "security", result, () => ++at > 2 ? throw new EventLogException("обрыв") : new MemoryStream(), r => at, 100));
            Assert.Equal(new[] { 1, 2 }, result);
        }

        /// <summary>Имя выбирает тот, кто подбирает пароль: недопустимым знаком он не должен спрятать попытку.</summary>
        [Theory]
        [InlineData("&#x1;")]
        [InlineData("\u0001")]
        [InlineData("&#xFFFF;")]
        public void Record_with_a_forbidden_character_is_read(string odd)
        {
            var entry = new JournalCollector.Entry(Sample.Now, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System/><EventData><Data Name='TargetUserName'>ad" + odd + "min</Data>\r\n<Data Name='IpAddress'>203.0.113.9</Data></EventData></Event>");
            Assert.StartsWith("ad", entry["TargetUserName"]);
            Assert.EndsWith("min", entry["TargetUserName"]);
            Assert.Equal("203.0.113.9", entry["IpAddress"]);
        }

        [Fact]
        public async Task Slow_step_is_waited_for_while_files_are_being_read_and_a_stuck_one_is_not()
        {
            var files = new FileInspector();
            var scanner = new Scanner(_home, files) { StepLimit = TimeSpan.FromMilliseconds(1500) };
            bool finished = false;
            await scanner.RunSteps(null, CancellationToken.None, new KeyValuePair<string, Action>("работает", () =>
            {
                for (int i = 0; i < 20; i++)
                {
                    files.Get(At(i + ".exe"));
                    Thread.Sleep(100);
                }
                finished = true;
            }));
            Assert.True(finished);

            var release = new ManualResetEventSlim();
            bool waited = false;
            await scanner.RunSteps(null, CancellationToken.None, new KeyValuePair<string, Action>("завис", () =>
            {
                release.Wait(TimeSpan.FromSeconds(20));
                waited = true;
            }));
            Assert.False(waited);
            release.Set();
        }

        [Fact]
        public void Proxy_of_windows_services_is_asked_without_failure() => SystemProxy.Read();
    }
}
