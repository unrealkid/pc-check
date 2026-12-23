using System;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Какие пункты можно отметить знакомыми и что в них считается прежним.</summary>
    public class KnownRuleTests
    {
        private const string Roaming = @"C:\Users\Мария\AppData\Roaming\CustomRP\CustomRP.exe";

        private static Finding Only(Snapshot s, string check) => Assert.Single(s.Check(check).Findings, f => f.Level >= Level.Warning);

        private static Finding Autostart(string arguments = "", string name = "CustomRP", string user = null)
        {
            Snapshot s = Sample.CleanPc();
            AutostartFact entry = Sample.Autostart(name, Roaming, Sample.Unsigned(), arguments);
            entry.User = user;
            s.RunEntries.Add(entry);
            return Only(s, "run");
        }

        [Fact]
        public void Unsigned_autostart_can_be_marked_and_its_command_must_stay_the_same()
        {
            Finding plain = Autostart(), changed = Autostart("--other");
            Assert.True(plain.CanMark);
            Assert.Equal(new[] { Roaming }, plain.Identity.Files);
            Assert.Equal(plain.Identity.Subject, changed.Identity.Subject);
            Assert.NotEqual(plain.Identity.Same, changed.Identity.Same);
        }

        [Fact]
        public void Same_entry_name_of_another_person_is_another_entry() =>
            Assert.NotEqual(Autostart(user: "Мария").Identity.Subject, Autostart(user: "Пётр").Identity.Subject);

        [Fact]
        public void Suspicious_command_in_autostart_cannot_be_marked()
        {
            Snapshot s = Sample.CleanPc();
            s.RunEntries.Add(Sample.Autostart("Обновление", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Sample.Microsoft(), @"-w hidden -File C:\Users\Мария\AppData\Roaming\a.ps1"));
            Finding finding = Only(s, "run");
            Assert.Null(finding.Identity);
            Assert.False(finding.CanMark);
        }

        [Fact]
        public void Another_exclusion_makes_the_list_different()
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.Exclusions.AddRange(new[] { @"D:\Games\Shooter", @"C:\Games\Arena" });
            Finding two = Only(s, "exclusions");
            s.Defender.Exclusions.Reverse();
            Finding reordered = Only(s, "exclusions");
            s.Defender.Exclusions.Add(@"C:\Games");
            Finding three = Only(s, "exclusions");
            Assert.True(two.CanMark);
            Assert.Equal(two.Identity.Same, reordered.Identity.Same);
            Assert.Equal(two.Identity.Subject, three.Identity.Subject);
            Assert.NotEqual(two.Identity.Same, three.Identity.Same);
        }

        [Fact]
        public void Dangerous_exclusions_cannot_be_marked()
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.Exclusions.Add(@"C:\");
            Finding finding = Only(s, "exclusions");
            Assert.Equal(Level.Danger, finding.Level);
            Assert.False(finding.CanMark);
        }

        private static Finding Threat(string name, params string[] resources)
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.Threats.Add(new ThreatFact { Name = name, Active = true, When = Sample.Now.AddDays(-2), Resources = resources.ToList() });
            return Only(s, "threats");
        }

        [Fact]
        public void Unwanted_program_is_known_by_its_files_which_are_never_opened()
        {
            Finding finding = Threat("PUABundler:Win32/OfferCore", @"file:_D:\Trainer.exe", @"webfile:_D:\Trainer.exe|https://example.org/a.exe|pid:7312,ProcessStart:134", @"containerfile:_C:\Загрузки\набор.zip", @"file:_C:\Загрузки\набор.zip->setup.exe");
            Assert.True(finding.CanMark);
            Assert.True(finding.Identity.WithoutOpening);
            Assert.Equal(new[] { @"C:\Загрузки\набор.zip", @"D:\Trainer.exe" }, finding.Identity.Files);
        }

        [Theory]
        [InlineData(@"regkey:_HKLM\SOFTWARE\Offer")]
        [InlineData(@"file:_C:\a.txt:hidden.exe")]
        [InlineData("process:_pid:7312,ProcessStart:134365689853921873")]
        public void Unwanted_program_outside_plain_files_cannot_be_marked(string place) =>
            Assert.False(Threat("PUABundler:Win32/OfferCore", @"file:_D:\Trainer.exe", place).CanMark);

        [Fact]
        public void Trojan_cannot_be_marked() => Assert.False(Threat("Trojan:Win32/Agent", @"file:_D:\a.exe").CanMark);

        [Fact]
        public void Foreign_library_is_known_only_inside_the_same_program()
        {
            Snapshot s = Sample.CleanPc();
            const string blur = @"C:\Users\Мария\Downloads\Blur\ExplorerBlurMica.dll";
            FileFacts library = Sample.Unsigned(), explorer = Sample.Microsoft();
            library.Path = blur;
            explorer.Path = @"C:\Windows\explorer.exe";
            var fact = new MemoryFact { Program = explorer };
            fact.Libraries.Add(library);
            s.Memory.Add(fact);
            Finding finding = Only(s, "memory");
            Assert.True(finding.CanMark);
            Assert.Equal(new[] { blur }, finding.Identity.Files);
            Assert.Contains("explorer.exe", finding.Identity.Subject);
        }

        [Fact]
        public void Remote_access_and_switched_off_protection_cannot_be_marked()
        {
            Snapshot s = Sample.CleanPc();
            s.RemoteDesktop.Enabled = true;
            s.Settings.FirewallOff.Add("Публичная");
            s.Settings.UpdatesDisabled = true;
            s.Sessions.Add(new SessionFact { Id = 2, User = "Мария", Remote = true });
            s.Connections.Add(new ConnectionFact { Listening = true, LocalPort = 22, LocalAddress = "0.0.0.0", ProcessId = 700 });
            foreach (string check in new[] { "remote-desktop", "firewall", "restrictions", "sessions", "remote-ports" })
                Assert.False(Only(s, check).CanMark, check);
        }

        [Fact]
        public void Marked_finding_leaves_the_verdict_but_stays_in_the_report()
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.Exclusions.Add(@"D:\Games\Shooter");
            ScanReport report = s.Report();
            Assert.Equal("Есть что проверить: 1", ReportText.Verdict(report));

            CheckResult result = report.Results.Single(r => r.Id == "exclusions");
            result.Accept(result.Findings[0], new KnownMark { When = Sample.Now });
            Assert.Equal(Level.Info, result.Level);
            Assert.Equal("Найдено только знакомое вам", ReportText.Verdict(report));
            Assert.Contains("Отмечено вами как знакомое: 1", ReportText.Explanation(report));
            string text = ReportText.Build(report);
            Assert.Contains("У антивируса есть исключения: 1", text);
            Assert.Contains("Вы отметили это знакомым: 21.12.2026", text);

            result.Release(result.Findings[0]);
            Assert.Equal("Есть что проверить: 1", ReportText.Verdict(report));
        }
    }

    /// <summary>Хранение отметок: настоящие файлы во временной папке, папка администратора подставная.</summary>
    public sealed class KnownStoreTests : IDisposable
    {
        private readonly string _home = Path.Combine(Path.GetTempPath(), "PcCheckKnown" + Guid.NewGuid().ToString("N"));
        private readonly string _own, _shared, _file;
        private bool _trusted = true;

        public KnownStoreTests()
        {
            _own = Path.Combine(_home, "свои");
            _shared = Path.Combine(_home, "общие");
            Directory.CreateDirectory(_home);
            _file = Path.Combine(_home, "программа.exe");
            File.WriteAllText(_file, "первая");
        }

        public void Dispose() => Directory.Delete(_home, true);

        private KnownStore Store => new KnownStore(_own, _shared, _ => _trusted, folder => Directory.CreateDirectory(folder));

        private Finding Entry(string command = "программа.exe", string subject = "Run|CustomRP", Level level = Level.Warning) =>
            new Finding { Level = level, Title = "CustomRP: подозрительный автозапуск", Why = "Программа не подписана", Identity = new Identity(subject, command) { Files = new[] { _file } } };

        private static CheckResult Result(params Finding[] findings)
        {
            var result = new CheckResult { Id = "run" };
            result.Findings.AddRange(findings);
            result.Settle();
            return result;
        }

        private void Mark(Finding finding, bool full = false)
        {
            CheckResult result = Result(finding);
            result.Accept(finding, Store.Remember(result, finding, full));
        }

        /// <summary>Как в следующий раз: программа запущена заново и читает отметки с диска.</summary>
        private Finding Next(Finding finding, bool full = false)
        {
            KnownStore store = Store;
            store.Load(full);
            store.Apply(Result(finding));
            return finding;
        }

        [Fact]
        public void Marked_goes_away_after_restart_and_its_neighbour_stays()
        {
            Mark(Entry());
            Finding known = Entry(), other = Entry(subject: "Run|Чужая");
            CheckResult result = Result(known, other);
            KnownStore store = Store;
            store.Load(false);
            store.Apply(result);
            Assert.NotNull(known.Mark);
            Assert.Equal(Level.Info, known.Level);
            Assert.Null(other.Mark);
            Assert.Null(other.Returned);
            Assert.Equal(Level.Warning, result.Level);
            Assert.Same(other, result.Findings[0]);
        }

        [Fact]
        public void Mark_of_one_check_says_nothing_to_another()
        {
            Mark(Entry());
            Finding finding = Entry();
            var result = new CheckResult { Id = "tasks" };
            result.Findings.Add(finding);
            KnownStore store = Store;
            store.Load(false);
            store.Apply(result);
            Assert.Null(finding.Mark);
        }

        [Fact]
        public void Replaced_file_returns_even_with_the_same_size_and_time()
        {
            DateTime time = File.GetLastWriteTimeUtc(_file);
            Mark(Entry());
            File.WriteAllText(_file, "вторая");
            File.SetLastWriteTimeUtc(_file, time);
            Finding finding = Next(Entry());
            Assert.Null(finding.Mark);
            Assert.Equal(Level.Warning, finding.Level);
            Assert.Contains("но с тех пор файл изменился", finding.Reason);

            File.WriteAllText(_file, "первая");
            Assert.NotNull(Next(Entry()).Mark);
        }

        [Fact]
        public void Changed_command_returns_and_can_be_marked_again()
        {
            Mark(Entry());
            Finding finding = Next(Entry("программа.exe --other"));
            Assert.Null(finding.Mark);
            Assert.Contains("но с тех пор запись изменилась", finding.Reason);
            Mark(finding);
            Assert.Null(finding.Returned);
            Assert.NotNull(Next(Entry("программа.exe --other")).Mark);
        }

        [Fact]
        public void Unreadable_file_is_not_taken_for_the_same_one()
        {
            Mark(Entry());
            using (new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Finding locked = Next(Entry());
                Assert.Null(locked.Mark);
                Assert.Contains("не удалось проверить", locked.Reason);
            }
            File.Delete(_file);
            Assert.Null(Next(Entry()).Mark);
            Assert.Throws<IOException>(() => Mark(Entry()));
        }

        [Fact]
        public void Danger_is_never_hidden()
        {
            Mark(Entry());
            Finding finding = Next(Entry(level: Level.Danger));
            Assert.Null(finding.Mark);
            Assert.Equal(Level.Danger, finding.Level);
            Assert.Throws<InvalidOperationException>(() => Mark(finding));
        }

        [Fact]
        public void Full_check_trusts_only_the_list_of_the_administrator()
        {
            Mark(Entry());
            Assert.Null(Next(Entry(), full: true).Mark);
            Mark(Entry(), full: true);
            Assert.NotNull(Next(Entry(), full: true).Mark);
        }

        [Fact]
        public void Mark_of_the_full_check_works_in_the_ordinary_one_but_is_removed_only_by_administrator()
        {
            Mark(Entry(), full: true);
            Finding finding = Next(Entry());
            Assert.True(finding.Mark.Full);
            Assert.Throws<UnauthorizedAccessException>(() => Store.Forget(finding.Mark, false));
            Assert.NotNull(Next(Entry()).Mark);
            Store.Forget(finding.Mark, true);
            Assert.Null(Next(Entry()).Mark);
        }

        [Fact]
        public void List_that_anyone_could_write_is_ignored_and_reported()
        {
            Mark(Entry(), full: true);
            Mark(Entry(subject: "Run|Своя"));
            _trusted = false;
            Assert.Throws<InvalidDataException>(() => Store.Load(true));

            KnownStore store = Store;
            Assert.Contains("мог подменить", Assert.Throws<InvalidDataException>(() => store.Load(false)).Message);
            Finding shared = Entry(), own = Entry(subject: "Run|Своя");
            store.Apply(Result(shared, own));
            Assert.Null(shared.Mark);
            Assert.NotNull(own.Mark);
        }

        [Theory]
        [InlineData("чужой файл")]
        [InlineData("Проверка ПК, отмеченное знакомым, 1\nне дата\trun")]
        [InlineData("")]
        public void Damaged_list_is_reported_and_starts_over(string text)
        {
            Directory.CreateDirectory(_own);
            File.WriteAllText(Path.Combine(_own, "знакомое.txt"), text);
            Assert.Contains("испорчен", Assert.Throws<InvalidDataException>(() => Store.Load(false)).Message);
            Mark(Entry());
            Assert.NotNull(Next(Entry()).Mark);
        }

        [Fact]
        public void Failed_save_leaves_the_warning()
        {
            File.WriteAllText(_own, "здесь должна быть папка");
            Finding finding = Entry();
            Assert.ThrowsAny<IOException>(() => Mark(finding));
            Assert.Null(finding.Mark);
            Assert.Equal(Level.Warning, finding.Level);
        }

        [Fact]
        public void Removed_mark_brings_the_warning_back_and_keeps_the_others()
        {
            Finding first = Entry(), second = Entry(subject: "Run|Вторая");
            Mark(first);
            Mark(second);
            Store.Forget(first.Mark, false);
            Finding again = Next(Entry());
            Assert.Null(again.Mark);
            Assert.Null(again.Returned);
            Assert.NotNull(Next(Entry(subject: "Run|Вторая")).Mark);
        }

        [Fact]
        public void Two_commands_of_one_task_are_marked_separately()
        {
            Mark(Entry("a"));
            Finding a = Entry("a"), b = Entry("b");
            KnownStore store = Store;
            store.Load(false);
            store.Apply(Result(a, b));
            Assert.NotNull(a.Mark);
            Assert.Null(b.Mark);
            Assert.Null(b.Returned);
            Mark(Entry("b"));
            Assert.NotNull(Next(Entry("a")).Mark);
            Assert.NotNull(Next(Entry("b")).Mark);
        }

        [Fact]
        public void Command_itself_is_not_written_down()
        {
            Mark(Entry("программа.exe --password СЕКРЕТ"));
            string text = File.ReadAllText(Path.Combine(_own, "знакомое.txt"));
            Assert.Contains("CustomRP", text);
            Assert.DoesNotContain("СЕКРЕТ", text);
        }

        private Finding Unwanted()
        {
            Finding finding = Entry();
            finding.Identity.WithoutOpening = true;
            return finding;
        }

        [Fact]
        public void File_the_antivirus_dislikes_is_compared_without_opening()
        {
            using (new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Mark(Unwanted());
                Assert.NotNull(Next(Unwanted()).Mark);
            }
            File.AppendAllText(_file, "!");
            Assert.Contains("файл изменился", Next(Unwanted()).Reason);

            File.Delete(_file);
            Mark(Unwanted());
            Assert.NotNull(Next(Unwanted()).Mark);
            File.WriteAllText(_file, "вернулся");
            Assert.Null(Next(Unwanted()).Mark);
        }
    }
}
