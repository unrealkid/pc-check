using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>История компьютера: что в неё попадает, что считается тревожным и что было без хозяина.</summary>
    public sealed class PastRuleTests
    {
        private static readonly DateTime Now = Sample.Now;

        private static JournalFact Fact(JournalKind kind, DateTime when, string user = null, string address = null, string text = null) =>
            new JournalFact { Kind = kind, When = when, User = user, Address = address, Text = text };

        private static List<PastEvent> Past(params JournalFact[] facts) => Past(s => s.AddJournal(facts.ToList()));

        private static List<PastEvent> Past(Action<Snapshot> fill)
        {
            Snapshot s = Sample.CleanPc();
            fill(s);
            return Timeline.Build(s);
        }

        [Fact]
        public void Usual_day_has_nothing_to_worry_about()
        {
            List<PastEvent> events = Past(
                Fact(JournalKind.PowerOn, Now.AddHours(-8)), Fact(JournalKind.LocalLogon, Now.AddHours(-7.9), "Мария"), Fact(JournalKind.Sleep, Now.AddHours(-3)),
                Fact(JournalKind.Wake, Now.AddHours(-1), text: "Кнопка питания"), Fact(JournalKind.PowerOff, Now.AddHours(-20)), Fact(JournalKind.ProtectionOn, Now.AddHours(-7.8)),
                Fact(JournalKind.NetworkLogon, Now.AddHours(-2), "Мария", "192.168.1.7"));
            Assert.Equal(7, events.Count);
            Assert.All(events, e => Assert.Equal(Level.Info, e.Level));
            Assert.Equal(events.OrderByDescending(e => e.When), events);
        }

        [Theory]
        [InlineData(JournalKind.RemoteDesktopLogon, "203.0.113.9", null, Level.Warning)]
        [InlineData(JournalKind.NetworkLogon, "203.0.113.9", null, Level.Warning)]
        [InlineData(JournalKind.FailedLogon, "203.0.113.9", null, Level.Warning)]
        [InlineData(JournalKind.FailedLogon, "192.168.1.7", null, Level.Info)]
        [InlineData(JournalKind.LogCleared, null, "Security", Level.Danger)]
        [InlineData(JournalKind.LogCleared, null, "Setup", Level.Warning)]
        [InlineData(JournalKind.AccountCreated, null, "Мария", Level.Warning)]
        [InlineData(JournalKind.AdminAdded, null, "Мария", Level.Warning)]
        [InlineData(JournalKind.ProtectionOff, null, null, Level.Warning)]
        [InlineData(JournalKind.ExclusionAdded, null, @"C:\", Level.Danger)]
        [InlineData(JournalKind.ExclusionAdded, null, @"D:\Games\Mods", Level.Warning)]
        [InlineData(JournalKind.Crash, null, null, Level.Info)]
        public void Every_event_has_its_weight(JournalKind kind, string address, string text, Level expected)
        {
            PastEvent past = Assert.Single(Past(Fact(kind, Now.AddDays(-1), "Гость", address, text)));
            Assert.Equal(expected, past.Level);
            Assert.False(string.IsNullOrWhiteSpace(past.Title));
        }

        [Fact]
        public void One_remote_logon_written_twice_is_one_line()
        {
            DateTime when = Now.AddHours(-5);
            Assert.Single(Past(Fact(JournalKind.RemoteDesktopLogon, when, "Мария", "203.0.113.9"), Fact(JournalKind.RemoteDesktopLogon, when.AddSeconds(2), @"DOM-PC\Мария", "203.0.113.9")));
            Assert.Equal(2, Past(Fact(JournalKind.RemoteDesktopLogon, when, "Мария", "203.0.113.9"), Fact(JournalKind.RemoteDesktopLogon, when.AddMinutes(30), "Мария", "203.0.113.9")).Count);
        }

        [Fact]
        public void Guessing_of_passwords_is_one_line_a_day()
        {
            PastEvent guess = Assert.Single(Past(Enumerable.Range(0, 40).Select(i => Fact(JournalKind.FailedLogon, Now.AddHours(-3).AddSeconds(i), i % 2 == 0 ? "admin" : "root", "192.168.1.66")).ToArray()));
            Assert.Equal(Level.Warning, guess.Level);
            Assert.Contains("40", guess.Title);
            Assert.Contains("admin", guess.Detail);
            Assert.Contains("root", guess.Detail);
        }

        [Fact]
        public void Only_what_began_during_absence_was_without_owner()
        {
            DateTime left = Now.AddHours(-3), back = Now.AddHours(-1);
            List<PastEvent> events = Past(s =>
            {
                s.Watch.Days[0].Absences.Add(new Absence { From = left, To = back, Locked = true });
                s.AddJournal(new List<JournalFact> { Fact(JournalKind.Wake, left.AddMinutes(-1)), Fact(JournalKind.Wake, left.AddMinutes(1)), Fact(JournalKind.Wake, back) });
            });
            Assert.Equal(new[] { left.AddMinutes(1) }, events.Where(e => e.WithoutOwner).Select(e => e.When));
            PastEvent absence = Assert.Single(events, e => e.Until == back);
            Assert.Contains("заблокирован", absence.Title);
        }

        [Theory]
        [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", Level.Info, true)]
        [InlineData(@"C:\Windows\System32\svchost.exe", Level.Info, true)]
        [InlineData(@"C:\Users\Мария\AppData\Roaming\svchost.exe", Level.Danger, false)]
        [InlineData(@"D:\Games\xmrig.exe", Level.Danger, false)]
        [InlineData(@"C:\Users\Мария\Downloads\photo.jpg.exe", Level.Danger, false)]
        [InlineData(@"C:\Users\Мария\Downloads\AnyDesk.exe", Level.Warning, false)]
        public void Launches_stand_out_only_when_strange(string path, Level level, bool ordinary)
        {
            PastEvent launch = Assert.Single(Past(s => s.Launches.Add(new LaunchFact { Name = Judgement.FileName(path), Path = path, When = Now.AddDays(-2), Source = "Prefetch" })));
            Assert.Equal(level, launch.Level);
            Assert.Equal(ordinary, launch.Ordinary);
        }

        [Fact]
        public void Launch_seen_by_the_watch_is_not_repeated()
        {
            const string path = @"C:\Program Files\Notes\notes.exe";
            List<PastEvent> events = Past(s =>
            {
                s.Watch.Days[0].Programs.Add(new WatchedProgram { Path = path, First = Now.AddHours(-2), Last = Now.AddHours(-1), Starts = 2 });
                s.Launches.Add(new LaunchFact { Name = "NOTES.EXE", Path = path, When = Now.AddHours(-1) });
                s.Launches.Add(new LaunchFact { Name = "NOTES.EXE", Path = path, When = Now.AddDays(-3) });
            });
            Assert.Equal(new[] { Now.AddHours(-2), Now.AddDays(-3) }, events.Select(e => e.When));
        }

        [Fact]
        public void Switched_off_protection_is_told_once()
        {
            DateTime when = Now.AddHours(-1);
            Action<Snapshot, string> both = (s, subject) =>
            {
                s.Watch.Days[0].Episodes.Add(new Episode { Kind = EpisodeKind.Protection, Subject = subject, Detail = "", From = when.AddMinutes(2), To = when.AddMinutes(2) });
                s.AddJournal(new List<JournalFact> { Fact(JournalKind.ProtectionOff, when) });
            };
            Assert.Single(Past(s => both(s, "")));
            Assert.Equal(2, Past(s => both(s, @"D:\Games")).Count);
        }

        [Theory]
        [InlineData(true, true)]
        [InlineData(false, false)]
        public void Gaps_in_the_logs_are_named(bool admin, bool security)
        {
            Snapshot s = Sample.CleanPc();
            s.Elevated = admin;
            s.Note("systemlog", "Не прочитано записей журнала: 3");
            s.Note("security", "Журнал безопасности Windows пуст или выключен");
            s.Note("network", "Соединения прочитаны не все");
            var state = new Ui.PastState();
            state.Fill(s, new List<PastEvent>());
            string note = state.Note.Replace('\u00a0', ' ');
            Assert.Contains("записей журнала: 3", note);
            Assert.DoesNotContain("оединения", note);
            // Без прав администратора о журнале безопасности сказано отдельно и другими словами.
            Assert.Equal(security, note.Contains("безопасности"));
        }

        [Theory]
        [InlineData("Microsoft Windows", true)]
        [InlineData("Microsoft Corporation", true)]
        [InlineData("Microsoft Windows Hardware Compatibility Publisher", false)]
        [InlineData("Intel Corporation", false)]
        public void Driver_of_another_company_is_not_a_file_of_microsoft(string signer, bool expected) =>
            Assert.Equal(expected, new FileFacts { Exists = true, Signature = Signature.Valid, Signer = signer }.ByMicrosoft);

        [Fact]
        public void Old_events_are_left_out()
        {
            Assert.Empty(Past(Fact(JournalKind.LogCleared, Now.AddDays(-Timeline.Days - 1), text: "Security")));
            Assert.Single(Past(Fact(JournalKind.LogCleared, Now.AddDays(-Timeline.Days + 1), text: "Security")));
        }

        [Theory]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Games\Моды = 0x0", @"C:\Games\Моды")]
        [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes\miner.exe = 0x0", "miner.exe")]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions\.exe = 0x0", "*.exe")]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions\exe = 0x0", "*.exe")]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Features\ToastOrSsoTrigger = 0x1", null)]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\WdConfigHash = 0x52CD0E08", null)]
        [InlineData("", null)]
        [InlineData(null, null)]
        public void Exclusion_is_told_from_other_settings(string setting, string expected) => Assert.Equal(expected, JournalCollector.ExclusionIn(setting));

        [Theory]
        [InlineData("report.pdf.exe", false, Trait.DoubleExtension)]
        [InlineData("report.pdf.exe", true, Trait.None)]
        [InlineData("report-2.0.exe", false, Trait.None)]
        [InlineData(@"D:\Мои программы\calc-test.exe", false, Trait.None)]
        [InlineData(@"C:\Windows\SysWOW64\svchost.exe", false, Trait.None)]
        [InlineData(@"C:\Windows.old\Windows\System32\svchost.exe", false, Trait.None)]
        [InlineData(@"C:\ProgramData\lsass.exe", false, Trait.FakeSystem)]
        [InlineData(@"D:\Tools\xmrig.exe", true, Trait.Miner)]
        public void Traits_do_not_blame_ordinary_programs(string path, bool signed, Trait expected) =>
            Assert.Equal(expected, Traits.Of(path, signed ? Sample.Signed("Someone") : Sample.Unsigned()));

        [Fact]
        public void Words_inside_and_hidden_file_are_traits_only_without_signature()
        {
            foreach (bool signed in new[] { false, true })
            {
                FileFacts words = signed ? Sample.Signed("Someone") : Sample.Unsigned(), hidden = signed ? Sample.Signed("Someone") : Sample.Unsigned();
                words.MinerInside = hidden.HiddenFile = true;
                Assert.Equal(signed ? Trait.None : Trait.MinerInside, Traits.Of(@"D:\Tools\helper.exe", words));
                Assert.Equal(signed ? Trait.None : Trait.HiddenFile, Traits.Of(@"C:\Users\Мария\AppData\Local\Temp\helper.exe", hidden));
                Assert.Equal(Trait.None, Traits.Of(@"C:\Program Files\Helper\helper.exe", hidden));
            }
        }

        [Fact]
        public void Renamed_miner_is_found_among_running_programs()
        {
            Snapshot s = Sample.CleanPc();
            ProcessFact process = Sample.Process(4000, @"D:\Tools\helper.exe", Sample.Unsigned());
            s.Processes.Add(process);
            Assert.DoesNotContain(s.Check("miner-programs").Findings, f => f.FilePath == process.Path);
            process.File.MinerInside = true;
            Finding finding = Assert.Single(s.Check("miner-programs").Findings, f => f.FilePath == process.Path);
            Assert.Equal(Level.Warning, finding.Level);
            Assert.True(finding.CanMark);
        }
    }
}
