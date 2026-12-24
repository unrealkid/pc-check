using System;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Как новые сведения сборщиков выглядят в отчёте.</summary>
    public class ReviewCollectRuleTests
    {
        private const string Public = @"C:\Users\Public\a.exe";

        [Fact]
        public void Unknown_antivirus_list_is_a_gap_but_does_not_hide_a_stopped_defender()
        {
            Snapshot s = Sample.CleanPc();
            s.Defender.OthersUnread = "причина";
            CheckResult on = s.Check("antivirus");
            Assert.Equal(Level.Skipped, on.Level);
            Assert.False(on.Blind);
            Assert.Equal(Level.Ok, s.Check("exclusions").Level);
            s.Defender.Available = false;
            s.Defender.Stopped = true;
            CheckResult off = s.Check("antivirus");
            Assert.Equal(Level.Danger, off.Level);
            Assert.Equal("причина", off.Gap);
        }

        [Theory]
        [InlineData("hosts", "hosts")]
        [InlineData("firewall", "firewall")]
        [InlineData("settings", "run-dialog restrictions proxy")]
        [InlineData("dns", "miner-network")]
        public void Failure_of_one_source_does_not_touch_its_neighbours(string step, string blind)
        {
            Snapshot s = Sample.CleanPc();
            s.Failed[step] = "причина";
            Assert.Equal(blind.Split(' ').OrderBy(i => i), CheckList.All.Where(c => c.Run(s).Gap != null).Select(c => c.Id).OrderBy(i => i));
        }

        [Fact]
        public void Entry_switched_off_by_the_owner_is_listed_but_not_called_starting()
        {
            Snapshot s = Sample.CleanPc();
            AutostartFact entry = Sample.Autostart("Старая", Public, Sample.Unsigned());
            s.RunEntries.Add(entry);
            Assert.Equal(Level.Danger, s.Check("run").Level);
            entry.Disabled = true;
            Finding finding = Assert.Single(s.Check("run").Findings);
            Assert.Equal(Level.Info, finding.Level);
            Assert.Contains(finding.Details, d => d.Contains("Старая") && d.Contains(Public));
        }

        [Fact]
        public void Password_in_a_switched_off_command_is_hidden()
        {
            Snapshot s = Sample.CleanPc();
            s.RunEntries.Add(new AutostartFact { Name = "a", Location = @"HKCU\Run", Command = "a.exe --password=qwerty123", Disabled = true });
            Assert.DoesNotContain(s.Check("run").Findings.SelectMany(f => f.Details), d => d.Contains("qwerty123"));
        }

        [Fact]
        public void Switched_off_miner_and_remote_tool_are_not_called_starting()
        {
            Snapshot s = Sample.CleanPc();
            s.RunEntries.Add(Sample.Autostart("miner", @"C:\Miner\xmrig.exe", Sample.Unsigned()));
            s.RunEntries.Add(Sample.Autostart("AnyDesk", @"C:\Program Files\AnyDesk\AnyDesk.exe", Sample.Signed("AnyDesk Software GmbH")));
            Assert.Equal(Level.Danger, s.Check("miner-programs").Level);
            Assert.True(s.Check("remote-tools").Level >= Level.Warning);
            foreach (AutostartFact entry in s.RunEntries) entry.Disabled = true;
            Assert.Equal(Level.Ok, s.Check("miner-programs").Level);
            Finding tool = Assert.Single(s.Check("remote-tools").Findings);
            Assert.Equal(Level.Info, tool.Level);
            Assert.Contains("не запущена", tool.Title);
        }

        [Theory]
        [InlineData(new byte[] { 2, 0, 0 }, false)]
        [InlineData(new byte[] { 6, 0, 0 }, false)]
        [InlineData(new byte[] { 3, 0, 0 }, true)]
        [InlineData(new byte[] { 7 }, true)]
        [InlineData(new byte[0], false)]
        [InlineData(null, false)]
        [InlineData("3", false)]
        public void Odd_first_byte_means_switched_off(object value, bool off) => Assert.Equal(off, AutostartCollector.IsOff(value));

        [Fact]
        public void Refused_guest_is_not_called_connected()
        {
            const string yes = "Incoming    2026-12-01, 10:00    User    111222333    REJECTED", no = "Incoming    2026-12-02, 11:00    REJECTED    444555666    guest";
            RemoteToolLog both = RemoteCollector.Sort("AnyDesk", "a.txt", yes + "\r\n" + no + "\r\n");
            Assert.Equal(new[] { yes }, both.LastLines);
            Assert.Equal(new[] { no }, both.Refused);
            Assert.Equal(2, RemoteCollector.Sort("TeamViewer", "b.txt", yes + "\n" + no).LastLines.Count);

            Snapshot s = Sample.CleanPc();
            s.RemoteToolLogs.Add(RemoteCollector.Sort("AnyDesk", "a.txt", no));
            CheckResult refused = s.Check("remote-history");
            Assert.Equal(Level.Info, refused.Level);
            Assert.DoesNotContain(refused.Findings, f => f.Title.Contains("подключались к этому компьютеру"));
            s.RemoteToolLogs.Add(both);
            Assert.Equal(Level.Warning, s.Check("remote-history").Level);
        }

        /// <summary>Старые пропущенные попытки не вытесняют настоящее подключение из последних строк.</summary>
        [Fact]
        public void Real_connection_is_not_pushed_out_by_refused_ones()
        {
            string refused = string.Concat(Enumerable.Range(10, 20).Select(i => $"Incoming  2026-12-{i}, 10:00  REJECTED  1  1\n"));
            RemoteToolLog log = RemoteCollector.Sort("AnyDesk", "a.txt", "Incoming  2026-12-01, 10:00  Passwd  5  5\n" + refused);
            Assert.Single(log.LastLines);
            Assert.Equal(8, log.Refused.Count);
            Assert.Contains("2026-12-29", log.Refused.Last());
        }

        [Fact]
        public void Forbidden_and_paused_updates_are_not_called_working()
        {
            Snapshot s = Sample.CleanPc();
            s.Settings.UpdatesPausedUntil = Sample.Now.AddDays(-1);
            Assert.Equal(Level.Ok, s.Check("restrictions").Level);
            s.Settings.UpdatesPausedUntil = Sample.Now.AddDays(20);
            Assert.Equal(Level.Info, s.Check("restrictions").Level);
            s.Settings.UpdatesPausedUntil = Sample.Now.AddYears(10);
            Assert.Equal(Level.Warning, s.Check("restrictions").Level);
            s.Settings.UpdatesPausedUntil = null;
            s.Settings.UpdatesForbidden = true;
            Assert.Equal(Level.Warning, s.Check("restrictions").Level);
        }

        [Theory]
        [InlineData("2026-12-24T10:00:00Z", true)]
        [InlineData("", false)]
        [InlineData(null, false)]
        [InlineData("скоро", false)]
        public void Date_of_the_pause_is_read_in_any_language(string text, bool read) =>
            Assert.Equal(read ? new DateTime(2026, 12, 24, 10, 0, 0, DateTimeKind.Utc).ToLocalTime() : (DateTime?)null, ProtectionCollector.Moment(text));

        [Fact]
        public void Proxy_of_services_gets_its_own_advice()
        {
            Snapshot s = Sample.CleanPc();
            s.Settings.Proxies.Add(StoredText.Services + "proxy.example.org:8080");
            Finding finding = Assert.Single(s.Check("proxy").Findings);
            Assert.Equal(Level.Warning, finding.Level);
            Assert.Contains("netsh winhttp reset proxy", finding.Advice);
            Assert.Contains(finding.Details, d => d.Contains("proxy.example.org:8080"));
        }

        [Fact]
        public void Moved_hosts_is_shown_even_when_it_is_empty()
        {
            Snapshot s = Sample.CleanPc();
            s.Settings.HostsMoved = @"C:\ProgramData\etc\hosts";
            Finding finding = Assert.Single(s.Check("hosts").Findings);
            Assert.Equal(Level.Warning, finding.Level);
            Assert.Contains(finding.Details, d => d.Contains(s.Settings.HostsMoved));
        }

        /// <summary>Уведя hosts туда, где его не прочитать, подмену не спрячешь: о переносе программа говорит всё равно.</summary>
        [Fact]
        public void Moved_hosts_is_shown_even_when_it_cannot_be_read()
        {
            Snapshot s = Sample.CleanPc();
            Assert.Throws<System.IO.IOException>(() => ProtectionCollector.Hosts(s.Settings, @"\\server\share"));
            s.Failed["hosts"] = "причина";
            CheckResult result = s.Check("hosts");
            Assert.Equal(Level.Warning, result.Level);
            Assert.Equal("причина", result.Gap);
        }

        [Fact]
        public void Long_path_gets_a_prefix_only_for_reading()
        {
            string folder = new string('a', 254);
            Assert.Equal(@"C:\a.exe", PathForm.Long(@"C:\a.exe"));
            Assert.Null(PathForm.Long(null));
            Assert.Equal(@"C:\" + folder + @"\a", PathForm.Long(@"C:\" + folder + @"\a"));
            Assert.Equal(@"\\?\C:\" + folder + @"\ab", PathForm.Long(@"C:\" + folder + @"\ab"));
            Assert.Equal(@"\\?\C:\" + folder + @"\ab", PathForm.Long("C:/" + folder + "/ab"));
            Assert.Equal(@"\\?\UNC\server\" + folder + @"\ab", PathForm.Long(@"\\server\" + folder + @"\ab"));
            Assert.Equal(@"\\?\C:\" + folder + @"\ab", PathForm.Long(@"\\?\C:\" + folder + @"\ab"));
            // С приставкой такой путь указал бы на другой файл.
            Assert.Equal(@"C:\" + folder + @"\..\ab", PathForm.Long(@"C:\" + folder + @"\..\ab"));
            Assert.Equal(PathForm.Long(@"C:\" + folder + @"\ab").Substring(4), PathForm.Plain(PathForm.Long(@"C:\" + folder + @"\ab")));
        }
    }
}
