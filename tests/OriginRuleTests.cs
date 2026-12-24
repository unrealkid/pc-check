using System;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Своё и чужое: адрес из дома или из интернета, прокси на этом компьютере или в сети, тёзки известных программ.</summary>
    public sealed class OriginRuleTests
    {
        private const string Own = "2a00:1370:8190:1111:aaaa:bbbb:cccc:dddd", Neighbour = "2a00:1370:8190:1111:1:2:3:4", Stranger = "2a00:1370:8190:2222:1:2:3:4";

        private static Snapshot With(Action<Snapshot> change)
        {
            Snapshot s = Sample.CleanPc();
            s.OwnAddresses.Add(Own);
            change(s);
            return s;
        }

        private static JournalFact Fact(JournalKind kind, string address) =>
            new JournalFact { Kind = kind, When = Sample.Now.AddHours(-3), User = "Мария", Address = address, Text = "3" };

        [Theory]
        [InlineData(JournalKind.NetworkLogon, "192.168.1.7", Level.Info, "из домашней сети")]
        [InlineData(JournalKind.NetworkLogon, Neighbour, Level.Info, "из домашней сети")]
        [InlineData(JournalKind.NetworkLogon, Stranger, Level.Warning, "из интернета")]
        [InlineData(JournalKind.NetworkLogon, "203.0.113.9", Level.Danger, "из интернета")]
        [InlineData(JournalKind.RemoteDesktopLogon, Neighbour, Level.Warning, "из домашней сети")]
        [InlineData(JournalKind.RemoteDesktopLogon, Stranger, Level.Warning, "из интернета")]
        [InlineData(JournalKind.RemoteDesktopLogon, "203.0.113.9", Level.Danger, "из интернета")]
        public void Device_at_home_is_told_from_the_internet(JournalKind kind, string address, Level expected, string title)
        {
            Finding finding = With(s => s.AddJournal(new[] { Fact(kind, address) })).Check("remote-history").Findings.Single();
            Assert.Equal(expected, finding.Level);
            Assert.Contains(title, finding.Title);
            Assert.Equal(address == Stranger, finding.Why.Contains("IPv6"));
            Assert.Equal(kind == JournalKind.NetworkLogon && title == "из домашней сети", finding.Why.Contains("в той же сети"));
        }

        [Fact]
        public void Strangers_behind_one_teredo_server_are_not_neighbours()
        {
            Snapshot s = With(x => x.OwnAddresses.Add("2001:0:338c:24f4:1::1"));
            Assert.True(Judgement.IsOutside(s, "2001:0:338c:24f4:2::2"));
            Assert.False(Judgement.IsOutside(s, Neighbour));
        }

        [Fact]
        public void History_does_not_call_a_device_at_home_a_stranger()
        {
            Level Of(string address) => Timeline.Build(With(s => s.AddJournal(new[] { Fact(JournalKind.NetworkLogon, address) }))).Single().Level;
            Assert.Equal(Level.Info, Of(Neighbour));
            Assert.Equal(Level.Warning, Of(Stranger));
        }

        [Theory]
        [InlineData("127.0.0.1:8080", true)]
        [InlineData("http=127.0.0.1:8080;https=127.0.0.1:8080", true)]
        [InlineData("socks=localhost:1080", true)]
        [InlineData("http://user:x@127.0.0.5:3128", true)]
        [InlineData("[::1]:9000", true)]
        [InlineData("Службы Windows: 127.0.0.1:8080", true)]
        [InlineData("Сценарий: http://127.0.0.1:9090/pac?t=1", true)]
        [InlineData("127.0.0.1.example.com:8080", false)]
        [InlineData("http=127.0.0.1:8080;https=proxy.example.org:443", false)]
        [InlineData("proxy.example.org:8080", false)]
        [InlineData("Сценарий: http://example.org/localhost.pac", false)]
        [InlineData("Сценарий: http://127.0.0.1@example.org/a.pac", false)]
        [InlineData("Службы Windows: proxy.example.org:8080", false)]
        public void Own_proxy_is_told_from_a_foreign_one(string proxy, bool own) =>
            Assert.Equal(own ? Level.Info : Level.Warning, With(s => s.Settings.Proxies.Add(proxy)).Check("proxy").Level);

        [Theory]
        [InlineData("gdrv", "gdrv.sys", Level.Info)]
        [InlineData("gdrv3", "gdrv3.sys", Level.Info)]
        [InlineData("WinRing0_1_2_0", "WinRing0x64.sys", Level.Info)]
        [InlineData("EhStorTcgDrv", "EhStorTcgDrv.sys", Level.Ok)]
        public void Driver_is_known_by_its_whole_name(string name, string file, Level expected)
        {
            FileFacts driver = Sample.Signed("Someone");
            driver.Path = @"C:\Windows\System32\drivers\" + file;
            Assert.Equal(expected, With(s => s.Drivers.Add(new DriverFact { Name = name, File = driver })).Check("drivers").Level);
        }

        [Theory]
        [InlineData(@"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe", Level.Warning)]
        [InlineData(@"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe", Level.Info)]
        [InlineData(@"C:\Windows\System32\notepad.exe", Level.Warning)]
        public void Busy_build_in_visual_studio_is_not_a_miner(string path, Level expected)
        {
            Snapshot s = With(x =>
            {
                x.Processes.Add(Sample.Process(50, path, Sample.Microsoft()));
                x.Load.Add(new LoadFact { ProcessId = 50, Cpu = 60, Path = path });
            });
            Assert.Equal(expected, s.Check("load").Level);
        }

        [Theory]
        [InlineData(true, Level.Ok)]
        [InlineData(false, Level.Danger)]
        public void Launch_known_only_by_name_is_judged_by_the_file_beside_it(bool signed, Level expected)
        {
            FileFacts file = signed ? Sample.Signed("Someone") : Sample.Unsigned();
            file.Path = @"C:\Games\warzone.exe";
            Snapshot s = With(x =>
            {
                x.Launches.Add(new LaunchFact { Name = "warzone.exe", When = Sample.Now.AddHours(-1), Source = "папка Prefetch" });
                x.Launches.Add(new LaunchFact { Name = "warzone.exe", Path = file.Path, File = file, When = Sample.Now.AddDays(-1), Source = "меню и рабочий стол" });
            });
            Assert.Equal(expected, s.Check("launches").Level);
        }

        [Theory]
        [InlineData("Trojan:Win32/Agent", true, Level.Danger)]
        [InlineData("Trojan:Win32/Agent", null, Level.Warning)]
        [InlineData("Trojan:Win32/Agent", false, Level.Warning)]
        [InlineData("PUA:Win32/Presenoker", true, Level.Warning)]
        [InlineData("PUA:Win32/Presenoker", null, Level.Info)]
        public void History_and_report_agree_about_a_threat(string name, bool? active, Level expected)
        {
            Snapshot s = With(x => x.Defender.Threats.Add(new ThreatFact { Name = name, Active = active, When = Sample.Now.AddDays(-2) }));
            Assert.Equal(expected, s.Check("threats").Level);
            Assert.Equal(expected, Timeline.Build(s).Single().Level);
        }

        [Theory]
        [InlineData("", true, Level.Info)]
        [InlineData(@"C:\Tools\other.dll", true, Level.Warning)]
        [InlineData("", false, Level.Danger)]
        public void Second_library_beside_a_signed_one_is_not_passed_over(string rest, bool signed, Level expected)
        {
            FileFacts file = signed ? Sample.Signed("Someone") : Sample.Unsigned();
            file.Path = @"C:\Tools\first.dll";
            Snapshot s = With(x => x.Hijacks.Add(new HijackFact { Kind = "appinit", Target = "AppInit_DLLs", Value = file.Path + " " + rest, Arguments = rest, Location = "HKLM", File = file }));
            Assert.Equal(expected, s.Check("hijacks").Level);
        }
    }
}
