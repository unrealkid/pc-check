using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>О чём говорит значок у часов: рядом с каждой странностью стоит похожий обычный случай, о котором он молчит.</summary>
    public sealed partial class WatchRuleTests
    {
        private const string Fake = @"C:\Users\Мария\AppData\Roaming\svchost.exe";

        private static Action<WatchSample> OnlineTo(string address, int port, bool started = true) => s =>
        {
            if (started) s.Fresh.Add(100);
            s.Connections.Add(new ConnectionFact { ProcessId = 100, LocalAddress = "192.168.1.5", LocalPort = 51000, RemoteAddress = address, RemotePort = port });
        };

        private IEnumerable<EpisodeKind> Alarms => _told.Where(e => WatchChecks.Judge(e).Level >= Level.Warning).Select(e => e.Kind);

        [Theory]
        [InlineData(Fake, false, true)]
        [InlineData(@"C:\Windows\System32\svchost.exe", false, false)]
        [InlineData(@"D:\Мои программы\calc.exe", false, false)]
        [InlineData(@"C:\Users\Мария\Downloads\фото.jpg.exe", false, true)]
        [InlineData(@"C:\Users\Мария\Downloads\setup.exe", false, false)]
        public void Disguise_is_told_and_ordinary_program_is_not(string path, bool signed, bool told)
        {
            _files[path] = signed ? Sample.Signed("Someone") : Sample.Unsigned();
            See(Here);
            See(Here, Started(), path);
            Assert.Equal(told ? new[] { EpisodeKind.Disguise } : new EpisodeKind[0], Alarms);
        }

        [Theory]
        [InlineData(Hidden, "8.8.4.4", 443, true)]
        [InlineData(Hidden, "192.168.1.9", 443, false)]
        [InlineData(@"D:\Games\game.exe", "8.8.4.4", 443, false)]
        [InlineData(Chrome, "8.8.4.4", 443, false)]
        public void Stranger_online_is_told_only_from_unusual_place(string path, string address, int port, bool told)
        {
            if (path != Chrome) _files[path] = Sample.Unsigned();
            See(Here);
            See(Here, OnlineTo(address, port), path);
            See(Here, OnlineTo(address, port, false), path);
            Assert.Equal(told ? new[] { EpisodeKind.Stranger } : new EpisodeKind[0], Alarms);
        }

        [Fact]
        public void Port_of_a_pool_matters_only_without_signature()
        {
            const string tool = @"D:\Tools\helper.exe";
            _files[tool] = Sample.Unsigned();
            See(Here, OnlineTo("8.8.4.4", 3333), Chrome);
            Assert.Empty(Alarms);
            See(Here, OnlineTo("8.8.4.4", 3333), tool);
            Assert.Equal(new[] { EpisodeKind.Pool }, Alarms);
            Assert.Contains("8.8.4.4:3333", string.Join(" ", WatchChecks.Judge(_told.Single()).Details));
        }

        [Fact]
        public void Site_of_a_pool_is_told_once()
        {
            for (int i = 0; i < 5; i++) See(Here, s => s.DnsNames = new List<string> { "www.minecraft.net", "xmr.2miners.com.", "ya.ru" });
            Assert.Equal("xmr.2miners.com", Assert.Single(_told).Subject);
        }

        [Fact]
        public void Change_learned_after_midnight_does_not_reopen_the_day()
        {
            See(Here, null, Chrome);
            DateTime midnight = _now.Date.AddDays(1);
            _now = midnight.AddMinutes(1);
            See(Here, null, Chrome);
            WatchDay today = _recorder.Day;
            _recorder.Accept(new Episode { Kind = EpisodeKind.Protection, Subject = "", From = midnight.AddMinutes(-3) }, _now);
            Assert.Same(today, _recorder.Day);
            Assert.True(Assert.Single(today.Episodes).From >= midnight);
            Assert.Single(_finished);
        }

        [Fact]
        public void Every_kind_of_event_can_be_judged_and_written()
        {
            var day = new WatchDay { Date = _now.Date };
            foreach (EpisodeKind kind in Enum.GetValues(typeof(EpisodeKind)))
                day.Episodes.Add(new Episode { Kind = kind, Subject = Hidden, From = _now, To = _now, Detail = kind == EpisodeKind.Disguise ? nameof(Trait.FakeSystem) : kind == EpisodeKind.Added ? "Task\nWarning\n0\nОбновление" : "4444 8.8.4.4" });
            day.Absences.Add(new Absence { From = _now.AddHours(-2), To = _now.AddHours(-1), Locked = true });
            day.Absences.Add(new Absence { From = _now.AddHours(-5), To = _now.AddHours(-4) });
            Assert.All(day.Episodes, e => Assert.False(string.IsNullOrWhiteSpace(WatchChecks.Judge(e).Title)));

            WatchStore.Save(day, _folder);
            WatchDay loaded = WatchStore.LoadDay(_folder, _now);
            Assert.Equal(day.Episodes.Select(Text), loaded.Episodes.Select(Text));
            Assert.Equal(day.Absences.Select(a => a.From + "|" + a.To + "|" + a.Locked), loaded.Absences.Select(a => a.From + "|" + a.To + "|" + a.Locked));
        }

        // Сравнение настроек

        private readonly WatchChanges _changes = new WatchChanges(Sample.Now.AddMinutes(-5), age => throw new InvalidOperationException());

        private List<Finding> Compare(Action<Snapshot> change = null, int minutes = 5)
        {
            Snapshot s = Sample.CleanPc();
            s.TakenAt = Sample.Now.AddMinutes(minutes);
            change?.Invoke(s);
            return _changes.Compare(s).Select(WatchChecks.Judge).ToList();
        }

        [Fact]
        public void First_look_only_remembers()
        {
            Action<Snapshot> bad = s =>
            {
                s.RunEntries.Add(Sample.Autostart("host", Hidden, Sample.Unsigned()));
                s.Defender.RealTime = false;
            };
            Assert.Empty(Compare(bad, 0));
            Assert.Empty(Compare(bad));
            Assert.NotEmpty(Compare(s =>
            {
                bad(s);
                s.Tasks.Add(Sample.Autostart("host2", Fake, Sample.Unsigned(), kind: AutostartKind.Task));
            }, 10));
        }

        [Fact]
        public void New_autostart_is_judged_as_the_full_check_does()
        {
            Compare(null, 0);
            List<Finding> news = Compare(s =>
            {
                s.RunEntries.Add(Sample.Autostart("Steam", @"C:\Program Files (x86)\Steam\steam.exe", Sample.Signed("Valve Corp.")));
                s.RunEntries.Add(Sample.Autostart("host", Hidden, Sample.Unsigned()));
            });
            Assert.Equal(2, news.Count);
            Assert.Equal(Level.Info, news.Single(f => f.Title.Contains("Steam")).Level);
            Snapshot full = Sample.CleanPc();
            full.RunEntries.Add(Sample.Autostart("host", Hidden, Sample.Unsigned()));
            Assert.Equal(full.Check("run").Findings.Max(f => f.Level), news.Single(f => f.Title.Contains("host")).Level);
            Assert.True(news.Single(f => f.Title.Contains("host")).Level >= Level.Warning);
        }

        [Theory]
        [InlineData(true, false, Level.Warning, false)]
        [InlineData(true, true, Level.Warning, true)]
        [InlineData(false, false, Level.Info, false)]
        public void New_account_is_told_when_it_can_log_in(bool enabled, bool admin, Level level, bool titled)
        {
            Compare(null, 0);
            Finding finding = Assert.Single(Compare(s => s.Accounts.Add(new AccountFact { Name = "support", Sid = "S-1-5-21-1-1-1-1009", Enabled = enabled, Admin = admin })));
            Assert.Equal(level, finding.Level);
            Assert.Equal(titled, finding.Title.Contains("администратора"));
        }

        [Fact]
        public void Protection_is_told_when_it_goes_off()
        {
            Compare(null, 0);
            Assert.Equal(Level.Danger, Assert.Single(Compare(s => s.Defender.RealTime = false)).Level);
            Assert.Empty(Compare(s => s.Defender.RealTime = false, 10));
            Assert.Empty(Compare(null, 15));
            Assert.Single(Compare(s => s.Defender.Available = !(s.Defender.Stopped = true), 20));
        }

        [Fact]
        public void Silence_or_another_antivirus_is_not_switched_off_protection()
        {
            Compare(null, 0);
            Assert.Empty(Compare(s => s.Defender.Available = s.Defender.RealTime = false));
            Assert.Empty(Compare(s =>
            {
                s.Defender.RealTime = false;
                s.Defender.OtherActiveAntivirus.Add("Kaspersky");
                s.AddJournal(new List<JournalFact> { new JournalFact { Kind = JournalKind.ProtectionOff, When = s.TakenAt.AddMinutes(-1) } });
            }, 10));
        }

        [Fact]
        public void New_exclusion_is_told_once_and_old_one_never()
        {
            Action<Snapshot> journal = s => s.AddJournal(new List<JournalFact>
            {
                new JournalFact { Kind = JournalKind.ExclusionAdded, When = Sample.Now.AddDays(-1), Text = @"D:\Старое" },
                new JournalFact { Kind = JournalKind.ExclusionAdded, When = Sample.Now.AddMinutes(3), Text = @"C:\Users" },
            });
            Compare(null, 0);
            Finding finding = Assert.Single(Compare(journal));
            Assert.Equal(Level.Danger, finding.Level);
            Assert.Contains(@"C:\Users", finding.Title);
            Assert.Empty(Compare(journal, 10));
        }

        [Fact]
        public void Protection_switched_off_and_on_between_looks_is_still_told()
        {
            Compare(null, 0);
            Assert.Single(Compare(s => s.AddJournal(new List<JournalFact>
            {
                new JournalFact { Kind = JournalKind.ProtectionOff, When = Sample.Now.AddMinutes(1) }, new JournalFact { Kind = JournalKind.ProtectionOn, When = Sample.Now.AddMinutes(2) },
            })));
        }

        // Имена папок и выбор хозяина

        [Fact]
        public void Old_russian_files_move_under_new_names()
        {
            string old = Path.Combine(_folder, "Проверка ПК"), fresh = Path.Combine(_folder, "PcCheck");
            Directory.CreateDirectory(old);
            foreach (string name in new[] { "прошлая проверка.txt", "прошлая полная проверка.txt", "знакомое.txt", "журнал наблюдения.txt", "наблюдение 2026-12-20.txt" }) File.WriteAllText(Path.Combine(old, name), name);
            OldNames.MoveFiles(old, fresh);
            Assert.False(Directory.Exists(old));
            Assert.Equal("знакомое.txt", File.ReadAllText(Path.Combine(fresh, "known.txt")));
            Assert.Equal(new[] { "known.txt", "last-check.txt", "last-full-check.txt", "watch 2026-12-20.txt", "watch-log.txt" }, Directory.GetFiles(fresh).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
        }

        [Fact]
        public void Newer_file_and_strangers_stay_where_they_are()
        {
            string old = Path.Combine(_folder, "Проверка ПК"), fresh = Path.Combine(_folder, "PcCheck");
            Directory.CreateDirectory(old);
            Directory.CreateDirectory(fresh);
            File.WriteAllText(Path.Combine(old, "знакомое.txt"), "старое");
            File.WriteAllText(Path.Combine(old, "мои заметки.txt"), "чужое");
            File.WriteAllText(Path.Combine(fresh, "known.txt"), "новое");
            OldNames.MoveFiles(old, fresh);
            Assert.Equal("новое", File.ReadAllText(Path.Combine(fresh, "known.txt")));
            Assert.Equal(2, Directory.GetFiles(old).Length);
        }

        [Fact]
        public void Choice_of_the_owner_is_kept()
        {
            Assert.Null(new Settings(_folder).Language);
            Assert.True(new Settings(_folder).ChecksUpdates);
            new Settings(_folder) { Language = "de" }.ChecksUpdates = false;
            Assert.Equal("de", new Settings(_folder).Language);
            Assert.False(new Settings(_folder).ChecksUpdates);
            new Settings(_folder).Language = "нет такого";
            Assert.Null(new Settings(_folder).Language);
        }
    }
}
