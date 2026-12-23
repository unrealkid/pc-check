using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Сравнение с прошлой проверкой и папка, где лежит список.</summary>
    public sealed class ChangeRuleTests : IDisposable
    {
        private readonly string _folder = Path.Combine(Path.GetTempPath(), "PcCheck.Tests " + Guid.NewGuid());

        private HistoryStore Store => new HistoryStore(Path.Combine(_folder, "своя"), Path.Combine(_folder, "общая"), _ => true);

        private string OwnList => Path.Combine(_folder, "своя", "прошлая проверка.txt");

        private string FullList => Path.Combine(_folder, "общая", "прошлая полная проверка.txt");

        public void Dispose()
        {
            if (Directory.Exists(_folder)) Directory.Delete(_folder, true);
        }

        private static Snapshot With(string name, string path, string arguments = "", Action<Snapshot> more = null)
        {
            Snapshot s = Sample.CleanPc();
            s.RunEntries.Add(Sample.Autostart(name, path, Sample.Signed("Someone"), arguments));
            more?.Invoke(s);
            return s;
        }

        private static Snapshot After(Snapshot before, Snapshot now, int days = 1)
        {
            now.Previous = ChangeChecks.Next(before);
            now.TakenAt = before.TakenAt.AddDays(days);
            return now;
        }

        [Fact]
        public void First_check_has_nothing_to_compare_with()
        {
            Snapshot s = Sample.CleanPc();
            s.Previous = null;
            CheckResult result = s.Check("changes");
            Assert.Equal(Level.Info, result.Level);
            Assert.Equal("Сравнить пока не с чем", result.Findings.Single().Title);
            Assert.All(ChangeChecks.Next(s).Items, i => Assert.Null(i.Appeared));
        }

        [Fact]
        public void New_records_are_named_and_a_new_account_is_a_warning()
        {
            Snapshot s = Sample.CleanPc();
            s.RunEntries.Add(Sample.Autostart("Updater", @"C:\Users\Мария\AppData\Roaming\u.exe", Sample.Unsigned()));
            s.Installed.Add(new InstalledProgram { Name = "AnyDesk" });
            Assert.Equal(Level.Info, s.Check("changes").Level);

            s.Accounts.Add(new AccountFact { Name = "support", Sid = "S-1-5-21-1-1-1-1002", Enabled = true, Admin = true });
            CheckResult result = s.Check("changes");
            Assert.Equal(Level.Warning, result.Level);
            string all = string.Join("\n", result.Findings.SelectMany(f => f.Details));
            Assert.Contains(@"Updater: C:\Users\Мария\AppData\Roaming\u.exe, без подписи издателя", all);
            Assert.Contains("AnyDesk", all);
            Assert.Contains("support: включена, администратор", all);
        }

        [Fact]
        public void Account_that_became_an_administrator_is_news()
        {
            Snapshot s = Sample.CleanPc();
            s.Accounts.Add(new AccountFact { Name = "Гость", Sid = "S-1-5-21-1-1-1-501", Enabled = false });
            Snapshot later = Sample.CleanPc();
            later.Accounts.Add(new AccountFact { Name = "Гость", Sid = "S-1-5-21-1-1-1-501", Enabled = true, Admin = true });
            CheckResult result = After(s, later).Check("changes");
            Assert.Equal(Level.Warning, result.Level);
            Assert.Contains("раньше было: отключена", result.Findings.Single().Details.Single());
        }

        [Fact]
        public void News_is_shown_for_a_week_even_when_checks_follow_each_other()
        {
            Snapshot found = With("App", @"C:\Program Files\App\a.exe");
            Assert.Equal(Level.Info, found.Check("changes").Level);
            Snapshot next = After(found, With("App", @"C:\Program Files\App\a.exe"), 3);
            Assert.Equal(Level.Info, next.Check("changes").Level);
            Assert.Equal(Level.Ok, After(next, With("App", @"C:\Program Files\App\a.exe"), 5).Check("changes").Level);
        }

        [Theory]
        [InlineData(@"C:\ProgramData\App\4.18.25\a.exe", @"C:\ProgramData\App\4.18.26\a.exe", "", "")]
        [InlineData(@"C:\App\a.exe", @"C:\APP\A.EXE", "", "")]
        [InlineData(@"C:\App\a.exe", @"C:\App\a.exe", "--id {11111111-2222-3333-4444-555555555555}", "--id {99999999-2222-3333-4444-555555555555}")]
        public void Ordinary_update_is_not_news(string before, string now, string argumentsBefore, string argumentsNow)
        {
            Snapshot first = With("App", before, argumentsBefore);
            first.Previous = null;
            Assert.Equal(Level.Ok, After(first, With("App", now, argumentsNow)).Check("changes").Level);
        }

        [Fact]
        public void Changed_file_and_changed_parameters_are_news()
        {
            Snapshot first = With("App", @"C:\App\a.exe", "--quiet");
            first.Previous = null;
            string other = After(first, With("App", @"C:\Users\Public\b.exe", "--quiet")).Check("changes").Findings.Single().Details.Single();
            Assert.Contains(@"раньше было: C:\App\a.exe", other);
            string same = After(first, With("App", @"C:\App\a.exe", "--load evil.dll")).Check("changes").Findings.Single().Details.Single();
            Assert.Contains("изменились параметры запуска", same);
        }

        [Theory]
        [InlineData("--server 203.0.113.5", "--server 198.51.100.7", Level.Info)]
        [InlineData("https://203.0.113.5/a", "https://198.51.100.7/a", Level.Info)]
        [InlineData(@"\\203.0.113.5\a.dll", @"\\198.51.100.7\a.dll", Level.Info)]
        [InlineData("--app-1.2.3.4 --quiet", "--app-1.2.3.5 --quiet", Level.Ok)]
        [InlineData("--version 1.2.3.4", "--version 1.2.3.5", Level.Ok)]
        [InlineData("-v=1.2.3.4", "-v=1.2.3.5", Level.Ok)]
        [InlineData(@"""C:\App\120.0.6099.130\x.dll""", @"""C:\App\121.0.6167.85\x.dll""", Level.Ok)]
        public void New_server_in_a_command_is_news_and_a_new_version_is_not(string before, string now, Level expected)
        {
            Snapshot first = With("App", @"C:\App\a.exe", before);
            first.Previous = null;
            Assert.Equal(expected, After(first, With("App", @"C:\App\a.exe", now)).Check("changes").Level);
        }

        [Fact]
        public void Same_record_of_another_person_is_news()
        {
            Snapshot first = With("App", @"C:\App\a.exe");
            first.RunEntries[0].User = "S-1-5-21-1-1-1-1001";
            first.Previous = null;
            Snapshot later = With("App", @"C:\App\a.exe", "", s => s.RunEntries.Add(Sample.Autostart("App", @"C:\App\a.exe", Sample.Signed("Someone"))));
            later.RunEntries[0].User = "S-1-5-21-1-1-1-1001";
            later.RunEntries[1].User = "S-1-5-21-1-1-1-1002";
            Assert.Contains(": 1", After(first, later).Check("changes").Findings.Single().Title);
        }

        private static readonly string Ivan = "S-1-5-21-1-1-1-1002";

        private static Snapshot OfIvan(string name) => With(name, @"C:\App\a.exe", "", s => s.RunEntries.Last().User = Ivan);

        [Fact]
        public void Record_of_a_person_who_is_away_is_not_forgotten()
        {
            Snapshot first = OfIvan("App");
            first.Previous = null;
            Snapshot partly = After(first, Sample.CleanPc());
            partly.Note("run", "Не видно, что запускается у Ивана");
            partly.Closed[Ivan] = KnownKind.Autostart;
            Assert.Equal(Level.Ok, After(partly, OfIvan("App"), 2).Check("changes").Level);

            Assert.Contains("прочитался не весь", After(partly, OfIvan("Other"), 2).Check("changes").Findings.Single().Why);
            Assert.DoesNotContain("прочитался не весь", After(partly, With("Other", @"C:\App\b.exe"), 2).Check("changes").Findings.Single().Why);
        }

        [Fact]
        public void Record_removed_from_a_readable_place_is_gone_and_its_return_is_news()
        {
            Snapshot removed = After(With("App", @"C:\App\a.exe"), Sample.CleanPc());
            removed.Note("run", "Не видно, что запускается у Ивана");
            removed.Closed[Ivan] = KnownKind.Autostart;
            Assert.Equal(Level.Skipped, removed.Check("changes").Level);
            Assert.DoesNotContain(ChangeChecks.Next(removed).Items, i => i.Title == "App");

            Snapshot back = After(removed, With("App", @"C:\App\a.exe"), 30);
            Assert.Contains("App", back.Check("changes").Findings.Single().Details.Single());
        }

        [Theory]
        [InlineData(@"\Vendor", true)]
        [InlineData(@"\Vendor\Update", true)]
        [InlineData(@"\Ven", false)]
        [InlineData(@"\Vendor\Up", false)]
        public void Closed_folder_of_tasks_covers_only_what_is_inside(string place, bool kept)
        {
            Snapshot first = Sample.CleanPc();
            AutostartFact task = Sample.Autostart("Update", @"C:\App\a.exe", Sample.Signed("Someone"), "", AutostartKind.Task);
            task.Location = @"\Vendor\Update";
            first.Tasks.Add(task);
            first.Previous = null;
            Snapshot later = After(first, Sample.CleanPc());
            later.Closed[place] = KnownKind.Task;
            Assert.Equal(kept, ChangeChecks.Next(later).Items.Any(i => i.Title == "Update"));
        }

        [Fact]
        public void Folder_for_the_full_list_is_closed_for_everyone_but_administrators() =>
            Assert.Equal("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
                AdminFolder.Rights().GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access));

        [Fact]
        public void Password_in_a_path_that_was_not_understood_is_not_kept()
        {
            KnownItem item = ChangeChecks.Next(With("App", @"C:\App\нет такого.exe --password Secret77")).Items.Single(i => i.Title == "App");
            Assert.Contains("нет такого.exe", item.Value);
            Assert.DoesNotContain("Secret77", item.Value);
        }

        [Fact]
        public void Second_action_added_to_a_known_record_is_news()
        {
            Snapshot first = With("App", @"C:\App\a.exe");
            first.Previous = null;
            Snapshot later = With("App", @"C:\App\a.exe", "", s => s.RunEntries.Add(Sample.Autostart("App", @"C:\Users\Public\b.exe", Sample.Unsigned())));
            Assert.Contains(@"C:\Users\Public\b.exe", After(first, later).Check("changes").Findings.Single().Details.Single());
        }

        [Fact]
        public void List_that_was_unreadable_last_time_is_a_gap_and_not_news()
        {
            Snapshot first = With("App", @"C:\App\a.exe");
            first.Previous = null;
            first.Failed["run"] = "Нужны права администратора";
            CheckResult result = After(first, With("App", @"C:\App\a.exe")).Check("changes");
            Assert.Equal(Level.Skipped, result.Level);
            Assert.Contains("автозагрузка", result.Gap);
            Assert.Empty(result.Findings);
        }

        [Fact]
        public void List_unreadable_now_is_remembered_from_last_time()
        {
            Snapshot first = With("App", @"C:\App\a.exe");
            first.Previous = null;
            Snapshot blind = After(first, Sample.CleanPc());
            blind.Failed["run"] = "Нужны права администратора";
            Assert.Equal(Level.Ok, After(blind, With("App", @"C:\App\a.exe"), 2).Check("changes").Level);
        }

        [Fact]
        public void List_survives_the_file_and_keeps_no_commands()
        {
            Snapshot s = With("Имя\tс табуляцией\nи строкой \\n", @"C:\App\a.exe", "--password Secret77");
            History saved = ChangeChecks.Next(s);
            saved.Closed[@"\Папка\Задание"] = KnownKind.Task;
            saved.Closed[Ivan] = KnownKind.Autostart;
            Store.Save(saved, true);
            var loaded = new Snapshot { Elevated = true };
            Store.Load(loaded);

            Assert.Equal(saved.TakenAt, loaded.Previous.TakenAt);
            Assert.Equal(saved.Read.OrderBy(k => k), loaded.Previous.Read.OrderBy(k => k));
            Assert.Equal(saved.Closed, loaded.Previous.Closed);
            Assert.Equal(saved.Items.Select(Text), loaded.Previous.Items.Select(Text));
            Assert.DoesNotContain("Secret77", File.ReadAllText(FullList));
        }

        private static string Text(KnownItem i) => i.Kind + "|" + i.Id + "|" + i.Title + "|" + i.Value + "|" + i.Print + "|" + i.Appeared + "|" + i.Before;

        [Fact]
        public void Full_check_is_compared_only_with_a_full_one()
        {
            Store.Save(ChangeChecks.Next(Sample.CleanPc()), false);
            var full = new Snapshot { Elevated = true };
            Store.Load(full);
            Assert.Null(full.Previous);

            Store.Save(ChangeChecks.Next(With("App", @"C:\App\a.exe", "", s => s.TakenAt = Sample.Now.AddDays(1))), true);
            var limited = new Snapshot();
            Store.Load(limited);
            Assert.Equal(Sample.Now.AddDays(1), limited.Previous.TakenAt);
        }

        [Theory]
        [InlineData("")]
        [InlineData("чужой файл\nв папке\nпрограммы")]
        [InlineData("Проверка ПК, список для сравнения, 1\n2026-12-21 20:00:00\nAutostart\n\nAutostart\tобрезано")]
        public void Spoiled_list_is_an_open_failure(string text)
        {
            Put(OwnList, text);
            var s = new Snapshot();
            Assert.Throws<InvalidDataException>(() => Store.Load(s));
            Store.Remember(s);
            Store.Load(s);
            Assert.NotNull(s.Previous);
        }

        private static void Put(string path, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            File.WriteAllText(path, text);
        }

        [Fact]
        public void Good_list_is_used_when_the_other_one_is_spoiled()
        {
            Store.Save(ChangeChecks.Next(Sample.CleanPc()), false);
            Put(FullList, "мусор");
            Snapshot s = Sample.CleanPc();
            s.Elevated = false;
            Store.Load(s);
            Assert.Equal(Sample.Now, s.Previous.TakenAt);
            Assert.Contains("испорчен", s.Partial["history"]);
        }

        [Fact]
        public void List_that_did_not_open_is_not_overwritten()
        {
            Store.Save(ChangeChecks.Next(With("App", @"C:\App\a.exe")), false);
            string before = File.ReadAllText(OwnList);
            Snapshot s = Sample.CleanPc();
            s.Elevated = false;
            using (new FileStream(OwnList, FileMode.Open, FileAccess.Read, FileShare.None)) Assert.Throws<IOException>(() => Store.Load(s));
            Store.Remember(s);
            Assert.Equal(before, File.ReadAllText(OwnList));

            Store.Load(s = new Snapshot { TakenAt = Sample.Now.AddDays(2) });
            Store.Remember(s);
            Assert.NotEqual(before, File.ReadAllText(OwnList));
        }

        [Fact]
        public void Full_list_from_a_folder_of_an_ordinary_user_is_not_believed()
        {
            Store.Save(ChangeChecks.Next(Sample.CleanPc()), true);
            var strict = new HistoryStore(Path.GetDirectoryName(OwnList), Path.GetDirectoryName(FullList));
            // Под администратором тест сам хозяин этой папки, и верить ей можно.
            Assert.Equal(Scanner.IsElevated, AdminFolder.IsTrusted(Path.GetDirectoryName(FullList)));
            if (Scanner.IsElevated) return;
            Assert.Throws<InvalidDataException>(() => strict.Load(new Snapshot { Elevated = true }));
            Assert.Throws<IOException>(() => AdminFolder.Prepare(Path.GetDirectoryName(FullList)));
            Assert.Throws<IOException>(() => AdminFolder.Prepare(Path.Combine(_folder, "новая")));
            Assert.Throws<IOException>(() => strict.Remember(Sample.CleanPc()));
        }

        [Fact]
        public void Folder_replaced_by_a_link_is_never_written_through()
        {
            string target = _folder + " цель", link = Path.Combine(_folder, "ссылка");
            Directory.CreateDirectory(_folder);
            Directory.CreateDirectory(target);
            try
            {
                using (Process make = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + target + "\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }))
                    make.WaitForExit();
                Assert.True(Directory.Exists(link));
                Assert.Throws<IOException>(() => OwnFolder.Write(Path.Combine(link, "a.txt"), new[] { "строка" }));
                Assert.Empty(Directory.GetFiles(target));

                // Так выглядит подмена уже после проверки: папка названа одна, а файл открылся в другой.
                Directory.CreateDirectory(Path.Combine(_folder, "занята"));
                using (FilePlace.OpenFolder(Path.Combine(_folder, "занята")))
                {
                    Assert.Throws<IOException>(() => Directory.Move(Path.Combine(_folder, "занята"), Path.Combine(_folder, "другая")));
                    Assert.Throws<IOException>(() => Directory.Delete(Path.Combine(_folder, "занята")));
                }
                Directory.Delete(Path.Combine(_folder, "занята"));
                using (var place = FilePlace.OpenFolder(link))
                using (var file = new FileStream(Path.Combine(link, "b.txt"), FileMode.CreateNew))
                {
                    Assert.EndsWith(@"\ссылка", FilePlace.Of(place));
                    Assert.EndsWith(@" цель\b.txt", FilePlace.Of(file.SafeFileHandle));
                }

                OwnFolder.Write(Path.Combine(_folder, "a.txt"), new[] { "строка" });
                OwnFolder.Write(Path.Combine(_folder, "a.txt"), new[] { "другая" });
                Assert.Equal(new[] { "другая" }, OwnFolder.Read(Path.Combine(_folder, "a.txt")));
                Assert.Single(Directory.GetFiles(_folder));
            }
            finally
            {
                if (Directory.Exists(link)) Directory.Delete(link);
                Directory.Delete(target, true);
            }
        }
    }
}
