using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using PcCheck.Native;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Чужой код внутри обычных программ.</summary>
    public class MemoryRuleTests
    {
        private const string Explorer = @"C:\Windows\explorer.exe";
        private const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        private const string Game = @"C:\Users\Мария\AppData\Local\Game\game.exe";

        private static CheckResult Inside(string program, FileFacts file, string library, MemoryFact memory = null)
        {
            Snapshot s = Sample.CleanPc();
            file.Path = program;
            memory = memory ?? new MemoryFact();
            memory.Program = file;
            if (library != null)
            {
                FileFacts facts = Sample.Unsigned();
                facts.Path = library;
                memory.Libraries.Add(facts);
            }
            s.Memory.Add(memory);
            return s.Check("memory");
        }

        [Theory]
        [InlineData(Explorer, @"C:\Users\Мария\Downloads\blur.dll", Level.Warning)]
        [InlineData(Explorer, @"C:\Users\Мария\AppData\Roaming\x\hook.dll", Level.Warning)]
        [InlineData(Explorer, @"C:\Program Files\WinRAR\rarext.dll", Level.Info)]
        [InlineData(Explorer, @"C:\Windows\assembly\NativeImages_v4.0.30319_64\mscorlib\a.ni.dll", Level.Ok)]
        [InlineData(Chrome, @"C:\Users\Мария\AppData\Local\Temp\steal.dll", Level.Warning)]
        [InlineData(Chrome, @"C:\Program Files\Google\Chrome\Application\1.2\own.dll", Level.Ok)]
        [InlineData(Game, @"C:\Users\Мария\AppData\Local\Game\bin\engine.dll", Level.Ok)]
        [InlineData(Game, @"C:\Users\Мария\AppData\Local\Discord\overlay.dll", Level.Info)]
        [InlineData(@"C:\Users\Мария\AppData\Local\Temp\pack\honest.exe", @"C:\Users\Мария\AppData\Local\Temp\pack\version.dll", Level.Warning)]
        public void Unsigned_file_is_judged_by_where_it_lies_and_where_it_got_into(string program, string library, Level expected)
        {
            FileFacts file = program == Explorer ? Sample.Microsoft() : Sample.Signed("Someone");
            CheckResult result = Inside(program, file, library);
            Assert.Equal(expected, result.Level);
            if (expected == Level.Warning) Assert.Contains(result.Findings.Single().Details, d => d.Contains(library));
        }

        [Fact]
        public void Unsigned_program_is_not_blamed_for_its_libraries()
        {
            Assert.Equal(Level.Ok, Inside(Game, Sample.Unsigned(), @"C:\Users\Мария\AppData\Local\Temp\a.dll").Level);
        }

        [Fact]
        public void Same_file_in_many_windows_of_one_program_is_one_finding()
        {
            Snapshot s = Sample.CleanPc();
            for (int i = 0; i < 5; i++)
            {
                FileFacts chrome = Sample.Signed("Google LLC"), library = Sample.Unsigned();
                chrome.Path = Chrome;
                library.Path = @"C:\Users\Мария\AppData\Local\Temp\steal.dll";
                var memory = new MemoryFact { ProcessId = i, Program = chrome };
                memory.Libraries.Add(library);
                s.Memory.Add(memory);
            }
            Assert.Single(s.Check("memory").Findings);
        }

        [Fact]
        public void Replaced_program_is_dangerous_when_it_belongs_to_windows()
        {
            Assert.Equal(Level.Danger, Inside(@"C:\Windows\System32\notepad.exe", Sample.Microsoft(), null, new MemoryFact { Replaced = true }).Level);
            Assert.Equal(Level.Warning, Inside(Chrome, Sample.Signed("Google LLC"), null, new MemoryFact { Replaced = true }).Level);
        }

        [Theory]
        [InlineData(@"\Device\HarddiskVolume3\Windows\explorer.exe", true)]
        [InlineData(@"\Device\HarddiskVolume3\Windows\WinSxS\Temp\PendingDeletes\$$DeleteMe.explorer.exe.01dc7a1b2c3d4e5f.0001", true)]
        [InlineData(@"C:\App\app.exe.old", true)]
        [InlineData(@"C:\App\app.exe~RF1a2b.TMP", true)]
        [InlineData(@"\Device\HarddiskVolume3\Config.Msi\1a2b3c.rbf", true)]
        [InlineData(@"C:\App\1a2b3c.rbf", false)]
        [InlineData(@"C:\Windows\ru-RU\explorer.exe.mui", false)]
        [InlineData(@"C:\Windows\System32\ntdll.dll", false)]
        [InlineData(@"C:\App\my.exe.files\hook.dll", false)]
        public void Renamed_file_of_a_program_is_still_its_file(string path, bool expected) => Assert.Equal(expected, ProcessMemory.IsProgramFile(path));

        [Theory]
        [InlineData(@"C:\Users\Мария\AppData\Local\Temp\gone.dll", Level.Warning)]
        [InlineData(@"\Device\HarddiskVolume77\gone.dll", Level.Skipped)]
        public void Loaded_file_missing_on_the_disk_is_never_silent(string path, Level expected)
        {
            var memory = new MemoryFact();
            memory.Libraries.Add(new FileFacts { Path = path });
            CheckResult result = Inside(Explorer, Sample.Microsoft(), null, memory);
            Assert.Equal(expected, result.Level);
            Assert.Contains("gone.dll", expected == Level.Skipped ? result.Gap : result.Findings.Single().Title);
        }

        [Fact]
        public void Code_without_a_file_matters_only_where_nothing_should_create_it()
        {
            const long much = 1024 * 1024, little = 64 * 1024;
            Assert.Equal(Level.Warning, Inside(Explorer, Sample.Microsoft(), null, new MemoryFact { LooseCode = much }).Level);
            Assert.Equal(Level.Ok, Inside(Explorer, Sample.Microsoft(), null, new MemoryFact { LooseCode = little }).Level);
            Assert.Equal(Level.Ok, Inside(Explorer, Sample.Microsoft(), null, new MemoryFact { LooseCode = much, Compiler = "clr.dll" }).Level);
            Assert.Equal(Level.Ok, Inside(Chrome, Sample.Signed("Google LLC"), null, new MemoryFact { LooseCode = much }).Level);
        }

        [Fact]
        public void Programs_guarded_by_windows_are_counted_and_closed_ones_are_a_gap()
        {
            Snapshot s = Sample.CleanPc();
            s.GuardedPrograms = 3;
            Assert.Contains("ещё 3 Windows охраняет сама", s.Check("memory").Summary);
            s.Note("memory", "Без прав администратора не видно, что внутри ещё 9 программ");
            Assert.Equal(Level.Skipped, s.Check("memory").Level);
        }
    }
}
