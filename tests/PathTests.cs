using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Разные записи одного пути. Из-за приставки настоящий conhost.exe получил красную тревогу.</summary>
    public class PathRuleTests
    {
        [Theory]
        [InlineData(@"\\?\C:\Windows\system32\conhost.exe", @"C:\Windows\system32\conhost.exe")]
        [InlineData(@"\??\C:\Windows\system32\conhost.exe", @"C:\Windows\system32\conhost.exe")]
        [InlineData(@"\\.\C:\Windows\system32\conhost.exe", @"C:\Windows\system32\conhost.exe")]
        [InlineData(@"\??\C:\PROGRA~1\App\drv.sys", @"C:\PROGRA~1\App\drv.sys")]
        [InlineData(@"\\?\UNC\server\share\a.exe", @"\\server\share\a.exe")]
        [InlineData(@"\\?\C:\", @"C:\")]
        [InlineData(@"C:\Program Files\App\a.exe", @"C:\Program Files\App\a.exe")]
        [InlineData(@"\\server\share\a.exe", @"\\server\share\a.exe")]
        [InlineData("notepad.exe", "notepad.exe")]
        [InlineData(null, null)]
        public void Prefix_is_dropped_when_the_file_stays_the_same(string path, string plain) => Assert.Equal(plain, PathForm.Plain(path));

        [Theory]
        [InlineData(@"\\?\C:\Windows.\System32\conhost.exe")]
        [InlineData(@"\\?\C:\Windows \System32\conhost.exe")]
        [InlineData(@"\\?\C:\Windows\System32\conhost.exe ")]
        [InlineData(@"\\?\C:\Users\..\Windows\a.exe")]
        [InlineData(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\a.exe")]
        public void Prefix_stays_when_without_it_the_path_leads_elsewhere(string path)
        {
            Assert.Equal(path, PathForm.Plain(path));
            Assert.Equal(Zone.Unusual, Judgement.ZoneOf(path));
        }

        [Theory]
        [InlineData(@"C:\Windows\System32\conhost.exe", @"C:\Windows\System32\conhost.exe")]
        [InlineData(@"C:\Windows.\System32\conhost.exe", @"\\?\C:\Windows.\System32\conhost.exe")]
        [InlineData(@"\\server\share\a.exe", @"\\server\share\a.exe")]
        [InlineData(null, null)]
        public void Kernel_path_gets_a_prefix_only_when_it_needs_one(string path, string expected) => Assert.Equal(expected, PathForm.FromKernel(path));

        [Theory]
        [InlineData(@"\\?\C:\Windows\System32\conhost.exe", Level.Ok)]
        [InlineData(@"\\?\C:\Windows.\System32\conhost.exe", Level.Danger)]
        [InlineData(@"\\?\C:\Users\Public\conhost.exe", Level.Danger)]
        public void Only_a_real_change_of_place_is_a_fake(string path, Level expected)
        {
            Snapshot s = Sample.CleanPc();
            s.Processes.Add(Sample.Process(50, PathForm.Plain(path), Sample.Microsoft()));
            Assert.Equal(expected, s.Check("masquerade").Level);
        }
    }

    public class PathCollectTests
    {
        [Fact]
        public void Windows_program_started_by_a_prefixed_path_is_not_a_fake()
        {
            string file = @"\\?\" + Path.Combine(Environment.SystemDirectory, "conhost.exe");
            using (Process process = Process.Start(new ProcessStartInfo(file, "--headless ping.exe -n 60 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
            {
                try
                {
                    Assert.Contains(Wmi.Query("SELECT ExecutablePath FROM Win32_Process WHERE ProcessId=" + process.Id), row => (row["ExecutablePath"] as string ?? "").StartsWith(@"\\?\", StringComparison.Ordinal));
                    var snapshot = new Snapshot();
                    ProcessCollector.Processes(snapshot, new FileInspector());
                    ProcessFact found = snapshot.Processes.Single(p => p.Id == process.Id);
                    Assert.Equal(Path.Combine(Environment.SystemDirectory, "conhost.exe"), found.Path, true);
                    Assert.True(found.File.ByMicrosoft);
                    snapshot.Processes.RemoveAll(p => p != found);
                    Assert.Equal(Level.Ok, snapshot.Check("masquerade").Level);
                }
                finally
                {
                    List<int> children = Wmi.Query("SELECT ProcessId FROM Win32_Process WHERE Name='ping.exe' AND ParentProcessId=" + process.Id).Select(row => Convert.ToInt32(row["ProcessId"])).ToList();
                    process.Kill();
                    foreach (int id in children)
                        using (Process child = Process.GetProcessById(id)) child.Kill();
                }
            }
        }

        [Fact]
        public void File_in_a_folder_with_a_trailing_dot_is_not_mistaken_for_its_neighbour()
        {
            string root = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
            string neighbour = Path.Combine(root, "App", "a.exe"), dotted = @"\\?\" + root + @"\App.\a.exe";
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(neighbour));
                Directory.CreateDirectory(@"\\?\" + root + @"\App.");
                File.Copy(Process.GetProcessesByName("explorer").First().MainModule.FileName, neighbour);
                File.Copy(typeof(PathCollectTests).Assembly.Location, dotted);
                var files = new FileInspector();
                Assert.True(files.Get(neighbour).ByMicrosoft);
                Assert.True(files.Get(@"\\?\" + neighbour).ByMicrosoft);
                Assert.Equal(neighbour, files.Get(@"\\?\" + neighbour).Path);
                Assert.True(files.Get(dotted).Exists);
                Assert.Equal(Signature.NotSigned, files.Get(dotted).Signature);
            }
            finally
            {
                Directory.Delete(@"\\?\" + root, true);
            }
        }
    }
}
