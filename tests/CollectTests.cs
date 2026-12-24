using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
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
    /// <summary>Сбор данных на настоящей Windows, где идут тесты.</summary>
    public class CollectTests
    {
        private static readonly string System32 = Environment.SystemDirectory;

        [Theory]
        [InlineData("\"C:\\Program Files\\App\\a.exe\" -x 1", @"C:\Program Files\App\a.exe", "-x 1")]
        [InlineData(@"C:\Program Files\App\a.exe -x", @"C:\Program Files\App\a.exe", "-x")]
        [InlineData("rundll32.exe shell32.dll,Control_RunDLL", "rundll32.exe", "shell32.dll,Control_RunDLL")]
        [InlineData("notepad", "notepad", "")]
        [InlineData("\"C:\\a.exe", @"C:\a.exe", "")]
        public void Path_is_separated_from_arguments(string command, string path, string arguments)
        {
            CommandLines.Split(command, p => p == @"C:\Program Files\App\a.exe", out string actualPath, out string actualArguments);
            Assert.Equal(path, actualPath);
            Assert.Equal(arguments, actualArguments);
        }

        [Fact]
        public void Driver_paths_are_brought_to_ordinary_form()
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            Assert.Equal(windows + @"\System32\a.sys", CommandLines.Normalize(@"\SystemRoot\System32\a.sys"));
            Assert.Equal(windows + @"\system32\a.sys", CommandLines.Normalize(@"system32\a.sys"));
            Assert.Equal(@"C:\a.sys", CommandLines.Normalize(@"\??\C:\a.sys"));
        }

        [Fact]
        public void Windows_files_are_signed_by_microsoft_and_own_files_are_not()
        {
            var files = new FileInspector();
            Assert.All(new[] { "notepad.exe", "cmd.exe", "svchost.exe", "utilman.exe", "ntdll.dll" }, name =>
            {
                FileFacts facts = files.Get(Path.Combine(System32, name));
                Assert.True(facts.ByMicrosoft, name + ": " + facts.Signature + " " + facts.Signer);
            });
            Assert.Equal(Signature.NotSigned, files.Get(typeof(CollectTests).Assembly.Location).Signature);
            Assert.False(files.Get(@"C:\нет\такого.exe").Exists);
        }

        [Fact]
        public void Changed_file_loses_its_signature()
        {
            string source = Process.GetProcessesByName("explorer").First().MainModule.FileName;
            string copy = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            try
            {
                File.Copy(source, copy);
                Assert.True(new FileInspector().Get(copy).ByMicrosoft);
                using (var stream = new FileStream(copy, FileMode.Open))
                {
                    stream.Position = stream.Length / 2;
                    int value = stream.ReadByte();
                    stream.Position--;
                    stream.WriteByte((byte)(value ^ 0xFF));
                }
                Assert.True(new FileInspector().Get(copy).Unsigned);
            }
            finally
            {
                File.Delete(copy);
            }
        }

        [Fact]
        public void Package_signature_counts_only_in_the_protected_folder()
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + @"\WindowsApps\";
            Assert.Equal(home + "App_1_x64__abc", StorePackages.RootOf(home + @"App_1_x64__abc\bin\a.exe"));
            Assert.Null(StorePackages.RootOf(@"C:\Users\Public\WindowsApps\App_1_x64__abc\a.exe"));
        }

        [Fact]
        public void Logon_screen_buttons_of_this_windows_are_genuine()
        {
            var snapshot = new Snapshot();
            ServiceCollector.Hijacks(snapshot, new FileInspector());
            List<HijackFact> buttons = snapshot.Hijacks.Where(h => h.Kind == "accessibility").ToList();
            Assert.NotEmpty(buttons);
            Assert.All(buttons, b => Assert.Null(b.Value));
        }

        [Fact]
        public void Own_process_is_visible_with_path_and_processor_time()
        {
            Process self = Process.GetCurrentProcess();
            Assert.Equal(self.MainModule.FileName, ProcessTables.Path(self.Id), true);
            long before = ProcessTables.Times()[self.Id];
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < 300) Thread.SpinWait(1000);
            Assert.True(ProcessTables.Times()[self.Id] - before > 1500000);
        }

        /// <summary>По щелчкам таймера занятый поток получал от трети до двух третей своего времени, и майнер не дотягивал до порога.</summary>
        [Fact]
        public void Processor_time_agrees_with_the_cycle_counter_of_windows()
        {
            Process self = Process.GetCurrentProcess();
            double cyclesPerUnit = (int)Registry.GetValue(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "~MHz", null) / 10.0;
            var shares = new List<double>();
            for (int i = 0; i < 6; i++)
            {
                long before = ProcessTables.Times()[self.Id];
                Assert.True(QueryProcessCycleTime(self.Handle, out ulong start));
                var clock = Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < 100) Thread.SpinWait(1000);
                Assert.True(QueryProcessCycleTime(self.Handle, out ulong end));
                shares.Add((ProcessTables.Times()[self.Id] - before) / ((end - start) / cyclesPerUnit));
            }
            // Границы отсчёта у программы чуть шире, поэтому доля немного больше единицы.
            Assert.All(shares, share => Assert.InRange(share, 0.99, 1.5));
        }

        [DllImport("kernel32.dll")]
        private static extern bool QueryProcessCycleTime(IntPtr process, out ulong cycles);

        [Fact]
        public void Paths_of_system_processes_are_visible_without_admin_rights()
        {
            Process[] services = Process.GetProcessesByName("services");
            Assert.NotEmpty(services);
            Assert.Equal(Path.Combine(System32, "services.exe"), ProcessTables.Path(services[0].Id), true);
        }

        [Fact]
        public void Process_left_out_of_the_list_is_found_and_the_rest_are_not()
        {
            int self = Process.GetCurrentProcess().Id;
            List<int> honest = HiddenProcesses.Find(() => ProcessTables.Times().Keys, out _);
            List<int> cheated = HiddenProcesses.Find(() => ProcessTables.Times().Keys.Where(id => id != self).ToList(), out _);
            Assert.Empty(honest);
            Assert.Equal(new[] { self }, cheated);
        }

        [Fact]
        public void Closed_process_that_someone_still_holds_is_not_hidden()
        {
            using (Process held = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit") { UseShellExecute = false, CreateNoWindow = true }))
            {
                IntPtr handle = held.Handle;
                held.WaitForExit();
                Assert.DoesNotContain(held.Id, HiddenProcesses.Find(() => ProcessTables.Times().Keys, out List<int> closed));
                Assert.DoesNotContain(held.Id, closed);
                GC.KeepAlive(handle);
            }
        }

        [Theory]
        [InlineData(@"\\server\share\a.exe", true)]
        [InlineData(@"\\?\UNC\server\share\a.exe", true)]
        [InlineData(@"//server/share/a.exe", true)]
        [InlineData(@"\\?\C:\Windows\notepad.exe", false)]
        [InlineData(@"C:\Windows\notepad.exe", false)]
        [InlineData("notepad.exe", false)]
        [InlineData(null, false)]
        public void Network_path_is_recognised_without_touching_it(string path, bool expected)
        {
            Assert.Equal(expected, LocalFiles.IsRemote(path));
            if (expected) Assert.True(new FileInspector().Get(path).Remote);
        }

        [Fact]
        public void Launch_record_of_the_desktop_is_read()
        {
            string system = Environment.SystemDirectory;
            Assert.Equal(@"C:\Users\Public\a.exe", LaunchCollector.FromExplorer(@"P:\Hfref\Choyvp\n.rkr"));
            Assert.Equal(system + @"\cmd.exe", LaunchCollector.FromExplorer(@"{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\pzq.rkr"));
        }

        [Fact]
        public void Journal_is_not_lost_when_several_steps_write_at_once()
        {
            var snapshot = new Snapshot();
            Parallel.For(0, 200, i =>
            {
                snapshot.AddJournal(new[] { new JournalFact { Text = "a" + i }, new JournalFact { Text = "b" + i } });
                Assert.All(snapshot.Journal, Assert.NotNull);
            });
            Assert.Equal(400, snapshot.Journal.Select(j => j.Text).Distinct().Count());
        }

        [Fact]
        public async Task Queue_survives_steps_that_finish_instantly()
        {
            for (int round = 0; round < 25; round++)
            {
                KeyValuePair<string, Action>[] steps = Enumerable.Range(0, 12).Select(i => new KeyValuePair<string, Action>("шаг" + i, () => { })).ToArray();
                await new Scanner(Path.GetTempPath()).RunSteps(null, CancellationToken.None, steps);
            }
        }

        [Fact]
        public async Task Stop_does_not_wait_for_a_slow_step()
        {
            // Шаг стоит, пока его не отпустят: если бы остановка ждала его, он успел бы закончить сам.
            using (var stop = new CancellationTokenSource(200))
            {
                var release = new ManualResetEventSlim();
                bool finished = false;
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new Scanner(Path.GetTempPath()).RunSteps(null, stop.Token, new KeyValuePair<string, Action>("медленный", () =>
                {
                    release.Wait(TimeSpan.FromSeconds(20));
                    finished = true;
                })));
                Assert.False(finished);
                release.Set();
            }
        }
    }
}
