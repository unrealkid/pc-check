using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using PcCheck.Watch;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Наблюдение и память программ на настоящей Windows, где идут тесты.</summary>
    public sealed class WatchCollectTests : IDisposable
    {
        private readonly string _folder = Path.Combine(Path.GetTempPath(), "PcCheck.Tests " + Guid.NewGuid());

        public void Dispose()
        {
            if (Directory.Exists(_folder)) Directory.Delete(_folder, true);
        }

        [Fact]
        public void Memory_of_an_ordinary_program_holds_its_own_file_and_windows_libraries()
        {
            using (Process program = Process.Start(new ProcessStartInfo("cmd.exe", "/k") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true }))
                try
                {
                    ProcessMemory memory = null;
                    Assert.True(SpinWait.SpinUntil(() => (memory = ProcessMemory.Read(program.Id)) != null && memory.Images.Count > 3, 10000));
                    Assert.True(memory.HasOwnImage);
                    Assert.Contains(memory.Images, i => i.EndsWith(@"\ntdll.dll", StringComparison.OrdinalIgnoreCase));
                }
                finally
                {
                    program.StandardInput.Close();
                    if (!program.WaitForExit(5000)) program.Kill();
                }
        }

        [Fact]
        public void New_program_gets_into_a_sample_once_as_fresh()
        {
            using (var sampler = new WatchSampler())
            {
                sampler.Take();
                using (Process program = Process.Start(new ProcessStartInfo("cmd.exe", "/k") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true }))
                {
                    WatchSample first = sampler.Take(), second = sampler.Take();
                    program.StandardInput.Close();
                    if (!program.WaitForExit(5000)) program.Kill();
                    WatchSample last = sampler.Take();

                    Assert.Contains(program.Id, first.Fresh);
                    Assert.EndsWith("cmd.exe", first.Programs[program.Id], StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain(program.Id, second.Fresh);
                    Assert.True(second.Programs.ContainsKey(program.Id));
                    Assert.False(last.Programs.ContainsKey(program.Id));
                    Assert.True(first.Idle >= TimeSpan.Zero);
                }
            }
        }

        [Fact]
        public void Watching_writes_the_journal_and_stops_when_asked()
        {
            Exception failure = null;
            using (var stop = new ManualResetEvent(false))
            using (var finished = new ManualResetEvent(false))
            {
                var watcher = new Watcher(_folder, stop);
                watcher.Finished += error =>
                {
                    failure = error;
                    finished.Set();
                };
                watcher.Start();
                Assert.True(SpinWait.SpinUntil(() => Directory.Exists(_folder) && WatchStore.Load(_folder, DateTime.Today).Any(d => d.Programs.Count > 5), 90000));
                stop.Set();
                Assert.True(finished.WaitOne(30000));
            }
            Assert.Null(failure);
            WatchDay day = WatchStore.LoadDay(_folder, DateTime.Now);
            Assert.Empty(day.Problems);
            Assert.Contains(day.Programs, p => p.Path.EndsWith("explorer.exe", StringComparison.OrdinalIgnoreCase) && !p.Unsigned);
        }

        [Fact]
        public void Watching_reports_a_journal_that_cannot_be_written_and_goes_on()
        {
            Directory.CreateDirectory(_folder);
            string occupied = Path.Combine(_folder, "папка");
            File.WriteAllText(occupied, "здесь файл, а не папка");
            using (var stop = new ManualResetEvent(false))
            using (var failed = new ManualResetEvent(false))
            using (var finished = new ManualResetEvent(false))
            {
                Exception failure = null;
                var watcher = new Watcher(occupied, stop);
                watcher.Said += _ => failed.Set();
                watcher.Finished += error =>
                {
                    failure = error;
                    finished.Set();
                };
                watcher.Start();
                Assert.True(failed.WaitOne(90000));
                Assert.False(finished.WaitOne(1000));
                File.Delete(occupied);
                stop.Set();
                Assert.True(finished.WaitOne(30000));
                Assert.Null(failure);
            }
            Assert.NotEmpty(WatchStore.LoadDay(occupied, DateTime.Now).Programs);
        }

        [Fact]
        public void Old_journal_held_by_another_program_does_not_stop_watching()
        {
            Directory.CreateDirectory(_folder);
            string old = Path.Combine(_folder, "watch 2020-01-01.txt");
            var said = new List<string>();
            using (new FileStream(old, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var stop = new ManualResetEvent(false))
            using (var finished = new ManualResetEvent(false))
            {
                Exception failure = null;
                var watcher = new Watcher(_folder, stop);
                watcher.Said += said.Add;
                watcher.Finished += error =>
                {
                    failure = error;
                    finished.Set();
                };
                watcher.Start();
                Assert.True(SpinWait.SpinUntil(() => WatchStore.LoadDay(_folder, DateTime.Now).Programs.Count > 5, 90000));
                stop.Set();
                Assert.True(finished.WaitOne(30000));
                Assert.Null(failure);
            }
            // Наблюдение настоящее, поэтому рядом могут оказаться слова о том, что запущено на этом компьютере.
            Assert.Single(said, text => text.Contains("watch 2020-01-01.txt"));
        }

        [Theory]
        [InlineData(@"C:\Windows\win.ini:evil.exe")]
        [InlineData(@"C:\нет такой папки\a.exe")]
        [InlineData("C:\\a|b<c>.exe")]
        public void Strange_path_is_no_reason_to_stop(string path)
        {
            Assert.Null(FileInspector.Stamp(path));
            Assert.False(new FileInspector().Get(path).Trusted);
        }

        [Fact]
        public void Programs_of_windows_run_from_their_own_files()
        {
            var strange = new List<string>();
            foreach (Process process in Process.GetProcesses())
                using (process)
                {
                    string path = ProcessTables.Path(process.Id);
                    if (path == null || path.IndexOf(@"\Windows\", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    // Процесс мог закрываться или только открываться: странным он считается, если и через секунду тот же.
                    if (ProcessMemory.Read(process.Id)?.HasOwnImage != false) continue;
                    Thread.Sleep(1000);
                    if (ProcessMemory.Read(process.Id)?.HasOwnImage == false) strange.Add(path);
                }
            Assert.Empty(strange);
        }

        [Fact]
        public void Running_watch_is_seen_and_stopped_by_its_signal()
        {
            string name = @"Local\PcCheck.Tests." + Guid.NewGuid();
            var control = new WatchControl(_folder, name);
            Assert.False(control.IsRunning);
            control.Stop();

            using (var ready = new ManualResetEvent(false))
            {
                var watch = new Thread(() =>
                {
                    using (var signal = new EventWaitHandle(false, EventResetMode.ManualReset, name))
                    {
                        ready.Set();
                        signal.WaitOne(20000);
                    }
                });
                watch.Start();
                ready.WaitOne();
                Assert.True(control.IsRunning);
                control.Stop();
                Assert.False(control.IsRunning);
                watch.Join();
            }
        }

        [Fact]
        public void Journal_is_written_as_text_next_to_the_days()
        {
            WatchStore.Save(new WatchDay { Date = DateTime.Today, Watched = TimeSpan.FromMinutes(5) }, _folder);
            string path = new WatchControl(_folder).WriteJournal();
            Assert.Equal(_folder, Path.GetDirectoryName(path));
            Assert.Contains("наблюдение шло 5 мин", File.ReadAllText(path));
            Assert.Single(WatchStore.Load(_folder, DateTime.Today));
        }

        [Fact]
        public void Silence_of_the_defender_is_not_consent()
        {
            Assert.Equal(0, OfflineScan.Code(0u));
            Assert.Equal(5, OfflineScan.Code(5u));
            Assert.NotEqual(0, OfflineScan.Code(null));
        }

        [Fact]
        public void Defender_has_the_offline_scan_this_program_asks_for()
        {
            // Только смотрим описание: сам вызов перезагрузил бы компьютер.
            using (var scan = OfflineScan.Open())
            {
                scan.Get();
                var start = scan.Methods["Start"];
                Assert.Null(start.InParameters);
                Assert.Contains("ReturnValue", start.OutParameters.Properties.Cast<System.Management.PropertyData>().Select(p => p.Name));
            }
        }
    }
}
