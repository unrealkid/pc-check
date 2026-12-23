using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;
using Xunit;
using Xunit.Abstractions;

namespace PcCheck.Tests
{
    /// <summary>История и сравнение настроек на настоящей Windows, где идут тесты.</summary>
    public class PastCollectTests
    {
        private readonly ITestOutputHelper _output;

        public PastCollectTests(ITestOutputHelper output) => _output = output;

        [Fact]
        public async Task Past_of_this_computer_is_put_together()
        {
            Stopwatch clock = Stopwatch.StartNew();
            Snapshot s = await new Scanner(Path.Combine(Path.GetTempPath(), "PcCheck.Tests " + Guid.NewGuid())).PastAsync();
            List<PastEvent> events = Timeline.Build(s);
            _output.WriteLine($"секунд: {clock.Elapsed.TotalSeconds:0.0}, событий: {events.Count}, обычных: {events.Count(e => e.Ordinary)}");
            foreach (JournalKind kind in s.Journal.Select(j => j.Kind).Distinct()) _output.WriteLine($"{kind}: {s.Journal.Count(j => j.Kind == kind)}");
            _output.WriteLine("не прочитано: " + string.Join(", ", s.Failed));
            Assert.NotEmpty(events);
            Assert.False(s.Failed.ContainsKey("defenderlog"));
            Assert.All(events, e => Assert.False(string.IsNullOrWhiteSpace(e.Title)));
        }

        [Fact]
        public async Task Second_look_at_the_settings_is_quiet_and_light()
        {
            var files = new FileInspector(true);
            var changes = new WatchChanges(DateTime.Now, files);
            Func<Task<Snapshot>> look = () => new Scanner(Path.GetTempPath(), files).SetupAsync(TimeSpan.FromMinutes(6));
            Assert.Empty(changes.Compare(await look()));
            TimeSpan before = Process.GetCurrentProcess().TotalProcessorTime;
            Stopwatch clock = Stopwatch.StartNew();
            Snapshot again = await look();
            _output.WriteLine($"второй взгляд, секунд: {clock.Elapsed.TotalSeconds:0.0}, из них процессор: {(Process.GetCurrentProcess().TotalProcessorTime - before).TotalSeconds:0.0}");
            Assert.Empty(changes.Compare(again).Select(e => WatchChecks.Judge(e).Title));
        }

        [Fact]
        public void Words_of_a_miner_are_found_across_blocks_and_never_in_this_program()
        {
            const string words = "stratum+tcp://%s:%d donate-level randomx";
            Assert.True(MinerWords.AreIn(new MemoryStream(Encoding.ASCII.GetBytes(words))));
            foreach (int shift in new[] { 1, 6, 12, 30 })
            {
                var big = new byte[3 << 20];
                Encoding.ASCII.GetBytes(words).CopyTo(big, (1 << 20) - shift);
                Assert.True(MinerWords.AreIn(new MemoryStream(big)));
            }
            Assert.False(MinerWords.AreIn(new MemoryStream(Encoding.ASCII.GetBytes("randomx cryptonight ethash hashrate"))));
            Assert.False(MinerWords.AreIn(new MemoryStream(Encoding.ASCII.GetBytes("stratum+tcp stratum+ssl"))));
            Assert.False(MinerWords.AreIn(typeof(MinerWords).Assembly.Location));
        }

        [Fact]
        public void Lasting_inspector_sees_a_replaced_file()
        {
            string path = Path.GetTempFileName();
            try
            {
                var files = new FileInspector(true);
                FileFacts first = files.Get(path);
                Assert.Same(first, files.Get(path));
                File.WriteAllText(path, "другое содержимое");
                Assert.NotSame(first, files.Get(path));
                File.Delete(path);
                Assert.False(files.Get(path).Exists);
                File.WriteAllText(path, "вернулся");
                Assert.True(files.Get(path).Exists);
            }
            finally
            {
                File.Delete(path);
            }
        }
    }
}
