using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Setup;
using Xunit;

namespace PcCheck.Tests
{
    /// <summary>Подставные выпуски: сеть в тестах не нужна.</summary>
    internal sealed class FakeReleases : IReleases
    {
        private static readonly string Hash = new string('a', 64);

        public string Tag { get; set; } = "v" + Release.Installed;
        public Exception Failure { get; set; }
        public byte[] Archive { get; set; }

        public static string Answer(string tag, string name = null, string address = null, long size = 1000, string digest = null) =>
            "{\"tag_name\":\"" + tag + "\",\"name\":\"x\",\"assets\":[{\"name\":\"PcCheck-Setup.exe\",\"size\":5,\"browser_download_url\":\"https://github.com/x\",\"digest\":null},{\"name\":\"" + (name ?? "PcCheck-" + tag.TrimStart('v') + ".zip") + "\",\"size\":" + size
            + ",\"browser_download_url\":\"" + (address ?? Release.Home + "/releases/download/" + tag + "/PcCheck-" + tag.TrimStart('v') + ".zip") + "\",\"digest\":" + (digest == "нет" ? "null" : "\"" + (digest ?? "sha256:" + Hash) + "\"") + "}]}";

        public static Release Read(string answer) => Release.Read(new MemoryStream(Encoding.UTF8.GetBytes(answer)));

        public async Task<Release> LatestAsync(CancellationToken stop)
        {
            await Task.Yield();
            if (Failure != null) throw Failure;
            return Read(Answer(Tag));
        }

        public Task DownloadAsync(Release release, string path, IProgress<double> progress, CancellationToken stop)
        {
            File.WriteAllBytes(path, Archive);
            progress?.Report(1);
            return Task.CompletedTask;
        }
    }

    public sealed class SetupTests : IDisposable
    {
        private readonly string _home = Path.Combine(Path.GetTempPath(), "PcCheckSetup" + Guid.NewGuid().ToString("N"));

        public SetupTests() => Directory.CreateDirectory(_home);

        public void Dispose() => Directory.Delete(_home, true);

        private string At(string name) => Path.Combine(_home, name);

        /// <summary>Настоящая собранная программа: тесты лежат рядом с ней.</summary>
        private static string Built => typeof(Release).Assembly.Location;

        [Fact]
        public void Release_is_read_from_the_answer_of_github()
        {
            Release release = FakeReleases.Read(FakeReleases.Answer("v9.8.7"));
            Assert.Equal(new Version(9, 8, 7), release.Version);
            Assert.True(release.IsNewer);
            Assert.Equal(Release.Home + "/releases/tag/v9.8.7", release.Page);
            Assert.False(FakeReleases.Read(FakeReleases.Answer("v" + Release.Installed)).IsNewer);
            Assert.False(FakeReleases.Read(FakeReleases.Answer("v1.2.0")).IsNewer);
        }

        public static IEnumerable<object[]> Bad => new[]
        {
            new object[] { "не json" }, new object[] { "{}" }, new object[] { "[]" }, new object[] { FakeReleases.Answer("latest") }, new object[] { FakeReleases.Answer("v9.8") },
            new object[] { FakeReleases.Answer("v9.8.7", name: "Other.zip") },
            new object[] { FakeReleases.Answer("v9.8.7", address: "https://github.com/someone/pc-check/releases/download/v9.8.7/PcCheck-9.8.7.zip") },
            new object[] { FakeReleases.Answer("v9.8.7", address: "http://github.com/unrealkid/pc-check/releases/download/v9.8.7/PcCheck-9.8.7.zip") },
            new object[] { FakeReleases.Answer("v9.8.7", size: 0) }, new object[] { FakeReleases.Answer("v9.8.7", size: Release.LargestPackage + 1L) },
            new object[] { FakeReleases.Answer("v9.8.7", digest: "нет") }, new object[] { FakeReleases.Answer("v9.8.7", digest: "md5:123") },
        };

        [Theory]
        [MemberData(nameof(Bad))]
        public void Strange_answer_is_refused(string answer) => Assert.Throws<InvalidDataException>(() => FakeReleases.Read(answer));

        [Theory]
        [InlineData("https://github.com/a", true)]
        [InlineData("https://api.github.com/a", true)]
        [InlineData("https://release-assets.githubusercontent.com/a?b=c", true)]
        [InlineData("http://github.com/a", false)]
        [InlineData("https://github.com:8443/a", false)]
        [InlineData("https://github.com.example.org/a", false)]
        [InlineData("https://user@github.com/a", false)]
        [InlineData("https://evilgithubusercontent.com/a", false)]
        [InlineData("https://localhost/a", false)]
        public void Only_github_is_trusted(string address, bool expected) => Assert.Equal(expected, Releases.IsGitHub(new Uri(address)));

        private sealed class Net : HttpMessageHandler
        {
            private readonly Func<Uri, HttpResponseMessage> _answer;
            public Net(Func<Uri, HttpResponseMessage> answer) => _answer = answer;
            public List<Uri> Asked { get; } = new List<Uri>();

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken stop)
            {
                Asked.Add(request.RequestUri);
                Assert.Contains("PcCheck/", request.Headers.UserAgent.ToString());
                return Task.FromResult(_answer(request.RequestUri));
            }
        }

        private static HttpResponseMessage Moved(string to)
        {
            var answer = new HttpResponseMessage(HttpStatusCode.Redirect);
            answer.Headers.Location = new Uri(to);
            return answer;
        }

        private static HttpResponseMessage Body(byte[] data) => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };

        [Fact]
        public async Task Archive_is_downloaded_and_checked()
        {
            byte[] data = Enumerable.Range(0, 300000).Select(i => (byte)i).ToArray();
            Release Of(byte[] expected) => FakeReleases.Read(FakeReleases.Answer("v9.8.7", size: data.Length, digest: "sha256:" + FilePrint.Of(expected)));
            var net = new Net(address => address.Host == "github.com" ? Moved("https://release-assets.githubusercontent.com/file") : Body(data));
            using (var releases = new Releases(net))
            {
                await releases.DownloadAsync(Of(data), At("a.zip"), null, CancellationToken.None);
                Assert.Equal(data, File.ReadAllBytes(At("a.zip")));
                Assert.Equal(2, net.Asked.Count);

                await Assert.ThrowsAsync<InvalidDataException>(() => releases.DownloadAsync(Of(new byte[1]), At("b.zip"), null, CancellationToken.None));
                Assert.False(File.Exists(At("b.zip")));
            }
        }

        [Fact]
        public async Task Foreign_address_and_extra_bytes_are_refused()
        {
            Release release = FakeReleases.Read(FakeReleases.Answer("v9.8.7", size: 10));
            var net = new Net(address => address.Host == "github.com" ? Moved("https://example.org/file") : Body(new byte[10]));
            using (var releases = new Releases(net)) await Assert.ThrowsAsync<IOException>(() => releases.DownloadAsync(release, At("a.zip"), null, CancellationToken.None));
            Assert.Single(net.Asked);
            using (var releases = new Releases(new Net(_ => Body(new byte[11])))) await Assert.ThrowsAsync<InvalidDataException>(() => releases.DownloadAsync(release, At("a.zip"), null, CancellationToken.None));
            using (var releases = new Releases(new Net(address => Moved(address.ToString())))) await Assert.ThrowsAsync<IOException>(() => releases.LatestAsync(CancellationToken.None));
            using (var releases = new Releases(new Net(_ => new HttpResponseMessage(HttpStatusCode.NotFound)))) await Assert.ThrowsAsync<IOException>(() => releases.LatestAsync(CancellationToken.None));
            using (var releases = new Releases(new Net(_ => Body(Encoding.UTF8.GetBytes(FakeReleases.Answer("v9.8.7")))))) Assert.Equal(new Version(9, 8, 7), (await releases.LatestAsync(CancellationToken.None)).Version);
            Assert.Empty(Directory.GetFiles(_home));
        }

        private static byte[] Zip(params string[] names)
        {
            using (var memory = new MemoryStream())
            {
                using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, true))
                    foreach (string name in names) archive.CreateEntryFromFile(Built, name);
                return memory.ToArray();
            }
        }

        [Fact]
        public void Only_the_program_leaves_the_archive()
        {
            File.WriteAllBytes(At("good.zip"), Zip("PcCheck.exe", @"..\evil.exe", "other/PcCheck.exe"));
            Assert.Equal(FilePrint.Of(Built), FilePrint.Of(Package.Unpack(At("good.zip"), _home, Release.Installed)));
            Assert.Equal(new[] { "PcCheck.exe", "good.zip" }, Directory.GetFileSystemEntries(_home).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
            Assert.False(File.Exists(Path.Combine(Path.GetDirectoryName(_home), "evil.exe")));

            Assert.Throws<InvalidDataException>(() => Package.Unpack(At("good.zip"), _home, new Version(9, 8, 7)));
            Assert.False(File.Exists(At("PcCheck.exe")));
            File.WriteAllBytes(At("empty.zip"), Zip("other/PcCheck.exe"));
            Assert.Throws<InvalidDataException>(() => Package.Unpack(At("empty.zip"), _home, Release.Installed));
        }

        [Fact]
        public void Working_program_is_replaced_and_the_old_file_goes_later()
        {
            string target = At("sleeper.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), target);
            using (Process running = Process.Start(new ProcessStartInfo(target, "-n 60 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
            {
                try
                {
                    using (var fresh = new MemoryStream(new byte[] { 1, 2, 3 })) Package.Replace(target, fresh);
                    Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(target));
                    Assert.False(running.HasExited);
                    Assert.Single(Directory.GetFiles(_home, "*.old"));
                    Package.CleanUp(target);
                    Assert.Single(Directory.GetFiles(_home, "*.old"));
                }
                finally
                {
                    running.Kill();
                    running.WaitForExit();
                }
            }
            Package.CleanUp(target);
            Assert.Equal(new[] { target }, Directory.GetFiles(_home));
        }

        private sealed class BrokenStream : MemoryStream
        {
            public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken stop) => throw new IOException("диск переполнен");
            public override bool CanRead => true;
            public override int Read(byte[] buffer, int offset, int count) => throw new IOException("диск переполнен");
        }

        [Fact]
        public void Failed_replacement_returns_the_old_file()
        {
            File.WriteAllText(At("p.exe"), "прежний");
            Assert.Throws<IOException>(() => Package.Replace(At("p.exe"), new BrokenStream()));
            Assert.Equal("прежний", File.ReadAllText(At("p.exe")));
            Assert.Single(Directory.GetFiles(_home));
        }

        [Fact]
        public async Task Update_puts_the_new_program_in_place_and_cleans_up()
        {
            File.WriteAllText(At("Моя проверка.exe"), "прежняя");
            string folder = At("update");
            var releases = new FakeReleases { Archive = Zip("PcCheck.exe") };
            await Assert.ThrowsAsync<InvalidOperationException>(() => Updater.RunAsync(releases, At("Моя проверка.exe"), folder, null, CancellationToken.None));
            Assert.Equal("прежняя", File.ReadAllText(At("Моя проверка.exe")));

            // В архиве лежит нынешняя версия, а выпуск назван новее: такая подмена не проходит.
            releases.Tag = "v9.8.7";
            await Assert.ThrowsAsync<InvalidDataException>(() => Updater.RunAsync(releases, At("Моя проверка.exe"), folder, null, CancellationToken.None));
            Assert.Equal("прежняя", File.ReadAllText(At("Моя проверка.exe")));
            Assert.False(Directory.Exists(folder));
        }

        [Fact]
        public void Installation_leaves_traces_and_removal_takes_them_away()
        {
            const string root = @"Software\PcCheckSetupTest";
            using (RegistryKey machine = Registry.CurrentUser.CreateSubKey(root + Path.GetFileName(_home)))
                try
                {
                    var installer = new Installer { Folder = At("Program Files"), Menu = At("menu"), Desktop = At("desktop"), Data = At("data"), Away = _home, Machine = machine };
                    foreach (string folder in new[] { "menu", "desktop", "data" }) Directory.CreateDirectory(At(folder));
                    File.WriteAllText(At(@"menu\PC Check.lnk"), "ярлык прежней установки");
                    Assert.Null(installer.Version);

                    installer.Install(Built, true);
                    Assert.Equal(Release.Installed, installer.Version);
                    Assert.Equal(FilePrint.Of(Built), FilePrint.Of(installer.Program));
                    Assert.Equal(new[] { At(@"menu\Проверка ПК.lnk") }, Directory.GetFiles(At("menu")));
                    Assert.Equal(new[] { At(@"desktop\Проверка ПК.lnk") }, Directory.GetFiles(At("desktop")));
                    Assert.Contains("PcCheck.exe", Encoding.Unicode.GetString(File.ReadAllBytes(At(@"menu\Проверка ПК.lnk"))) + Encoding.ASCII.GetString(File.ReadAllBytes(At(@"menu\Проверка ПК.lnk"))));

                    string entry = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PcCheck";
                    using (RegistryKey about = machine.OpenSubKey(entry))
                    {
                        Assert.Equal("Проверка ПК", about.GetValue("DisplayName"));
                        Assert.Equal(Release.Installed.ToString(), about.GetValue("DisplayVersion"));
                        Assert.Equal("\"" + installer.Program + "\" --uninstall", about.GetValue("UninstallString"));
                    }

                    installer.Install(Built, false);
                    Assert.Empty(Directory.GetFiles(At("desktop")));
                    Assert.Single(Directory.GetFiles(installer.Folder));

                    installer.Remove(true);
                    Assert.False(Directory.Exists(installer.Folder));
                    Assert.Empty(Directory.GetFiles(At("menu")));
                    Assert.Null(machine.OpenSubKey(entry));
                    // Эту папку создавал не администратор, поэтому чужое в ней остаётся на месте.
                    Assert.True(Directory.Exists(At("data")));
                }
                finally
                {
                    Registry.CurrentUser.DeleteSubKeyTree(root + Path.GetFileName(_home));
                }
        }

        [Fact]
        public void Helper_returns_the_reason_as_a_code()
        {
            Assert.Equal(0, SetupWork.Do(() => { }));
            int code = SetupWork.Do(() => File.ReadAllText(At("нет такого.txt")));
            Assert.NotEqual(0, code);
            Assert.False(string.IsNullOrWhiteSpace(SetupWork.Reason(code)));
            Assert.False(string.IsNullOrWhiteSpace(SetupWork.Reason(-1)));
            Assert.False(Updater.NeedsAdministrator(At("a.exe")));
            Assert.Equal(!Scanner.IsElevated, Updater.NeedsAdministrator(Path.Combine(Environment.SystemDirectory, "a.exe")));
        }

        [Fact]
        public void Name_of_the_shortcut_is_known_in_every_language() =>
            Assert.All(Lang.All, l => Assert.True(!Lang.Read(l.Code).TryGetValue("Проверка ПК", out string name) || Installer.Names.Contains(name), l.Code));
    }
}
