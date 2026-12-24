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
        public Action Downloaded { get; set; }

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
            Downloaded?.Invoke();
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

            // Антивирус держит прежний файл: новый не встаёт, и лишнего рядом не остаётся.
            using (new FileStream(At("p.exe"), FileMode.Open, FileAccess.Read, FileShare.Read)) Assert.Throws<IOException>(() => Package.Replace(At("p.exe"), new MemoryStream(new byte[1])));
            Assert.Equal("прежний", File.ReadAllText(At("p.exe")));
            Assert.Single(Directory.GetFiles(_home));
            // Первая установка сорвалась: обрезанной программы на диске нет.
            Assert.Throws<IOException>(() => Package.Replace(At("q.exe"), new BrokenStream()));
            Assert.Single(Directory.GetFiles(_home));
        }

        [Fact]
        public void Only_own_leftovers_are_cleaned_up()
        {
            foreach (string name in new[] { "p.exe", "p.exe.0a1b2c3d.old", "p.exe.new", "p.exe.backup.old", "p.exe.config", "q.exe.0a1b2c3d.old" }) File.WriteAllText(At(name), "");
            Package.CleanUp(At("p.exe"));
            Assert.Equal(new[] { "p.exe", "p.exe.backup.old", "p.exe.config", "q.exe.0a1b2c3d.old" }, Directory.GetFiles(_home).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
            Package.CleanUp(Path.Combine(_home, "нет такой папки", "p.exe"));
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

            byte[] fresh = NewerProgram();
            releases.Archive = Zip(fresh);
            await Updater.RunAsync(releases, At("Моя проверка.exe"), folder, null, CancellationToken.None);
            Assert.Equal(fresh, File.ReadAllBytes(At("Моя проверка.exe")));
            Assert.Equal(new[] { At("Моя проверка.exe") }, Directory.GetFileSystemEntries(_home));
        }

        /// <summary>Программа с тем же названием и версией 9.8.7: настоящей следующей версии у теста нет.</summary>
        private byte[] NewerProgram()
        {
            var how = new System.CodeDom.Compiler.CompilerParameters { GenerateExecutable = true, OutputAssembly = At("newer.exe") };
            using (var compiler = new Microsoft.CSharp.CSharpCodeProvider())
                Assert.False(compiler.CompileAssemblyFromSource(how, "[assembly: System.Reflection.AssemblyProduct(\"PC Check\")] [assembly: System.Reflection.AssemblyFileVersion(\"9.8.7.0\")] class P { static void Main() { } }").Errors.HasErrors);
            byte[] program = File.ReadAllBytes(At("newer.exe"));
            File.Delete(At("newer.exe"));
            return program;
        }

        private static byte[] Zip(byte[] program)
        {
            using (var memory = new MemoryStream())
            {
                using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, true))
                using (Stream entry = archive.CreateEntry("PcCheck.exe").Open()) entry.Write(program, 0, program.Length);
                return memory.ToArray();
            }
        }

        [Fact]
        public async Task Update_succeeds_even_if_its_folder_is_still_in_use()
        {
            File.WriteAllText(At("p.exe"), "прежняя");
            byte[] fresh = NewerProgram();
            string folder = At("update");
            var releases = new FakeReleases { Tag = "v9.8.7", Archive = Zip(fresh) };
            FileStream held = null;
            releases.Downloaded = () => held = new FileStream(Path.Combine(folder, "занят"), FileMode.Create, FileAccess.Write, FileShare.None);
            await Updater.RunAsync(releases, At("p.exe"), folder, null, CancellationToken.None);
            using (held) Assert.True(Directory.Exists(folder));
            Assert.Equal(fresh, File.ReadAllBytes(At("p.exe")));

            // Остаток прошлого раза следующему обновлению не мешает.
            releases.Downloaded = null;
            await Updater.RunAsync(releases, At("p.exe"), folder, null, CancellationToken.None);
            Assert.False(Directory.Exists(folder));
        }

        /// <summary>Без прав администратора проверяется всё, кроме самого запроса прав: он появился бы на экране.</summary>
        [Fact]
        public void Helper_works_while_its_files_are_held()
        {
            // Отчёт без имени файла: программа сразу закрывается с кодом 2.
            Exception refusal = Assert.Throws<IOException>(() => SetupWork.RunCopy(Built, OwnProgram.ReportArgument, Scanner.IsElevated ? "runas" : "open"));
            Assert.Equal(SetupWork.Reason(2), refusal.Message);
        }

        [Fact]
        public void Rights_are_not_asked_beside_a_foreign_settings_file()
        {
            // У программы, которая выполняет тесты, такой файл есть. Без него тест попросил бы права администратора по-настоящему.
            Assert.True(File.Exists(OwnProgram.Path + ".config"), OwnProgram.Path);
            Assert.Contains(".config", Assert.Throws<InvalidOperationException>(() => OwnProgram.StartAsAdministrator(OwnProgram.ReportArgument)).Message);
        }

        [Fact]
        public void One_failed_step_does_not_stop_the_others()
        {
            int done = 0;
            Assert.Null(SetupWork.Afterwards(() => done++));
            string told = SetupWork.Afterwards(() => throw new TimeoutException("первое"), () => done++, () => throw new IOException("второе"));
            Assert.Equal(2, done);
            Assert.Contains("первое. второе", told);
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

                    bool ours = AdminFolder.IsTrusted(At("data"));
                    installer.Remove(true);
                    Assert.False(Directory.Exists(installer.Folder));
                    Assert.Empty(Directory.GetFiles(At("menu")));
                    Assert.Null(machine.OpenSubKey(entry));
                    // Папка, созданная без прав администратора, остаётся на месте: в ней может быть чужое.
                    Assert.Equal(!ours, Directory.Exists(At("data")));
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
            File.WriteAllText(At("a.exe"), "");
            Assert.False(Updater.NeedsAdministrator(At("a.exe")));
            using (Process self = Process.GetCurrentProcess()) Assert.False(Updater.NeedsAdministrator(Copy(self.MainModule.FileName)));
            Assert.Equal(!Scanner.IsElevated, Updater.NeedsAdministrator(Path.Combine(Environment.SystemDirectory, "a.exe")));
        }

        [Fact]
        public void Old_records_do_not_move_through_a_link()
        {
            foreach (string folder in new[] { "прежняя", "чужая", "новая" }) Directory.CreateDirectory(At(folder));
            File.WriteAllText(At(@"прежняя\знакомое.txt"), "отметки");
            using (Process link = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + At("ссылка") + "\" \"" + At("чужая") + "\"") { UseShellExecute = false, CreateNoWindow = true })) link.WaitForExit();

            OldNames.MoveFiles(At("прежняя"), At("ссылка"));
            Assert.Empty(Directory.GetFiles(At("чужая")));
            OldNames.MoveFiles(At("прежняя"), At("новая"));
            Assert.Equal("отметки", File.ReadAllText(At(@"новая\known.txt")));
            // Файл, который положил не администратор, полной проверке не указ, даже если папка своя.
            Assert.Equal(Scanner.IsElevated, AdminFolder.IsTrusted(At(@"новая\known.txt")));
            Directory.Delete(At("ссылка"));
        }

        [Fact]
        public void Switched_off_start_stays_switched_off_under_the_new_name()
        {
            string path = @"Software\PcCheckNames" + Path.GetFileName(_home);
            var off = new byte[] { 3, 0, 0, 0, 1 };
            try
            {
                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(path)) key.SetValue("Проверка ПК", off, RegistryValueKind.Binary);
                OldNames.Rename(Registry.CurrentUser, path);
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(path))
                {
                    Assert.Equal(new[] { "PcCheck" }, key.GetValueNames());
                    Assert.Equal(off, key.GetValue("PcCheck"));
                }
                OldNames.Rename(Registry.CurrentUser, path + @"\нет");
            }
            finally
            {
                Registry.CurrentUser.DeleteSubKeyTree(path, false);
            }
        }

        private string Copy(string file)
        {
            File.Copy(file, At("copy.exe"));
            return At("copy.exe");
        }

        [Fact]
        public void Name_of_the_shortcut_is_known_in_every_language() =>
            Assert.All(Lang.All, l => Assert.True(!Lang.Read(l.Code).TryGetValue("Проверка ПК", out string name) || Installer.Names.Contains(name), l.Code));
    }
}
