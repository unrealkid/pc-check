using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using PcCheck.Checks;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>
    /// Программа, которая запускается ненадолго и закрывается сама, в списке процессов не попадётся.
    /// Но Windows ведёт несколько своих списков запусков, и стирать их вирусы обычно забывают.
    /// </summary>
    internal static class LaunchCollector
    {
        private const string Explorer = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count";
        private const string Compatibility = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
        private const string Names = @"Local Settings\Software\Microsoft\Windows\Shell\MuiCache";

        /// <summary>Общие папки в списке проводника записаны кодами.</summary>
        private static readonly Dictionary<string, string> Folders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["{6D809377-6AF0-444B-8957-A3773F02200E}"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            ["{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"] = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ["{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"] = Environment.SystemDirectory,
            ["{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}"] = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            ["{F38BF404-1D43-42F2-9305-67DE0B28FC23}"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        };

        private static readonly Regex Program = new Regex(@"\.(exe|com|scr|pif|bat|cmd)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly Regex Prefetched = new Regex(@"^(.+)-[0-9A-F]{6,8}\.pf$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static void Launches(Snapshot snapshot, FileInspector files)
        {
            var found = new List<LaunchFact>();
            var closed = new ClosedPlaces();
            foreach (string sid in Hives.OpenUsers(closed.AddUser))
            {
                using (RegistryKey key = Hives.OpenUser(sid, Explorer, closed.Add))
                    foreach (string name in key?.GetValueNames() ?? new string[0])
                        Add(found, FromExplorer(name), key.GetValue(name) is byte[] data && data.Length >= 68 ? Time(data, 60) : null, T("меню и рабочий стол"));
                using (RegistryKey key = Hives.OpenUser(sid, Compatibility, closed.Add))
                    foreach (string name in key?.GetValueNames() ?? new string[0]) Add(found, name, null, T("журнал совместимости"));
                using (RegistryKey key = Hives.OpenUser(sid + "_Classes", Names, closed.Add))
                    foreach (string name in key?.GetValueNames() ?? new string[0])
                        Add(found, Regex.Replace(name, @"\.(FriendlyAppName|ApplicationCompany)$", ""), null, T("список названий программ"));
            }

            if (snapshot.Elevated) Background(found, snapshot, closed);
            else snapshot.Note("launches", T("Без прав администратора не видны фоновые запуски, только то, что открывали через рабочий стол и меню"));

            closed.NoteIn(snapshot, "launches");

            List<LaunchFact> launches = found.Where(l => !OwnProgram.Is(l.Path))
                .GroupBy(l => l.Path ?? l.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.OrderByDescending(l => l.When ?? DateTime.MinValue).First()).ToList();

            // Подписи нужны только там, где от них зависит вывод: программ в списках больше тысячи.
            List<LaunchFact> doubtful = launches.Where(l => l.Path != null && LaunchChecks.IsDoubtful(l)).ToList();
            files.Warm(doubtful.Select(l => l.Path));
            foreach (LaunchFact launch in doubtful) launch.File = files.Get(launch.Path);
            snapshot.Launches = launches;
        }

        /// <summary>Списки, куда попадают и запуски без окна: их ведёт сама система.</summary>
        private static void Background(List<LaunchFact> found, Snapshot snapshot, ClosedPlaces closed)
        {
            foreach (string service in new[] { "bam", "dam" })
                using (RegistryKey users = Hives.OpenMachine(@"SYSTEM\CurrentControlSet\Services\" + service + @"\State\UserSettings", closed: closed.Add))
                    foreach (string sid in users?.GetSubKeyNames() ?? new string[0])
                        using (RegistryKey key = Hives.Open(users, sid, closed.Add))
                            foreach (string name in key?.GetValueNames() ?? new string[0])
                                if (key.GetValue(name) is byte[] data && data.Length >= 8) Add(found, ProcessTables.FromDevice(name) ?? name, Time(data, 0), T("журнал фоновых запусков"));

            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
            try
            {
                foreach (FileInfo file in new DirectoryInfo(folder).GetFiles("*.pf"))
                    if (Prefetched.Match(file.Name) is Match match && match.Success)
                        found.Add(new LaunchFact { Name = match.Groups[1].Value.ToLowerInvariant(), When = file.LastWriteTime, Source = T("папка Prefetch") });
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                snapshot.Note("launches", T("Папку Prefetch прочитать не удалось"));
            }
        }

        private static void Add(List<LaunchFact> found, string path, DateTime? when, string source)
        {
            path = PathForm.Plain(path);
            if (path == null || !Program.IsMatch(path)) return;
            found.Add(new LaunchFact { Name = Judgement.FileName(path), Path = path.IndexOf(":\\", StringComparison.Ordinal) == 1 || path.StartsWith(@"\\", StringComparison.Ordinal) ? path : null, When = when, Source = source });
        }

        private static DateTime? Time(byte[] data, int offset)
        {
            long time = BitConverter.ToInt64(data, offset);
            return time > 0 && time < DateTime.UtcNow.AddDays(1).ToFileTimeUtc() ? DateTime.FromFileTimeUtc(time).ToLocalTime() : (DateTime?)null;
        }

        /// <summary>Проводник хранит имена со сдвигом букв на 13.</summary>
        internal static string FromExplorer(string name)
        {
            string text = new string(name.Select(c => c >= 'a' && c <= 'z' ? (char)('a' + (c - 'a' + 13) % 26) : c >= 'A' && c <= 'Z' ? (char)('A' + (c - 'A' + 13) % 26) : c).ToArray());
            int end = text.StartsWith("{", StringComparison.Ordinal) ? text.IndexOf('}') + 1 : 0;
            return end > 0 && Folders.TryGetValue(text.Substring(0, end), out string folder) ? folder + text.Substring(end) : text;
        }
    }
}
