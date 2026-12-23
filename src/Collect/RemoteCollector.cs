using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class RemoteCollector
    {
        public static void Sessions(Snapshot snapshot) => snapshot.Sessions = SystemTables.Sessions();

        public static void RemoteDesktop(Snapshot snapshot)
        {
            const string server = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
            var closed = new ClosedPlaces();
            using (RegistryKey key = Hives.OpenMachine(server, closed: closed.Add))
            using (RegistryKey tcp = Hives.OpenMachine(server + @"\WinStations\RDP-Tcp", closed: closed.Add))
            using (RegistryKey rules = Hives.OpenMachine(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", closed: closed.Add))
            using (RegistryKey lsa = Hives.OpenMachine(@"SYSTEM\CurrentControlSet\Control\Lsa", closed: closed.Add))
            {
                int denied = Hives.Number(rules, "fDenyTSConnections", Hives.Number(key, "fDenyTSConnections", 1));
                snapshot.RemoteDesktop = new RemoteDesktopFact
                {
                    Enabled = denied == 0,
                    Port = Hives.Number(tcp, "PortNumber", 3389),
                    ShadowMode = Hives.Number(rules, "Shadow", -1),
                    PasswordlessAllowed = Hives.Number(lsa, "LimitBlankPasswordUse", 1) == 0,
                };
            }
            closed.NoteIn(snapshot, "rdp");
        }

        public static void Installed(Snapshot snapshot)
        {
            const string path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
            var found = new List<InstalledProgram>();
            var closed = new ClosedPlaces();
            using (RegistryKey key = Hives.OpenMachine(path, false, closed.Add)) Add(found, key, closed);
            if (Environment.Is64BitOperatingSystem)
                using (RegistryKey key = Hives.OpenMachine(path, true, closed.Add)) Add(found, key, closed);
            foreach (string sid in Hives.OpenUsers(closed.AddUser))
                using (RegistryKey key = Hives.OpenUser(sid, path, closed.Add)) Add(found, key, closed);
            closed.NoteIn(snapshot, "installed");
            snapshot.Installed = found.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
        }

        private static void Add(List<InstalledProgram> found, RegistryKey root, ClosedPlaces closed)
        {
            foreach (string id in root?.GetSubKeyNames() ?? new string[0])
                using (RegistryKey key = Hives.Open(root, id, closed.Add))
                    if (key?.GetValue("DisplayName") is string name && name.Trim().Length > 0)
                        found.Add(new InstalledProgram
                        {
                            Name = name.Trim(),
                            Publisher = key.GetValue("Publisher") as string,
                            Location = key.GetValue("InstallLocation") as string,
                            InstallDate = key.GetValue("InstallDate") as string,
                        });
        }

        /// <summary>Журналы входящих подключений ведут сами программы удалённого доступа. Строки показываются как есть.</summary>
        public static void ToolLogs(Snapshot snapshot)
        {
            string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            AddLog(snapshot, "AnyDesk", Path.Combine(common, @"AnyDesk\connection_trace.txt"));
            foreach (string profile in Hives.ProfileFolders())
                AddLog(snapshot, "AnyDesk", Path.Combine(profile, @"AppData\Roaming\AnyDesk\connection_trace.txt"));

            var programs = new[] { Environment.GetEnvironmentVariable("ProgramW6432"), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) };
            foreach (string folder in programs.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase))
                AddLog(snapshot, "TeamViewer", Path.Combine(folder, @"TeamViewer\Connections_incoming.txt"));
        }

        private static void AddLog(Snapshot snapshot, string tool, string path)
        {
            const int tail = 64 * 1024;
            try
            {
                if (!File.Exists(path)) return;
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length > tail) stream.Seek(-tail, SeekOrigin.End);
                    using (var reader = new StreamReader(stream, Encoding.UTF8, true))
                    {
                        var lines = reader.ReadToEnd().Replace("\0", "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
                        snapshot.RemoteToolLogs.Add(new RemoteToolLog { Tool = tool, Path = path, LastLines = lines.Skip(Math.Max(0, lines.Count - 8)).ToList() });
                    }
                }
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                snapshot.Partial["toollogs"] = F($"Не прочитан журнал {tool}: {error.Message}");
            }
        }
    }
}
