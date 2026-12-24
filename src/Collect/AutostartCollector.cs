using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Win32;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class AutostartCollector
    {
        private const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

        private static readonly string[] RunKeys =
        {
            Run,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        };

        /// <summary>Здесь диспетчер задач помнит, что человек выключил.</summary>
        private const string Approved = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";

        private const string UserWindows = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";

        public static void RunEntries(Snapshot snapshot, FileInspector files)
        {
            var found = new List<AutostartFact>();
            var closed = new ClosedPlaces();
            void Values(RegistryKey key, string location, string home = null, params string[] only)
            {
                if (!AddValues(found, key, location, home, only)) closed.Add(location);
            }
            foreach (string path in RunKeys)
            {
                using (RegistryKey key = Hives.OpenMachine(path, false, _ => closed.Add(@"HKLM\" + path))) Values(key, @"HKLM\" + path);
                if (Environment.Is64BitOperatingSystem)
                    using (RegistryKey key = Hives.OpenMachine(path, true, _ => closed.Add(StoredText.Machine32 + path))) Values(key, StoredText.Machine32 + path);
            }
            HashSet<string> Machine(string branch)
            {
                using (RegistryKey key = Hives.OpenMachine(Approved + branch, closed: _ => closed.Add(@"HKLM\" + Approved + branch))) return SwitchedOff(key);
            }
            SwitchOff(found, @"HKLM\" + Run, Machine("Run"));
            SwitchOff(found, StoredText.Machine32 + Run, Machine("Run32"));

            string own;
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) own = identity.User?.Value;
            Dictionary<string, string> profiles = Hives.Profiles();
            List<string> loaded = Hives.UserSids();
            List<string> open = Hives.OpenUsers(sid =>
            {
                snapshot.Note("run", T("Нет доступа к автозапуску другого вошедшего пользователя"));
                snapshot.Closed[sid] = KnownKind.Autostart;
            });
            HashSet<string> User(string sid, string branch)
            {
                using (RegistryKey key = Hives.OpenUser(sid, Approved + branch, _ => closed.Add(@"HKCU\" + Approved + branch))) return SwitchedOff(key);
            }
            foreach (string sid in open)
            {
                string home = sid != own && profiles.TryGetValue(sid, out string folder) ? folder : null;
                int before = found.Count;
                foreach (string path in RunKeys)
                    using (RegistryKey key = Hives.OpenUser(sid, path, _ => closed.Add(@"HKCU\" + path))) Values(key, @"HKCU\" + path, home);
                using (RegistryKey key = Hives.OpenUser(sid, UserWindows, _ => closed.Add(@"HKCU\" + UserWindows))) Values(key, @"HKCU\" + UserWindows, home, "Load", "Run");
                using (RegistryKey key = Hives.OpenUser(sid, "Environment", _ => closed.Add(@"HKCU\Environment"))) Values(key, @"HKCU\Environment", home, "UserInitMprLogonScript");
                foreach (AutostartFact entry in found.Skip(before)) entry.User = sid;
                SwitchOff(found.Skip(before), @"HKCU\" + Run, User(sid, "Run"));
            }

            AddFolder(found, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), snapshot, null, Machine("StartupFolder"));
            foreach (string sid in profiles.Keys)
            {
                bool isOpen = open.Contains(sid, StringComparer.OrdinalIgnoreCase);
                HashSet<string> off = isOpen ? User(sid, "StartupFolder") : new HashSet<string>();
                string usual = Path.Combine(profiles[sid], @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), moved = isOpen ? StartupFolder(sid, profiles[sid]) : null;
                AddFolder(found, usual, snapshot, profiles[sid], off);
                if (!string.IsNullOrWhiteSpace(moved) && !moved.TrimEnd('\\').Equals(usual, StringComparison.OrdinalIgnoreCase)) AddFolder(found, moved, snapshot, profiles[sid], off);
            }

            foreach (string place in closed.Names) snapshot.Closed[place] = KnownKind.Autostart;
            closed.NoteIn(snapshot, "run");
            List<string> absent = profiles.Where(p => !loaded.Contains(p.Key, StringComparer.OrdinalIgnoreCase)).Select(p => Path.GetFileName(p.Value)).ToList();
            if (absent.Count > 0) snapshot.Note("run", F($"Не видно, что запускается у тех, кто сейчас не вошёл в Windows: {Checks.Words.List(absent)}"));
            foreach (string sid in profiles.Keys.Where(p => !loaded.Contains(p, StringComparer.OrdinalIgnoreCase))) snapshot.Closed[sid] = KnownKind.Autostart;

            Resolve(found, files);
            NoteUnreadShortcuts(found);
            found.RemoveAll(e => OwnProgram.Is(e.File?.Path) && e.Arguments.Trim() == OwnProgram.WatchArgument);
            snapshot.RunEntries = found;
        }

        /// <summary>Папку автозагрузки можно перенести, и Windows берёт её отсюда.</summary>
        private static string StartupFolder(string sid, string home)
        {
            using (RegistryKey key = Hives.OpenUser(sid, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")) return Hives.Text(key, "Startup", home);
        }

        /// <returns>false: Windows показывает имя записи, а саму запись не отдаёт. Так бывает, если в имени есть нулевой знак: этим прячут автозапуск.</returns>
        private static bool AddValues(List<AutostartFact> found, RegistryKey key, string location, string home, string[] only)
        {
            bool whole = true;
            foreach (string name in key?.GetValueNames() ?? new string[0])
            {
                if (only.Length > 0 && !only.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                string command = Hives.Text(key, name, home);
                whole &= command != null;
                if (string.IsNullOrWhiteSpace(command)) continue;
                found.Add(new AutostartFact { Kind = AutostartKind.Registry, Name = name.Length == 0 ? StoredText.Nameless : name, Location = location, Command = command });
            }
            return whole;
        }

        private static void SwitchOff(IEnumerable<AutostartFact> entries, string location, HashSet<string> off)
        {
            foreach (AutostartFact entry in entries.Where(e => e.Location == location && off.Contains(e.Name))) entry.Disabled = true;
        }

        private static HashSet<string> SwitchedOff(RegistryKey approved) =>
            new HashSet<string>((approved?.GetValueNames() ?? new string[0]).Where(n => IsOff(approved.GetValue(n))), StringComparer.OrdinalIgnoreCase);

        /// <summary>Нечётный первый байт: запись выключена.</summary>
        internal static bool IsOff(object value) => value is byte[] state && state.Length > 0 && (state[0] & 1) == 1;

        /// <summary>
        /// Если команда так и осталась самим ярлыком, прочитать его не вышло. Подписи у ярлыков не бывает,
        /// поэтому он не «без подписи», а непроверенный.
        /// </summary>
        internal static void NoteUnreadShortcuts(List<AutostartFact> found)
        {
            foreach (AutostartFact entry in found.Where(e => e.Kind == AutostartKind.Folder && IsShortcut(e.File?.Path)))
                entry.File = new FileFacts { Path = entry.File.Path, Exists = entry.File.Exists };
        }

        /// <param name="home">Чья это папка: %APPDATA% в ярлыке относится к её хозяину. null: папка общая.</param>
        /// <param name="off">Файлы, чей запуск выключен.</param>
        internal static void AddFolder(List<AutostartFact> found, string folder, Snapshot snapshot, string home, HashSet<string> off)
        {
            string[] items;
            try
            {
                if (LocalFiles.IsRemote(folder)) throw new IOException(folder);
                items = Directory.GetFiles(folder);
            }
            catch (DirectoryNotFoundException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                snapshot.Note("run", T("Нет доступа к папке автозапуска другого пользователя"));
                snapshot.Closed[folder] = KnownKind.Autostart;
                return;
            }
            catch (IOException)
            {
                // Папку перенесли на другой компьютер или на диск, которого сейчас нет. Остальному автозапуску это не мешает.
                snapshot.Note("run", ClosedPlaces.Text(new[] { folder }));
                snapshot.Closed[folder] = KnownKind.Autostart;
                return;
            }

            foreach (string item in items.Where(i => !i.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
            {
                string command = (IsShortcut(item) ? ShortcutTarget(item, home) : null) ?? "\"" + item + "\"";
                found.Add(new AutostartFact { Kind = AutostartKind.Folder, Name = Path.GetFileNameWithoutExtension(item), Location = folder, Command = command, Disabled = off.Contains(Path.GetFileName(item)) });
            }
        }

        private static bool IsShortcut(string path) => path != null && path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase);

        private static string ShortcutTarget(string path, string home)
        {
            try
            {
                Shortcut.Read(path, out string target, out string arguments);
                return target.Length == 0 ? null : Hives.Expand("\"" + target + "\" " + arguments, home);
            }
            catch (Exception error) when (error is COMException || error is IOException || error is UnauthorizedAccessException || error is ArgumentException || error is NotImplementedException)
            {
                // Испорченный ярлык остаётся в списке сам и попадает в непроверенные файлы.
                return null;
            }
        }

        public static void Tasks(Snapshot snapshot, FileInspector files)
        {
            var found = new List<AutostartFact>();
            List<string> users = Hives.UserSids();
            dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
            int unreadable = 0;
            try
            {
                service.Connect();
                var queue = new Queue<string>(new[] { @"\" });
                while (queue.Count > 0)
                {
                    var tasks = new List<dynamic>();
                    string path = queue.Dequeue();
                    try
                    {
                        dynamic folder = service.GetFolder(path);
                        foreach (dynamic child in folder.GetFolders(0)) queue.Enqueue((string)child.Path);
                        foreach (dynamic task in folder.GetTasks(1)) tasks.Add(task);
                    }
                    catch (Exception error) when (error is UnauthorizedAccessException || error is COMException || error is IOException)
                    {
                        unreadable++;
                        snapshot.Closed[path] = KnownKind.Task;
                    }
                    foreach (dynamic task in tasks)
                        if (!AddTask(found, task, users))
                        {
                            unreadable++;
                            snapshot.Closed[(string)task.Path] = KnownKind.Task;
                        }
                }
            }
            finally
            {
                Marshal.FinalReleaseComObject(service);
            }

            Resolve(found, files);
            snapshot.Tasks = found;
            var closed = new ClosedPlaces();
            snapshot.TasksWithoutDescriptor = TasksWithoutDescriptor(closed);
            if (!snapshot.Elevated)
            {
                snapshot.Note("tasks", T("Без прав администратора видны не все задания"));
                return;
            }
            if (unreadable > 0) snapshot.Note("tasks", F($"Не прочитано заданий: {unreadable}"));
            closed.NoteIn(snapshot, "tasks");
        }

        private static bool AddTask(List<AutostartFact> found, dynamic task, List<string> users)
        {
            try
            {
                // Одно чтение описания целиком вместо десятка обращений к планировщику на каждое задание.
                XElement definition = XElement.Parse((string)task.Xml);
                XNamespace ns = definition.Name.Namespace;
                XElement settings = definition.Element(ns + "Settings");
                if ((bool?)settings?.Element(ns + "Enabled") == false) return true;
                bool hidden = (bool?)settings?.Element(ns + "Hidden") ?? false;
                IEnumerable<string> programs = definition.Elements(ns + "Actions").Elements(ns + "Exec")
                    .Select(a => ("\"" + ((string)a.Element(ns + "Command") ?? "").Trim().Trim('"') + "\" " + (string)a.Element(ns + "Arguments")).Trim());
                IEnumerable<string> components = definition.Elements(ns + "Actions").Elements(ns + "ComHandler")
                    .Select(a => ComServer((string)a.Element(ns + "ClassId"), users)).Where(c => c != null);
                foreach (string command in programs.Concat(components).ToList())
                    found.Add(new AutostartFact { Kind = AutostartKind.Task, Name = task.Name, Location = task.Path, Command = command, Hidden = hidden });
                return true;
            }
            catch (Exception error) when (error is COMException || error is IOException || error is UnauthorizedAccessException || error is XmlException || error is FormatException)
            {
                return false;
            }
        }

        /// <summary>Задание может запускать не файл, а компонент по его коду. Запись пользователя перекрывает общую, поэтому она первая.</summary>
        private static string ComServer(string classId, List<string> users)
        {
            if (string.IsNullOrWhiteSpace(classId)) return null;
            foreach (string kind in new[] { "InprocServer32", "LocalServer32" })
            {
                string path = @"SOFTWARE\Classes\CLSID\" + classId.Trim() + "\\" + kind;
                var places = users.Select(sid => (Func<RegistryKey>)(() => Hives.OpenUser(sid, path)))
                    .Concat(new Func<RegistryKey>[] { () => Hives.OpenMachine(path), () => Hives.OpenMachine(path, true) });
                foreach (Func<RegistryKey> open in places)
                    using (RegistryKey key = open())
                        if (Hives.Text(key, "") is string server && server.Trim().Length > 0)
                            return kind == "InprocServer32" ? "\"" + server.Trim().Trim('"') + "\"" : server;
            }
            return null;
        }

        /// <summary>Задание без дескриптора безопасности не видно ни в планировщике, ни в schtasks: так прячутся вирусы.</summary>
        private static List<string> TasksWithoutDescriptor(ClosedPlaces closed)
        {
            var result = new List<string>();
            using (RegistryKey root = Hives.OpenMachine(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", closed: closed.Add))
                if (root != null) Walk(root, "", result, closed);
            return result;
        }

        private static void Walk(RegistryKey parent, string path, List<string> result, ClosedPlaces closed)
        {
            foreach (string name in parent.GetSubKeyNames())
                using (RegistryKey child = Hives.Open(parent, name))
                {
                    if (child == null)
                    {
                        closed.Add(path + "\\" + name);
                        continue;
                    }
                    string[] values = child.GetValueNames();
                    if (values.Contains("Id", StringComparer.OrdinalIgnoreCase) && !values.Contains("SD", StringComparer.OrdinalIgnoreCase)) result.Add(path + "\\" + name);
                    Walk(child, path + "\\" + name, result, closed);
                }
        }

        internal static void Resolve(List<AutostartFact> found, FileInspector files)
        {
            string[] paths = new string[found.Count], payloads = new string[found.Count];
            for (int i = 0; i < found.Count; i++)
            {
                CommandLines.Split(found[i].Command, LocalFiles.Exists, out string path, out string arguments);
                paths[i] = path;
                payloads[i] = CommandLines.Payload(path, arguments);
                found[i].Arguments = arguments;
            }
            files.Warm(paths.Concat(payloads));
            for (int i = 0; i < found.Count; i++)
            {
                found[i].File = files.Get(paths[i]);
                found[i].Payload = files.Get(payloads[i]);
            }
        }
    }
}
