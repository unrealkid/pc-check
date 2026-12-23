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
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class AutostartCollector
    {
        private static readonly string[] RunKeys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        };

        private const string UserWindows = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";

        public static void RunEntries(Snapshot snapshot, FileInspector files)
        {
            var found = new List<AutostartFact>();
            var closed = new ClosedPlaces();
            foreach (string path in RunKeys)
            {
                using (RegistryKey key = Hives.OpenMachine(path, false, _ => closed.Add(@"HKLM\" + path))) AddValues(found, key, @"HKLM\" + path);
                if (Environment.Is64BitOperatingSystem)
                    using (RegistryKey key = Hives.OpenMachine(path, true, _ => closed.Add(StoredText.Machine32 + path))) AddValues(found, key, StoredText.Machine32 + path);
            }

            string own;
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) own = identity.User?.Value;
            Dictionary<string, string> profiles = Hives.Profiles();
            List<string> loaded = Hives.UserSids();
            List<string> open = Hives.OpenUsers(sid =>
            {
                snapshot.Note("run", T("Нет доступа к автозапуску другого вошедшего пользователя"));
                snapshot.Closed[sid] = KnownKind.Autostart;
            });
            foreach (string sid in open)
            {
                string home = sid != own && profiles.TryGetValue(sid, out string folder) ? folder : null;
                int before = found.Count;
                foreach (string path in RunKeys)
                    using (RegistryKey key = Hives.OpenUser(sid, path, _ => closed.Add(@"HKCU\" + path))) AddValues(found, key, @"HKCU\" + path, home);
                using (RegistryKey key = Hives.OpenUser(sid, UserWindows, _ => closed.Add(@"HKCU\" + UserWindows))) AddValues(found, key, @"HKCU\" + UserWindows, home, "Load", "Run");
                using (RegistryKey key = Hives.OpenUser(sid, "Environment", _ => closed.Add(@"HKCU\Environment"))) AddValues(found, key, @"HKCU\Environment", home, "UserInitMprLogonScript");
                foreach (AutostartFact entry in found.Skip(before)) entry.User = sid;
            }
            foreach (string place in closed.Names) snapshot.Closed[place] = KnownKind.Autostart;
            closed.NoteIn(snapshot, "run");
            List<string> absent = profiles.Where(p => !loaded.Contains(p.Key, StringComparer.OrdinalIgnoreCase)).Select(p => Path.GetFileName(p.Value)).ToList();
            if (absent.Count > 0) snapshot.Note("run", F($"Не видно, что запускается у тех, кто сейчас не вошёл в Windows: {Checks.Words.List(absent)}"));
            foreach (string sid in profiles.Keys.Where(p => !loaded.Contains(p, StringComparer.OrdinalIgnoreCase))) snapshot.Closed[sid] = KnownKind.Autostart;

            AddFolder(found, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), snapshot);
            foreach (string profile in profiles.Values)
                AddFolder(found, Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"), snapshot);

            Resolve(found, files);
            found.RemoveAll(e => OwnProgram.Is(e.File?.Path) && e.Arguments.Trim() == OwnProgram.WatchArgument);
            snapshot.RunEntries = found;
        }

        private static void AddValues(List<AutostartFact> found, RegistryKey key, string location, string home = null, params string[] only)
        {
            foreach (string name in key?.GetValueNames() ?? new string[0])
            {
                if (only.Length > 0 && !only.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                string command = Hives.Text(key, name, home);
                if (string.IsNullOrWhiteSpace(command)) continue;
                found.Add(new AutostartFact { Kind = AutostartKind.Registry, Name = name.Length == 0 ? StoredText.Nameless : name, Location = location, Command = command });
            }
        }

        private static void AddFolder(List<AutostartFact> found, string folder, Snapshot snapshot)
        {
            string[] items;
            try
            {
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

            foreach (string item in items.Where(i => !i.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
            {
                string command = (item.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ShortcutTarget(item) : null) ?? "\"" + item + "\"";
                found.Add(new AutostartFact { Kind = AutostartKind.Folder, Name = Path.GetFileNameWithoutExtension(item), Location = folder, Command = command });
            }
        }

        private static string ShortcutTarget(string path)
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
            try
            {
                dynamic link = shell.CreateShortcut(path);
                string target = link.TargetPath;
                return string.IsNullOrEmpty(target) ? null : "\"" + target + "\" " + link.Arguments;
            }
            catch (COMException)
            {
                return null;
            }
            finally
            {
                Marshal.FinalReleaseComObject(shell);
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
                    dynamic folder;
                    string path = queue.Dequeue();
                    try { folder = service.GetFolder(path); }
                    catch (Exception error) when (error is UnauthorizedAccessException || error is COMException || error is IOException)
                    {
                        unreadable++;
                        snapshot.Closed[path] = KnownKind.Task;
                        continue;
                    }
                    foreach (dynamic child in folder.GetFolders(0)) queue.Enqueue((string)child.Path);
                    foreach (dynamic task in folder.GetTasks(1))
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
                using (RegistryKey child = Hives.Open(parent, name, closed.Add))
                {
                    if (child == null) continue;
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
