using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    internal static class ServiceCollector
    {
        public static void Services(Snapshot snapshot, FileInspector files)
        {
            var found = new List<AutostartFact>();
            var closed = new ClosedPlaces();
            foreach (ManagementBaseObject row in Wmi.Query("SELECT Name, DisplayName, PathName, StartMode, State FROM Win32_Service"))
            {
                bool running = (row["State"] as string) == "Running";
                if ((row["StartMode"] as string) == "Disabled" && !running) continue;
                string name = row["Name"] as string;
                string command = row["PathName"] as string;
                string title = row["DisplayName"] as string ?? name;
                // Программа есть у каждой службы. Пусто здесь, только когда Windows не показала её настройки.
                if (string.IsNullOrEmpty(command)) closed.Add(name);
                else
                    found.Add(new AutostartFact { Kind = AutostartKind.Service, Name = title, Location = name, Command = command, Running = running });

                using (RegistryKey key = Hives.OpenMachine(@"SYSTEM\CurrentControlSet\Services\" + name + @"\Parameters", closed: _ => closed.Add(name)))
                {
                    if (key?.GetValue("ServiceDll") is string library && library.Length > 0)
                        found.Add(new AutostartFact { Kind = AutostartKind.ServiceDll, Name = title, Location = name, Command = "\"" + library + "\"", Running = running });
                }
            }
            AutostartCollector.Resolve(found, files);
            snapshot.Services = found;
            foreach (string name in closed.Names) snapshot.Closed[name] = KnownKind.Service;
            closed.NoteIn(snapshot, "services");
        }

        public static void Drivers(Snapshot snapshot, FileInspector files)
        {
            var rows = Wmi.Query("SELECT Name, PathName FROM Win32_SystemDriver WHERE State = 'Running'")
                .Select(r => new { Name = r["Name"] as string, Path = CommandLines.Normalize(r["PathName"] as string ?? "") }).ToList();
            var closed = new ClosedPlaces();
            foreach (var row in rows.Where(r => r.Path.Length == 0)) closed.Add(row.Name);
            closed.NoteIn(snapshot, "drivers");
            rows.RemoveAll(r => r.Path.Length == 0);
            files.Warm(rows.Select(r => r.Path));
            snapshot.Drivers = rows.Select(r => new DriverFact { Name = r.Name, File = files.Get(r.Path) }).ToList();
        }

        public static void WmiConsumers(Snapshot snapshot)
        {
            try
            {
                foreach (ManagementBaseObject row in Wmi.Query("SELECT * FROM __EventConsumer", @"root\subscription"))
                {
                    string type = row.ClassPath.ClassName;
                    string command = null;
                    if (type == "CommandLineEventConsumer") command = (row["ExecutablePath"] + " " + row["CommandLineTemplate"]).Trim();
                    if (type == "ActiveScriptEventConsumer") command = (row["ScriptFileName"] + " " + row["ScriptText"]).Trim();
                    snapshot.WmiConsumers.Add(new WmiConsumerFact { Name = row["Name"] as string, Type = type, Command = command });
                }
            }
            catch (Exception error) when (!snapshot.Elevated && (error is ManagementException || error is UnauthorizedAccessException))
            {
                snapshot.Failed["wmi"] = T("Нужны права администратора");
            }
            if (!snapshot.Elevated && snapshot.WmiConsumers.Count == 0) snapshot.Failed["wmi"] = T("Нужны права администратора");
        }

        public static void Hijacks(Snapshot snapshot, FileInspector files)
        {
            const string winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            var closed = new ClosedPlaces();
            using (RegistryKey key = Hives.OpenMachine(winlogon, closed: closed.Add))
            {
                AddHijack(snapshot, files, "winlogon", "Shell", key?.GetValue("Shell") as string, "explorer.exe", @"HKLM\" + winlogon);
                AddHijack(snapshot, files, "winlogon", "Userinit", key?.GetValue("Userinit") as string, "userinit.exe", @"HKLM\" + winlogon);
            }
            foreach (string sid in Hives.OpenUsers(closed.AddUser))
                using (RegistryKey key = Hives.OpenUser(sid, winlogon, closed.Add))
                    if (key?.GetValue("Shell") is string shell) AddHijack(snapshot, files, "winlogon", "Shell", shell, "explorer.exe", @"HKCU\" + winlogon);

            SharedHijacks(snapshot, files, false, closed);
            if (Environment.Is64BitOperatingSystem) SharedHijacks(snapshot, files, true, closed);
            closed.NoteIn(snapshot, "hijacks");

            // Кнопки специальных возможностей доступны на экране входа, их подменяют на командную строку.
            foreach (string name in new[] { "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe" })
            {
                FileFacts file = files.Get(Path.Combine(Environment.SystemDirectory, name));
                if (file.Exists) snapshot.Hijacks.Add(new HijackFact { Kind = "accessibility", Target = name, Value = CopyOf(name, file.OriginalName), Location = file.Path, File = file });
            }
        }

        /// <summary>У 32-битных программ свои разделы: подмена в них на остальные не действует, но работает.</summary>
        private static void SharedHijacks(Snapshot snapshot, FileInspector files, bool view32, ClosedPlaces closed)
        {
            const string options = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            const string windows = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
            string root = view32 ? StoredText.Machine32 : @"HKLM\";
            using (RegistryKey list = Hives.OpenMachine(options, view32, closed.Add))
            {
                foreach (string name in list?.GetSubKeyNames() ?? new string[0])
                    using (RegistryKey key = Hives.Open(list, name, closed.Add))
                        if (Hives.Text(key, "Debugger") is string debugger && !snapshot.Hijacks.Any(h => h.Target == name && h.Value == debugger))
                            AddHijack(snapshot, files, "debugger", name, debugger, null, root + options + "\\" + name);
            }
            using (RegistryKey key = Hives.OpenMachine(windows, view32, closed.Add))
                if (Hives.Number(key, "LoadAppInit_DLLs", 0) == 1)
                    AddHijack(snapshot, files, "appinit", "AppInit_DLLs", Hives.Text(key, "AppInit_DLLs"), null, root + windows);
        }

        /// <summary>Чьей копией оказался файл. Своё внутреннее имя у Utilman или Magnify другое, но такой программы в Windows нет.</summary>
        private static string CopyOf(string name, string originalName)
        {
            string original = Regex.Replace(originalName ?? "", @"\.mui$", "", RegexOptions.IgnoreCase);
            if (original.Length == 0 || original.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || original.Equals(name, StringComparison.OrdinalIgnoreCase)) return null;
            string system = Environment.SystemDirectory;
            return new[] { system, Path.GetDirectoryName(system), Path.Combine(system, @"WindowsPowerShell\v1.0") }.Any(f => File.Exists(Path.Combine(f, original))) ? original : null;
        }

        private static void AddHijack(Snapshot snapshot, FileInspector files, string kind, string target, string value, string expected, string location)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            CommandLines.Split(value.TrimEnd(',', ' '), LocalFiles.Exists, out string path, out string arguments);
            snapshot.Hijacks.Add(new HijackFact { Kind = kind, Target = target, Value = value, Arguments = arguments, Expected = expected, Location = location, File = files.Get(path) });
        }
    }
}
