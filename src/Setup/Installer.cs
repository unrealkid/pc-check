using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.Win32;
using PcCheck.Collect;
using PcCheck.Native;

namespace PcCheck.Setup
{
    /// <summary>Общая для всего компьютера часть установки: файл, ярлыки и строка в «Приложениях» Windows. Нужны права администратора.</summary>
    internal sealed class Installer
    {
        private const string EntryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\" + OwnProgram.Id;

        /// <summary>Под этими именами ярлык мог появиться при установке на другом языке.</summary>
        internal static readonly string[] Names = { "Проверка ПК", "PC Check" };

        public string Folder { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), OwnProgram.Id);
        public string Menu { get; set; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        public string Desktop { get; set; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        public string Data { get; set; } = AdminFolder.Default;
        public string Away { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        public RegistryKey Machine { get; set; } = Registry.LocalMachine;

        public string Program => Path.Combine(Folder, Package.ProgramFile);

        /// <summary>null: программа ещё не установлена.</summary>
        public Version Version
        {
            get
            {
                if (!File.Exists(Program)) return null;
                FileVersionInfo about = FileVersionInfo.GetVersionInfo(Program);
                return new Version(about.FileMajorPart, about.FileMinorPart, about.FileBuildPart);
            }
        }

        public void Install(string source, bool desktop)
        {
            Directory.CreateDirectory(Folder);
            // Файл держится открытым: пока он копируется с правами администратора, подменить его нельзя.
            using (var original = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read)) Package.Replace(Program, original);
            Register();
            DeleteShortcuts();
            Shortcut.Create(ShortcutIn(Menu, OwnProgram.Name), Program, OwnProgram.Name);
            if (desktop) Shortcut.Create(ShortcutIn(Desktop, OwnProgram.Name), Program, OwnProgram.Name);
        }

        /// <summary>Строка в «Приложениях» Windows. После обновления в ней должна стоять новая версия.</summary>
        public void Register()
        {
            using (RegistryKey entry = Machine.CreateSubKey(EntryPath))
            {
                entry.SetValue("DisplayName", OwnProgram.Name);
                entry.SetValue("DisplayVersion", Version.ToString());
                entry.SetValue("DisplayIcon", Program);
                entry.SetValue("Publisher", Release.Owner);
                entry.SetValue("URLInfoAbout", Release.Home);
                entry.SetValue("InstallLocation", Folder);
                entry.SetValue("UninstallString", "\"" + Program + "\" " + OwnProgram.UninstallArgument);
                entry.SetValue("EstimatedSize", (int)(new FileInfo(Program).Length / 1024), RegistryValueKind.DWord);
                entry.SetValue("NoModify", 1, RegistryValueKind.DWord);
                entry.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }

        /// <param name="data">Убрать и список полной проверки с отметками.</param>
        public void Remove(bool data)
        {
            DeleteShortcuts();
            if (data && Directory.Exists(Data) && AdminFolder.IsTrusted(Data)) Directory.Delete(Data, true);
            if (Directory.Exists(Folder)) RemoveFiles();
            Machine.DeleteSubKeyTree(EntryPath, false);
        }

        /// <summary>Файл удаляет сам себя, а работающий файл Windows удалить не даёт. Поэтому он уезжает из папки и исчезает при перезагрузке.</summary>
        private void RemoveFiles()
        {
            foreach (string file in Directory.GetFiles(Folder, Package.ProgramFile + "*"))
                try
                {
                    File.Delete(file);
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                    FileRemoval.NowOrLater(MoveAway(file));
                }
            if (!Directory.EnumerateFileSystemEntries(Folder).Any()) Directory.Delete(Folder);
        }

        private string MoveAway(string file)
        {
            string name = OwnProgram.Id + "-" + Guid.NewGuid().ToString("N") + ".old";
            bool near = Path.GetPathRoot(Away).Equals(Path.GetPathRoot(file), StringComparison.OrdinalIgnoreCase);
            string place = Path.Combine(near ? Away : Path.GetDirectoryName(file), name);
            File.Move(file, place);
            return place;
        }

        private void DeleteShortcuts()
        {
            foreach (string folder in new[] { Menu, Desktop })
                foreach (string name in Names) File.Delete(ShortcutIn(folder, name));
        }

        private static string ShortcutIn(string folder, string name) => Path.Combine(folder, name + ".lnk");
    }
}
