using System;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace PcCheck.Collect
{
    /// <summary>До версии 2.0 папки, файлы и запись в автозагрузке назывались по-русски. Отметки, списки и журнал переезжают под новые имена.</summary>
    internal static class OldNames
    {
        private const string Name = "Проверка ПК";
        private const string DayPrefix = "наблюдение ";

        public static void Move()
        {
            MoveFiles(Path.Combine(Path.GetDirectoryName(OwnFolder.Default), Name), OwnFolder.Default);
            string shared = Path.Combine(Path.GetDirectoryName(AdminFolder.Default), Name);
            if (Scanner.IsElevated && Directory.Exists(shared) && AdminFolder.IsTrusted(shared))
            {
                AdminFolder.Prepare(AdminFolder.Default);
                MoveFiles(shared, AdminFolder.Default);
            }
            using (RegistryKey run = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true))
                if (run?.GetValue(Name) is string command)
                {
                    if (run.GetValue(OwnProgram.Id) == null) run.SetValue(OwnProgram.Id, command);
                    run.DeleteValue(Name, false);
                }
        }

        internal static void MoveFiles(string from, string to)
        {
            if (!Directory.Exists(from) || (File.GetAttributes(from) & FileAttributes.ReparsePoint) != 0) return;
            Directory.CreateDirectory(to);
            foreach (string path in Directory.GetFiles(from))
            {
                string name = NewName(Path.GetFileName(path));
                if (name != null && !File.Exists(Path.Combine(to, name))) File.Move(path, Path.Combine(to, name));
            }
            if (!Directory.EnumerateFileSystemEntries(from).Any()) Directory.Delete(from);
        }

        private static string NewName(string old)
        {
            switch (old)
            {
                case "прошлая проверка.txt": return "last-check.txt";
                case "прошлая полная проверка.txt": return "last-full-check.txt";
                case "знакомое.txt": return "known.txt";
                case "журнал наблюдения.txt": return "watch-log.txt";
                default: return old.StartsWith(DayPrefix, StringComparison.Ordinal) ? "watch " + old.Substring(DayPrefix.Length).Replace(".не прочитан", ".unread") : null;
            }
        }
    }
}
