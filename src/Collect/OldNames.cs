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
        private const string Windows = @"SOFTWARE\Microsoft\Windows\CurrentVersion\";

        /// <summary>
        /// Личные файлы переносит только обычный запуск. С правами администратора чужая ссылка вместо папки
        /// увела бы их туда, куда вирус без прав сам записать не может.
        /// </summary>
        public static void Move()
        {
            string shared = Path.Combine(Path.GetDirectoryName(AdminFolder.Default), Name);
            if (!Scanner.IsElevated) MoveFiles(Path.Combine(Path.GetDirectoryName(OwnFolder.Default), Name), OwnFolder.Default);
            else if (Directory.Exists(shared) && AdminFolder.IsTrusted(shared))
            {
                AdminFolder.Prepare(AdminFolder.Default);
                MoveFiles(shared, AdminFolder.Default);
            }
            // Вторая запись говорит, не выключена ли первая в диспетчере задач.
            Rename(Registry.CurrentUser, Windows + @"Explorer\StartupApproved\Run");
            Rename(Registry.CurrentUser, Windows + "Run");
        }

        internal static void Rename(RegistryKey root, string path)
        {
            using (RegistryKey key = root.OpenSubKey(path, true))
            {
                object value = key?.GetValue(Name);
                if (value == null) return;
                if (key.GetValue(OwnProgram.Id) == null) key.SetValue(OwnProgram.Id, value, key.GetValueKind(Name));
                key.DeleteValue(Name, false);
            }
        }

        internal static void MoveFiles(string from, string to)
        {
            if (!Directory.Exists(from) || IsLink(from)) return;
            Directory.CreateDirectory(to);
            if (IsLink(to)) return;
            foreach (string path in Directory.GetFiles(from))
            {
                string name = NewName(Path.GetFileName(path));
                if (name != null && !IsLink(path) && !File.Exists(Path.Combine(to, name))) File.Move(path, Path.Combine(to, name));
            }
            if (!Directory.EnumerateFileSystemEntries(from).Any()) Directory.Delete(from);
        }

        private static bool IsLink(string place) => (File.GetAttributes(place) & FileAttributes.ReparsePoint) != 0;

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
