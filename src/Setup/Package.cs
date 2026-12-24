using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Setup
{
    /// <summary>Архив выпуска и замена файла программы, даже если она сейчас работает.</summary>
    internal static class Package
    {
        public const string ProgramFile = "PcCheck.exe";
        private const string Product = "PC Check";
        private const int LargestProgram = 60 * 1024 * 1024;

        /// <summary>Достаёт из архива один нужный файл под известным именем. Всё остальное в архиве не трогает.</summary>
        public static string Unpack(string archive, string folder, Version version)
        {
            string path = Path.Combine(folder, ProgramFile);
            using (ZipArchive package = ZipFile.OpenRead(archive))
            {
                ZipArchiveEntry[] found = package.Entries.Where(e => e.FullName == ProgramFile).ToArray();
                if (found.Length != 1 || found[0].Length > LargestProgram) throw new InvalidDataException(T("в скачанном архиве нет программы"));
                found[0].ExtractToFile(path, true);
            }
            FileVersionInfo about = FileVersionInfo.GetVersionInfo(path);
            if (about.ProductName != Product || new Version(about.FileMajorPart, about.FileMinorPart, about.FileBuildPart) != version)
            {
                File.Delete(path);
                throw new InvalidDataException(T("в скачанном архиве другая программа или другая версия"));
            }
            return path;
        }

        /// <summary>
        /// Работающий файл Windows переименовать даёт, а перезаписать нет. Новый сначала целиком пишется рядом:
        /// пока он не готов, прежний стоит на своём месте и работает.
        /// </summary>
        public static void Replace(string target, Stream fresh)
        {
            string ready = target + ".new", old = null;
            try
            {
                Write(ready, fresh);
                if (File.Exists(target))
                {
                    string aside = target + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".old";
                    File.Move(target, aside);
                    old = aside;
                }
                File.Move(ready, target);
            }
            catch
            {
                if (old != null) File.Move(old, target);
                TryDelete(ready);
                throw;
            }
            if (old != null) FileRemoval.NowOrLater(old);
        }

        /// <summary>Пишется только содержимое: пометка «скачано из интернета» с установщика на программу не переходит.</summary>
        public static void Write(string path, Stream fresh)
        {
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fresh.CopyTo(file);
                file.Flush(true);
            }
        }

        /// <summary>Прежние версии, которые в момент замены ещё работали, и недописанная новая.</summary>
        public static void CleanUp(string target)
        {
            var own = new Regex("^" + Regex.Escape(Path.GetFileName(target)) + @"\.([0-9a-f]{8}\.old|new)$", RegexOptions.IgnoreCase);
            try
            {
                foreach (string file in Directory.GetFiles(Path.GetDirectoryName(target)).Where(f => own.IsMatch(Path.GetFileName(f)))) TryDelete(file);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                // Запустить файл из этой папки можно, а посмотреть её список нельзя. Работе программы это не мешает.
            }
        }

        private static void TryDelete(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                // Файл занят или доступен только администратору. Уберётся в следующий раз или при перезагрузке.
            }
        }
    }
}
