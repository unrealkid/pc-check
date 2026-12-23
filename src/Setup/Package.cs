using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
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

        /// <summary>Работающий файл Windows переименовать даёт, а перезаписать нет. Если новый не лёг на место, прежний возвращается.</summary>
        public static void Replace(string target, Stream fresh)
        {
            if (!File.Exists(target))
            {
                Write(target, fresh);
                return;
            }
            string old = target + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".old";
            File.Move(target, old);
            try
            {
                Write(target, fresh);
            }
            catch
            {
                File.Delete(target);
                File.Move(old, target);
                throw;
            }
            FileRemoval.NowOrLater(old);
        }

        /// <summary>Пишется только содержимое: пометка «скачано из интернета» с установщика на программу не переходит.</summary>
        private static void Write(string target, Stream fresh)
        {
            using (var file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None)) fresh.CopyTo(file);
        }

        /// <summary>Прежние версии, которые в момент замены ещё работали.</summary>
        public static void CleanUp(string target)
        {
            foreach (string old in Directory.GetFiles(Path.GetDirectoryName(target), Path.GetFileName(target) + ".*.old"))
                try
                {
                    File.Delete(old);
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                    // Прежняя версия ещё не закрылась или папка доступна только администратору. Уберётся в следующий раз или при перезагрузке.
                }
        }
    }
}
