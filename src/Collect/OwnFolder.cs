using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32.SafeHandles;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>
    /// Папка самой программы: список с прошлой проверки и журнал наблюдения. Список полной проверки лежит отдельно, в <see cref="AdminFolder"/>.
    /// Каждая строка файла: поля через табуляцию, поэтому его можно прочитать и глазами.
    /// </summary>
    public static class OwnFolder
    {
        public static string Default => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), OwnProgram.Id);

        public static string Line(params string[] fields) =>
            string.Join("\t", fields.Select(f => (f ?? "").Replace("\\", "\\\\").Replace("\t", "\\t").Replace("\r", "\\r").Replace("\n", "\\n")));

        public static string[] Fields(string line) => line.Split('\t').Select(Unescape).ToArray();

        private static string Unescape(string field)
        {
            if (field.IndexOf('\\') < 0) return field;
            var text = new StringBuilder(field.Length);
            for (int i = 0; i < field.Length; i++)
            {
                if (field[i] != '\\' || i + 1 == field.Length)
                {
                    text.Append(field[i]);
                    continue;
                }
                char code = field[++i];
                text.Append(code == 't' ? '\t' : code == 'r' ? '\r' : code == 'n' ? '\n' : code);
            }
            return text.ToString();
        }

        /// <summary>Не мешает соседнему процессу программы заменить файл во время чтения.</summary>
        public static string[] Read(string path)
        {
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(file, Encoding.UTF8))
            {
                var lines = new List<string>();
                for (string line = reader.ReadLine(); line != null; line = reader.ReadLine()) lines.Add(line);
                return lines.ToArray();
            }
        }

        /// <summary>Новый файл пишется рядом и встаёт на место старого целиком: обрыв посреди записи ничего не портит.</summary>
        public static void Write(string path, IEnumerable<string> lines)
        {
            string folder = Path.GetDirectoryName(path);
            Directory.CreateDirectory(folder);
            // Программа бывает запущена с правами администратора. Подставная ссылка увела бы её запись в чужое место.
            foreach (string place in new[] { folder, path })
                if ((File.Exists(place) || Directory.Exists(place)) && (File.GetAttributes(place) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException(F($"{place} ведёт в другое место, запись отменена"));

            string fresh = path + ".new";
            using (SafeFileHandle home = FilePlace.OpenFolder(folder))
            {
                File.Delete(fresh);
                using (var file = new FileStream(fresh, FileMode.CreateNew, FileAccess.Write))
                using (var writer = new StreamWriter(file, new UTF8Encoding(true)))
                {
                    // Ссылку могли подставить уже после проверки, поэтому смотрим, где файл открылся на самом деле.
                    if (!FilePlace.Of(file.SafeFileHandle).Equals(FilePlace.Of(home).TrimEnd('\\') + "\\" + Path.GetFileName(fresh), StringComparison.OrdinalIgnoreCase))
                        throw new IOException(F($"{folder} подменили во время записи, запись отменена"));
                    foreach (string line in lines) writer.WriteLine(line);
                    writer.Flush();
                    file.Flush(true);
                }
                if (File.Exists(path)) File.Replace(fresh, path, null);
                else File.Move(fresh, path);
            }
        }
    }
}
