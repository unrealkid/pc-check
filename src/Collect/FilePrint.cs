using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>Отпечаток SHA-256: меняется вместе с содержимым.</summary>
    internal static class FilePrint
    {
        public static string Of(string path)
        {
            using (var stream = new FileStream(PathForm.Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (SHA256 algorithm = SHA256.Create())
                return Text(algorithm.ComputeHash(stream));
        }

        public static string Of(byte[] data)
        {
            using (SHA256 algorithm = SHA256.Create()) return Text(algorithm.ComputeHash(data));
        }

        /// <summary>Размер и время изменения: их Windows отдаёт, не открывая файл. Удалённый файл тоже примета: если он вернётся, это будет видно.</summary>
        public static string Label(string path)
        {
            try
            {
                var file = new FileInfo(PathForm.Long(path));
                return file.Length.ToString(CultureInfo.InvariantCulture) + " " + file.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture);
            }
            catch (FileNotFoundException)
            {
                return "нет";
            }
        }

        private static string Text(byte[] print) => BitConverter.ToString(print).Replace("-", "").ToLowerInvariant();
    }
}
