using System;
using System.Text.RegularExpressions;

namespace PcCheck.Native
{
    /// <summary>
    /// Один и тот же файл Windows называет по-разному: C:\папка\файл, \\?\C:\папка\файл, \??\C:\папка\файл.
    /// Пока вид не один, настоящая программа Windows выглядит запущенной из чужого места.
    /// </summary>
    internal static class PathForm
    {
        /// <summary>
        /// Папка «Windows.» с точкой или пробелом в конце существует только с приставкой: без неё Windows молча откроет соседнюю «Windows».
        /// У таких путей приставка остаётся, иначе программа проверит подпись не того файла.
        /// </summary>
        private static readonly Regex Ordinary = new Regex(@"^[a-z]:\\([^\\/]*[^\\/. ](\\|$))*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static string Plain(string path)
        {
            if (path == null) return null;
            if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = @"\\?\" + path.Substring(4);
            if (!path.StartsWith(@"\\?\", StringComparison.Ordinal) && !path.StartsWith(@"\\.\", StringComparison.Ordinal)) return path;
            string rest = path.Substring(4);
            if (rest.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + rest.Substring(4);
            return Ordinary.IsMatch(rest) ? rest : path;
        }

        /// <summary>Путь от ядра Windows точный, но без приставки: она добавляется, когда без неё он указал бы на другой файл.</summary>
        public static string FromKernel(string path) => path != null && path.Length > 1 && path[1] == ':' ? Plain(@"\\?\" + path) : path;
    }
}
