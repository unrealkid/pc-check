using System;
using System.IO;
using System.Runtime.InteropServices;

namespace PcCheck.Native
{
    /// <summary>Удаление своего файла, который ещё может быть занят.</summary>
    internal static class FileRemoval
    {
        private const int WhenRestarted = 4;

        /// <summary>Занятый файл уберёт сама Windows при перезагрузке. Без прав администратора об этом не попросить: его уберёт следующий запуск программы.</summary>
        public static void NowOrLater(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                MoveFileEx(path, null, WhenRestarted);
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "MoveFileExW", SetLastError = true)]
        private static extern bool MoveFileEx(string from, string to, int flags);
    }
}
