using System;
using System.Diagnostics;
using System.IO;

namespace PcCheck.Ui
{
    /// <summary>Сайты, файлы и папки открывает Проводник: он работает с обычными правами, и браузер не получит права администратора.</summary>
    internal static class Shell
    {
        private static string Explorer => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");

        public static void Open(string address) => Run("\"" + address + "\"");

        public static void ShowInFolder(string file) => Run("/select,\"" + file + "\"");

        private static void Run(string arguments) => Process.Start(Explorer, arguments)?.Dispose();
    }
}
