using System;
using System.Diagnostics;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>Сама эта программа. Себя она не проверяет: про неё хозяин и так знает.</summary>
    internal static class OwnProgram
    {
        /// <summary>Имя для папок и записей в Windows: на любом языке одно и то же.</summary>
        public const string Id = "PcCheck";

        /// <summary>Имя для человека.</summary>
        public static string Name => T("Проверка ПК");

        public const string ScanArgument = "--scan";
        public const string ReportArgument = "--report";
        public const string WatchArgument = "--watch";
        public const string OfflineArgument = "--offline-scan";

        public const string SetupArgument = "--setup";
        public const string UninstallArgument = "--uninstall";
        public const string UpdateArgument = "--update";

        /// <summary>Части установки, которым нужны права администратора. Работают без окна и возвращают код ошибки Windows.</summary>
        public const string InstallArgument = "--install", RemoveArgument = "--remove";
        public const string DesktopArgument = "--desktop", DataArgument = "--data";

        /// <summary>За ним идёт код языка. Окно с правами администратора может открыться от имени другого человека, и своего выбора у того нет.</summary>
        public const string LanguageArgument = "--language";

        public static readonly string Path = PathForm.Plain(Process.GetCurrentProcess().MainModule.FileName);

        /// <summary>Место без ссылок по дороге: через папку-ссылку ядро называет программу иначе, чем она себя.</summary>
        private static readonly string Real = ProcessTables.Path(Process.GetCurrentProcess().Id);

        public static bool Is(string path) => path != null && (path.Equals(Path, StringComparison.OrdinalIgnoreCase) || path.Equals(Real, StringComparison.OrdinalIgnoreCase));
    }
}
