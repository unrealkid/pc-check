using System;
using System.Diagnostics;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>Сама эта программа. Себя она не проверяет: про неё хозяин и так знает.</summary>
    internal static class OwnProgram
    {
        public const string Name = "Проверка ПК";
        public const string ScanArgument = "--scan";
        public const string ReportArgument = "--report";
        public const string WatchArgument = "--watch";
        public const string OfflineArgument = "--offline-scan";

        public static readonly string Path = PathForm.Plain(Process.GetCurrentProcess().MainModule.FileName);

        /// <summary>Место без ссылок по дороге: через папку-ссылку ядро называет программу иначе, чем она себя.</summary>
        private static readonly string Real = ProcessTables.Path(Process.GetCurrentProcess().Id);

        public static bool Is(string path) => path != null && (path.Equals(Path, StringComparison.OrdinalIgnoreCase) || path.Equals(Real, StringComparison.OrdinalIgnoreCase));
    }
}
