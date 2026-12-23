using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using static PcCheck.Model.Lang;

namespace PcCheck.Setup
{
    /// <summary>Скачивает выпуск, проверяет его и ставит на место работающей программы.</summary>
    internal static class Updater
    {
        /// <param name="folder">Куда скачивать. С правами администратора это папка, куда не пишет больше никто.</param>
        public static async Task<Release> RunAsync(IReleases releases, string target, string folder, IProgress<double> progress, CancellationToken stop)
        {
            Release release = await releases.LatestAsync(stop).ConfigureAwait(false);
            if (!release.IsNewer) throw new InvalidOperationException(T("Последняя версия уже стоит"));
            Directory.CreateDirectory(folder);
            try
            {
                string archive = Path.Combine(folder, Release.PackageName(release.Version));
                await releases.DownloadAsync(release, archive, progress, stop).ConfigureAwait(false);
                string fresh = Package.Unpack(archive, folder, release.Version);
                stop.ThrowIfCancellationRequested();
                using (var original = new FileStream(fresh, FileMode.Open, FileAccess.Read, FileShare.Read)) Package.Replace(target, original);
            }
            finally
            {
                Directory.Delete(folder, true);
            }
            return release;
        }

        /// <summary>Программа лежит там, куда без прав администратора не записать.</summary>
        public static bool NeedsAdministrator(string target)
        {
            try
            {
                using (new FileStream(Path.Combine(Path.GetDirectoryName(target), Path.GetRandomFileName()), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) return false;
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }
    }
}
