using System;
using System.IO;
using System.Security.AccessControl;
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
            Clear(folder);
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
                Clear(folder);
            }
            return release;
        }

        /// <summary>Своя папка больше не нужна. Если антивирус ещё держит файл в ней, это не меняет исход установки или обновления.</summary>
        internal static void Clear(string folder)
        {
            try
            {
                if (Directory.Exists(folder)) Directory.Delete(folder, true);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                Console.Error.WriteLine(error);
            }
        }

        /// <summary>Программу без прав администратора не заменить: закрыта папка или сам файл.</summary>
        public static bool NeedsAdministrator(string target)
        {
            try
            {
                using (new FileStream(Path.Combine(Path.GetDirectoryName(target), Path.GetRandomFileName()), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
                    if (!File.Exists(target)) return false;
                using (new FileStream(target, FileMode.Open, FileSystemRights.Delete, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.None)) return false;
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
        }
    }
}
