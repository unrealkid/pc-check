using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using PcCheck.Collect;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Setup
{
    /// <summary>Что делает окно установки.</summary>
    internal interface ISetupWork
    {
        /// <summary>null: программа ещё не установлена.</summary>
        Version Installed { get; }

        /// <summary>Наблюдение уже включается вместе с Windows из установленной программы.</summary>
        bool WatchesNow { get; }

        /// <summary>Возвращает, что из личного не удалось, хотя сама программа стоит. null: удалось всё.</summary>
        Task<string> Install(string language, bool watch, bool desktop);
        Task Update(IProgress<double> progress, CancellationToken stop);
        Task<string> Remove(bool data);
        void Open();
    }

    /// <summary>
    /// Общее для компьютера делает отдельный запуск с правами администратора. Личное (язык, автозапуск, журнал) делает само окно:
    /// права мог дать другой человек, и настройки достались бы ему.
    /// </summary>
    internal sealed class SetupWork : ISetupWork
    {
        private const int CancelledByUser = 1223;

        private readonly Installer _installer = new Installer();
        private readonly WatchControl _watch;

        public SetupWork() => _watch = new WatchControl(OwnFolder.Default, program: _installer.Program);

        public Version Installed => _installer.Version;
        public bool WatchesNow => _watch.StartsWithWindows;

        public Task<string> Install(string language, bool watch, bool desktop) => Task.Run(() =>
        {
            RunAsAdministrator(OwnProgram.InstallArgument + (desktop ? " " + OwnProgram.DesktopArgument : "") + " " + OwnProgram.LanguageArgument + " " + language);
            return Personal(() =>
            {
                new Settings(OwnFolder.Default).Language = language;
                _watch.SetAutostart(watch);
                _watch.Stop();
                if (watch) _watch.Start();
            });
        });

        public Task<string> Remove(bool data) => Task.Run(() =>
        {
            RunAsAdministrator(OwnProgram.RemoveArgument + (data ? " " + OwnProgram.DataArgument : ""));
            return Personal(() =>
            {
                _watch.Stop();
                _watch.SetAutostart(false);
                if (data && Directory.Exists(OwnFolder.Default)) Directory.Delete(OwnFolder.Default, true);
            });
        });

        private static string Personal(Action work)
        {
            try
            {
                work();
                return null;
            }
            catch (Exception error) when (WatchControl.IsExpected(error) || error is InvalidDataException)
            {
                return F($"Настройки и наблюдение изменить не удалось: {error.Message}");
            }
        }

        /// <summary>Меняет тот файл, из которого запущено это окно: установленный или лежащий сам по себе.</summary>
        public Task Update(IProgress<double> progress, CancellationToken stop) => Task.Run(async () =>
        {
            string target = OwnProgram.Path, folder = Path.Combine(Scanner.IsElevated ? AdminFolder.Default : OwnFolder.Default, "update");
            if (Scanner.IsElevated)
            {
                AdminFolder.Prepare(AdminFolder.Default);
                AdminFolder.Prepare(folder);
            }
            using (var releases = new Releases()) await Updater.RunAsync(releases, target, folder, progress, stop).ConfigureAwait(false);
            if (target.Equals(_installer.Program, StringComparison.OrdinalIgnoreCase)) _installer.Register();

            var watch = new WatchControl(OwnFolder.Default);
            if (watch.IsRunning && watch.Obstacle == null)
            {
                watch.Stop();
                watch.Start();
            }
            OpenProgram(target);
        });

        public void Open() => OpenProgram(_installer.Program);

        /// <summary>Открытая программа не должна унаследовать права администратора.</summary>
        private static void OpenProgram(string path)
        {
            if (Scanner.IsElevated) WatchControl.StartThroughDesktop(path, "");
            else Process.Start(new ProcessStartInfo(path) { UseShellExecute = false })?.Dispose();
        }

        private static void RunAsAdministrator(string arguments)
        {
            try
            {
                using (Process helper = Process.Start(new ProcessStartInfo(OwnProgram.Path, arguments) { UseShellExecute = true, Verb = "runas" }))
                {
                    helper.WaitForExit();
                    if (helper.ExitCode != 0) throw new IOException(Reason(helper.ExitCode));
                }
            }
            catch (Win32Exception error) when (error.NativeErrorCode == CancelledByUser)
            {
                throw new OperationCanceledException(T("Windows не дала права администратора"), error);
            }
        }

        /// <summary>Помощник без окна возвращает код ошибки Windows.</summary>
        internal static string Reason(int code) => Marshal.GetExceptionForHR(code)?.Message ?? F($"код ошибки {"0x" + code.ToString("X8")}");

        /// <summary>Для помощника с правами администратора: 0 или код ошибки Windows.</summary>
        public static int Do(Action work)
        {
            try
            {
                work();
                return 0;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error);
                return error.HResult == 0 ? -1 : error.HResult;
            }
        }
    }
}
