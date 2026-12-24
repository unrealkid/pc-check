using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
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

        /// <summary>Возвращает, что не удалось после замены программы. null: удалось всё.</summary>
        Task<string> Update(IProgress<double> progress, CancellationToken stop);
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

        public Task<string> Install(string language, bool watch, bool desktop) => Alone(() =>
        {
            RefuseForeigner();
            RunAsAdministrator(OwnProgram.InstallArgument + (desktop ? " " + OwnProgram.DesktopArgument : "") + " " + OwnProgram.LanguageArgument + " " + language);
            return Afterwards(() => new Settings(OwnFolder.Default).Language = language, () => _watch.SetAutostart(watch), () =>
            {
                _watch.Stop();
                if (watch) _watch.Start();
            });
        });

        public Task<string> Remove(bool data) => Alone(() =>
        {
            RefuseForeigner();
            RunAsAdministrator(OwnProgram.RemoveArgument + (data ? " " + OwnProgram.DataArgument : ""));
            // Автозапуск снимается первым: иначе он остался бы и звал программу, которой уже нет.
            return Afterwards(() => _watch.SetAutostart(false), _watch.Stop, () =>
            {
                if (data && Directory.Exists(OwnFolder.Default)) Directory.Delete(OwnFolder.Default, true);
            }, () =>
            {
                if (data && Directory.Exists(AdminFolder.Default)) throw new IOException(F($"папка {AdminFolder.Default} осталась: её создал кто-то без прав администратора"));
            });
        });

        /// <summary>Сама программа уже на месте или удалена, поэтому сбой одного шага не отменяет остальные, но о нём говорится.</summary>
        internal static string Afterwards(params Action[] steps)
        {
            var failures = new List<string>();
            foreach (Action step in steps)
                try
                {
                    step();
                }
                catch (Exception error) when (WatchControl.IsExpected(error) || error is InvalidDataException)
                {
                    failures.Add(error.Message.Trim());
                }
            return failures.Count == 0 ? null : F($"Настройки и наблюдение изменить не удалось: {string.Join(". ", failures.Distinct())}");
        }

        /// <summary>Язык, автозапуск и журнал у каждого свои. Из окна, открытого от чужого имени, они достались бы не тому.</summary>
        private static void RefuseForeigner()
        {
            string owner = WatchControl.OtherOwner;
            if (owner != null) throw new InvalidOperationException(F($"Это окно открыто от имени «{Environment.UserName}», а за компьютером «{owner}». Откройте его обычным способом: права администратора Windows спросит сама"));
        }

        /// <summary>Два таких окна мешали бы друг другу: оба меняют один и тот же файл.</summary>
        private static Task<string> Alone(Func<string> work) => Alone(() => Task.FromResult(work()));

        private static Task<string> Alone(Func<Task<string>> work) => Task.Run(async () =>
        {
            using (new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\PcCheck.Setup", out bool alone))
            {
                if (!alone) throw new InvalidOperationException(T("Программу уже устанавливает, обновляет или удаляет другое окно. Дождитесь его"));
                return await work().ConfigureAwait(false);
            }
        });

        /// <summary>Меняет тот файл, из которого запущено это окно: установленный или лежащий сам по себе.</summary>
        public Task<string> Update(IProgress<double> progress, CancellationToken stop) => Alone(async () =>
        {
            string target = OwnProgram.Path, folder = Path.Combine(Scanner.IsElevated ? AdminFolder.Default : OwnFolder.Default, "update");
            if (Scanner.IsElevated)
            {
                AdminFolder.Prepare(AdminFolder.Default);
                AdminFolder.Prepare(folder);
            }
            using (var releases = new Releases()) await Updater.RunAsync(releases, target, folder, progress, stop).ConfigureAwait(false);

            return Afterwards(() =>
            {
                if (target.Equals(_installer.Program, StringComparison.OrdinalIgnoreCase)) _installer.Register();
            }, () =>
            {
                var watch = new WatchControl(OwnFolder.Default);
                if (!watch.IsRunning) return;
                // Наблюдение хозяина отсюда не перезапустить: до следующего входа в Windows у него работает прежняя версия.
                if (watch.Obstacle is string obstacle) throw new InvalidOperationException(obstacle);
                watch.Stop();
                watch.Start();
            }, () => OpenProgram(target));
        });

        public void Open() => OpenProgram(_installer.Program);

        /// <summary>Открытая программа не должна унаследовать права администратора.</summary>
        private static void OpenProgram(string path)
        {
            if (Scanner.IsElevated) WatchControl.StartThroughDesktop(path, "");
            else Process.Start(new ProcessStartInfo(path) { UseShellExecute = false })?.Dispose();
        }

        /// <summary>
        /// Помощник запускается из новой пустой папки. Установщик чаще всего открывают из «Загрузок», и подложенные рядом
        /// библиотека или файл настроек .NET получили бы вместе с ним права администратора. Пока он работает, копия и пустой
        /// файл настроек рядом с ней держатся открытыми: в эту папку может писать любая программа хозяина, а занятый файл не подменить.
        /// </summary>
        private static void RunAsAdministrator(string arguments) => RunCopy(OwnProgram.Path, arguments, "runas");

        internal static void RunCopy(string program, string arguments, string verb)
        {
            string folder = Path.Combine(Path.GetTempPath(), OwnProgram.Id + "-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                string copy = Path.Combine(folder, Package.ProgramFile);
                using (var own = new FileStream(program, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete)) Package.Write(copy, own);
                File.WriteAllText(copy + ".config", "<configuration />");
                using (Hold(copy))
                using (Hold(copy + ".config")) Run(copy, arguments, verb);
            }
            finally
            {
                Updater.Clear(folder);
            }
        }

        private static FileStream Hold(string file) => new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);

        private static void Run(string program, string arguments, string verb)
        {
            try
            {
                using (Process helper = Process.Start(new ProcessStartInfo(program, arguments) { UseShellExecute = true, Verb = verb }))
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
