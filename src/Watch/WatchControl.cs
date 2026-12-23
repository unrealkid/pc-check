using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Чем окно управляет наблюдением.</summary>
    public interface IWatchControl
    {
        bool IsRunning { get; }
        bool StartsWithWindows { get; }

        /// <summary>Почему управлять наблюдением отсюда нельзя. null: можно.</summary>
        string Obstacle { get; }

        /// <summary>Почему нельзя включать вместе с Windows. null: можно.</summary>
        string AutostartObstacle { get; }

        WatchDay Today { get; }
        void Start();
        void Stop();
        void SetAutostart(bool on);

        /// <summary>Записывает журнал обычным текстом и возвращает путь к нему.</summary>
        string WriteJournal();
    }

    /// <summary>Наблюдение работает отдельным процессом той же программы. Пока он жив, существует именованный сигнал остановки.</summary>
    internal sealed class WatchControl : IWatchControl
    {
        public const string SignalName = @"Local\PcCheck.Watch";

        private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string ApprovedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
        private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

        private readonly string _folder, _signal, _program;

        /// <param name="program">Какой файл запускать. Установщик включает наблюдение не из себя, а из установленной программы.</param>
        public WatchControl(string folder, string signal = SignalName, string program = null)
        {
            _folder = folder;
            _signal = signal;
            _program = program ?? OwnProgram.Path;
        }

        public static bool IsWatching => Exists(SignalName);

        private static bool Exists(string name)
        {
            try
            {
                if (!EventWaitHandle.TryOpenExisting(name, out EventWaitHandle signal)) return false;
                signal.Dispose();
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                // Сигнал есть, просто создан с другими правами.
                return true;
            }
        }

        public bool IsRunning => Exists(_signal);

        public WatchDay Today => WatchStore.LoadDay(_folder, DateTime.Now);

        /// <summary>Кто сидит за компьютером, если программа открыта не от его имени: так бывает, когда права дал другой администратор.</summary>
        public static string OtherOwner
        {
            get
            {
                using (Process self = Process.GetCurrentProcess())
                {
                    string owner = SystemTables.Sessions().FirstOrDefault(s => s.Id == self.SessionId)?.User;
                    return owner == null || owner.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase) ? null : owner;
                }
            }
        }

        public string Obstacle
        {
            get
            {
                string owner = OtherOwner;
                return owner == null ? null
                    : F($"Программа сейчас работает от имени «{Environment.UserName}», а за компьютером «{owner}». Откройте её обычным способом, без прав администратора, и управляйте наблюдением оттуда");
            }
        }

        public string AutostartObstacle =>
            LocalFiles.IsRemote(_program) || new DriveInfo(Path.GetPathRoot(_program)).DriveType != DriveType.Fixed
                ? T("Программа открыта с флешки или из сети: пропадёт этот диск, оборвётся и наблюдение. Скопируйте её на диск компьютера и откройте оттуда") : null;

        public void Start()
        {
            if (Scanner.IsElevated) StartThroughDesktop(_program, OwnProgram.WatchArgument);
            else Process.Start(new ProcessStartInfo(_program, OwnProgram.WatchArgument) { UseShellExecute = false });
            if (!Wait(() => IsRunning)) throw new TimeoutException(F($"наблюдение не ответило за отведённое время, секунд: {(int)Patience.TotalSeconds}"));
        }

        public void Stop()
        {
            if (!EventWaitHandle.TryOpenExisting(_signal, out EventWaitHandle signal)) return;
            using (signal) signal.Set();
            if (!Wait(() => !IsRunning)) throw new TimeoutException(F($"наблюдение не закрылось за отведённое время, секунд: {(int)Patience.TotalSeconds}"));
        }

        private static bool Wait(Func<bool> done)
        {
            var clock = Stopwatch.StartNew();
            while (!done())
            {
                if (clock.Elapsed > Patience) return false;
                Thread.Sleep(100);
            }
            return true;
        }

        /// <summary>
        /// Просит рабочий стол запустить программу. Так она получает обычные права, даже если это окно открыто от администратора:
        /// постоянно работающей программе лишние права ни к чему.
        /// </summary>
        internal static void StartThroughDesktop(string path, string arguments)
        {
            const int desktop = 8, needObject = 1;
            dynamic windows = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("9BA05972-F6A8-11CF-A442-00A0C90A8F39")));
            try
            {
                object location = 0, root = null;
                int handle = 0;
                dynamic found = windows.FindWindowSW(ref location, ref root, desktop, ref handle, needObject);
                if (found == null) throw new InvalidOperationException(T("рабочий стол Windows не отвечает"));
                found.Document.Application.ShellExecute(path, arguments, Path.GetDirectoryName(path), "open", 1);
            }
            finally
            {
                Marshal.FinalReleaseComObject(windows);
            }
        }

        private string AutostartCommand => "\"" + _program + "\" " + OwnProgram.WatchArgument;

        public bool StartsWithWindows
        {
            get
            {
                using (RegistryKey run = Registry.CurrentUser.OpenSubKey(RunKey))
                    if (!AutostartCommand.Equals(run?.GetValue(OwnProgram.Id) as string, StringComparison.OrdinalIgnoreCase)) return false;
                // Нечётный первый байт: запись выключили в диспетчере задач.
                using (RegistryKey approved = Registry.CurrentUser.OpenSubKey(ApprovedKey))
                    return !(approved?.GetValue(OwnProgram.Id) is byte[] state && state.Length > 0 && (state[0] & 1) == 1);
            }
        }

        public void SetAutostart(bool on)
        {
            using (RegistryKey run = Registry.CurrentUser.CreateSubKey(RunKey))
                if (on) run.SetValue(OwnProgram.Id, AutostartCommand);
                else run.DeleteValue(OwnProgram.Id, false);
            using (RegistryKey approved = Registry.CurrentUser.OpenSubKey(ApprovedKey, true)) approved?.DeleteValue(OwnProgram.Id, false);
        }

        public string WriteJournal()
        {
            string path = WatchStore.TextFile(_folder);
            OwnFolder.Write(path, WatchText.Build(WatchStore.Load(_folder, DateTime.Now.AddDays(1 - WatchStore.KeptDays))));
            return path;
        }

        /// <summary>Чем могут закончиться включение, остановка и запись журнала, если что-то пошло не так.</summary>
        public static bool IsExpected(Exception error) =>
            error is IOException || error is UnauthorizedAccessException || error is Win32Exception || error is ExternalException
            || error is TimeoutException || error is InvalidOperationException || error is System.Security.SecurityException;
    }
}
