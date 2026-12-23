using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using PcCheck.Ui;
using static PcCheck.Model.Lang;

namespace PcCheck
{
    internal static class Program
    {
        /// <summary>Без параметров открывает окно. С параметром --report "файл.txt" проверяет без окна и пишет отчёт.</summary>
        [STAThread]
        private static int Main(string[] arguments)
        {
            SystemTables.LoadLibrariesFromSystemOnly();
            if (arguments.Contains(OwnProgram.OfflineArgument)) return OfflineScan.Start();

            // Язык нужен раньше всего остального: названия разделов и проверок складываются один раз.
            Use(ChooseLanguage(After(arguments, OwnProgram.LanguageArgument)));
            string problem = MoveOldFiles();
            if (arguments.Contains(OwnProgram.ReportArgument)) return WriteReport(After(arguments, OwnProgram.ReportArgument));

            bool watch = arguments.Contains(OwnProgram.WatchArgument);
            var application = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
            application.Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("pack://application:,,,/PcCheck;component/Ui/Theme.xaml") });
            application.DispatcherUnhandledException += (_, e) =>
            {
                MessageBox.Show(T("Программа остановилась из-за ошибки") + ":\n" + e.Exception.Message, OwnProgram.Name, MessageBoxButton.OK, MessageBoxImage.Error);
                e.Handled = true;
                application.Shutdown(1);
                // У наблюдения свой цикл сообщений, Shutdown его не останавливает.
                if (watch) application.Dispatcher.InvokeShutdown();
            };
            return watch ? WatchTray.Run(application, OwnFolder.Default)
                : application.Run(new MainWindow(arguments.Contains(OwnProgram.ScanArgument), Scanner.IsElevated, notice: problem));
        }

        private static string After(string[] arguments, string name) => arguments.SkipWhile(a => a != name).Skip(1).FirstOrDefault();

        private static string ChooseLanguage(string asked)
        {
            if (IsKnown(asked)) return asked;
            try
            {
                return new Settings(OwnFolder.Default).Language ?? OfWindows;
            }
            catch (Exception error) when (error is IOException || error is InvalidDataException || error is UnauthorizedAccessException)
            {
                Console.Error.WriteLine(error);
                return OfWindows;
            }
        }

        /// <summary>null: переносить нечего или всё перенесено.</summary>
        private static string MoveOldFiles()
        {
            try
            {
                OldNames.Move();
                return null;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException || error is System.Security.SecurityException)
            {
                Console.Error.WriteLine(error);
                return F($"Не удалось перенести записи прежней версии: {error.Message}");
            }
        }

        private static int WriteReport(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return 2;
            try
            {
                ScanReport report = new Scanner(OwnFolder.Default).RunAsync(null, CancellationToken.None).GetAwaiter().GetResult();
                File.WriteAllText(path, ReportText.Build(report), new UTF8Encoding(true));
                return Remember(report.Snapshot);
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException || error is ArgumentException || error is NotSupportedException)
            {
                Console.Error.WriteLine(error);
                return 3;
            }
        }

        private static int Remember(Snapshot snapshot)
        {
            try
            {
                HistoryStore.Default.Remember(snapshot);
                return 0;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                Console.Error.WriteLine(error);
                return 4;
            }
        }
    }
}
