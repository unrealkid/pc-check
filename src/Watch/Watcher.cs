using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Threading;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Раз в две секунды снимает показания и раз в минуту записывает журнал, пока не попросят остановиться.</summary>
    internal sealed class Watcher
    {
        private static readonly TimeSpan Step = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan SaveEvery = TimeSpan.FromMinutes(1);

        private readonly WatchJournal _journal;
        private readonly WaitHandle _stop;

        /// <summary>Подпись проверяется один раз, пока файл не изменился: иначе частые запуски грузили бы компьютер.</summary>
        private readonly FileInspector _files = new FileInspector(true);

        private Thread _thread;

        public Watcher(string folder, WaitHandle stop)
        {
            _journal = new WatchJournal(folder);
            _journal.Failed += text => Failed?.Invoke(text);
            _stop = stop;
        }

        /// <summary>Случилось важное. Приходит из потока наблюдения.</summary>
        public event Action<Episode> Noticed;

        /// <summary>С журналом что-то не так: готовая фраза для хозяина.</summary>
        public event Action<string> Failed;

        /// <summary>Наблюдение закончилось. null: по просьбе хозяина, иначе ошибка.</summary>
        public event Action<Exception> Finished;

        public void Start()
        {
            // Приоритет обычный: с пониженным майнер, занявший весь процессор, оставил бы наблюдение без времени.
            _thread = new Thread(Run) { IsBackground = true, Name = "Watch" };
            _thread.Start();
        }

        /// <summary>Windows закрывается: даёт дописать журнал, но не держит выключение.</summary>
        public void WaitForEnd(TimeSpan limit) => _thread?.Join(limit);

        private void Run()
        {
            Exception failure = null;
            try
            {
                Watch();
            }
            catch (Exception error)
            {
                // Тихо пропавшее наблюдение хуже выключенного: хозяин думал бы, что оно работает.
                failure = error;
            }
            Finished?.Invoke(failure);
        }

        private void Watch()
        {
            var recorder = new WatchRecorder(_journal.Open, Inspect, ProcessTables.CommandLine);
            // Окно, открытое щелчком по уведомлению, читает журнал с диска: странное должно быть там сразу.
            bool urgent = false;
            recorder.Noticed += e =>
            {
                urgent |= WatchChecks.Judge(e).Level >= Level.Warning;
                Noticed?.Invoke(e);
            };
            recorder.DayFinished += _journal.Finish;
            _journal.Forget();
            var changes = new WatchChanges(DateTime.Now, _files);

            // Первая запись сразу: иначе минуту неясно, работает ли наблюдение.
            DateTime last = DateTime.MinValue;
            using (var sampler = new WatchSampler())
                do
                {
                    try
                    {
                        recorder.Accept(sampler.Take());
                    }
                    catch (Exception error) when (error is Win32Exception || error is InvalidOperationException || WatchJournal.IsTrouble(error))
                    {
                        recorder.Complain(DateTime.Now, F($"часть времени Windows не отвечала: {error.Message.Trim()}"));
                    }
                    List<Episode> news = changes.Take(DateTime.Now, out string problem);
                    foreach (Episode change in news) recorder.Accept(change, DateTime.Now);
                    if (problem != null) recorder.Complain(DateTime.Now, F($"автозапуск и защиту сравнить не удалось: {problem}"));
                    if (!urgent && DateTime.UtcNow - last < SaveEvery && DateTime.UtcNow >= last) continue;
                    urgent = false;
                    _journal.Save(recorder.Day);
                    last = DateTime.UtcNow;
                } while (!_stop.WaitOne(Step));
            _journal.Save(recorder.Day);
        }

        private FileFacts Inspect(string path)
        {
            FileFacts file = _files.Get(path);
            MinerWords.Look(file);
            return file;
        }
    }
}
