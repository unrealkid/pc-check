using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Threading;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Native;

namespace PcCheck.Watch
{
    /// <summary>Раз в две секунды снимает показания и раз в минуту записывает журнал, пока не попросят остановиться.</summary>
    internal sealed class Watcher
    {
        private static readonly TimeSpan Step = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan SaveEvery = TimeSpan.FromMinutes(1);

        private readonly WatchJournal _journal;
        private readonly WaitHandle _stop;
        private readonly Dictionary<string, Tuple<string, FileFacts>> _files = new Dictionary<string, Tuple<string, FileFacts>>(StringComparer.OrdinalIgnoreCase);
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
            _thread = new Thread(Run) { IsBackground = true, Name = "Наблюдение" };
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
            recorder.Noticed += e => Noticed?.Invoke(e);
            recorder.DayFinished += _journal.Finish;
            _journal.Forget();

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
                        recorder.Complain(DateTime.Now, "часть времени Windows не отвечала: " + error.Message.Trim());
                    }
                    if (DateTime.UtcNow - last < SaveEvery && DateTime.UtcNow >= last) continue;
                    _journal.Save(recorder.Day);
                    last = DateTime.UtcNow;
                } while (!_stop.WaitOne(Step));
            _journal.Save(recorder.Day);
        }

        /// <summary>Подпись проверяется один раз, пока файл не изменился: иначе частые запуски грузили бы компьютер.</summary>
        private FileFacts Inspect(string path)
        {
            string stamp = Stamp(path);
            if (stamp != null && _files.TryGetValue(path, out Tuple<string, FileFacts> known) && known.Item1 == stamp) return known.Item2;
            FileFacts facts = new FileInspector().Get(path);
            if (_files.Count > 5000) _files.Clear();
            _files[path] = Tuple.Create(stamp, facts);
            return facts;
        }

        /// <summary>null: файл не дался. Из-за одного странного пути вроде a.txt:b.exe наблюдение не должно останавливаться.</summary>
        internal static string Stamp(string path)
        {
            try
            {
                if (LocalFiles.IsRemote(path)) return "";
                var file = new FileInfo(path);
                return file.Exists ? file.Length + "|" + file.LastWriteTimeUtc.Ticks + "|" + file.CreationTimeUtc.Ticks : null;
            }
            catch (Exception error) when (WatchJournal.IsTrouble(error))
            {
                return null;
            }
        }
    }
}
