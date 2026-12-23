using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Журнал на диске глазами наблюдения. Что записать не вышло, держит в памяти и пробует снова.</summary>
    internal sealed class WatchJournal
    {
        private readonly string _folder;
        private readonly List<WatchDay> _finished = new List<WatchDay>();
        private readonly HashSet<string> _broken = new HashSet<string>();

        public WatchJournal(string folder) => _folder = folder;

        /// <summary>С журналом что-то не так: готовая фраза для хозяина. Об одной беде говорится один раз, пока она не пройдёт.</summary>
        public event Action<string> Failed;

        public static bool IsTrouble(Exception error) =>
            error is IOException || error is UnauthorizedAccessException || error is SecurityException || error is NotSupportedException || error is ArgumentException;

        public WatchDay Open(DateTime date)
        {
            // Часы могли перевести назад, пока прошлый день ещё не записан.
            WatchDay waiting = _finished.FirstOrDefault(d => d.Date == date.Date);
            if (waiting == null) return WatchStore.LoadDay(_folder, date);
            _finished.Remove(waiting);
            return waiting;
        }

        /// <summary>День закончился. Записан он будет вместе с новым.</summary>
        public void Finish(WatchDay day)
        {
            _finished.Add(day);
            if (_finished.Count > WatchStore.KeptDays) _finished.RemoveAt(0);
            Forget();
        }

        public void Save(WatchDay today)
        {
            Try(T("Журнал наблюдения не записывается"), () => WatchStore.Save(today, _folder));
            foreach (WatchDay day in _finished.ToList())
                Try(F($"Журнал за {Words.Day(day.Date)} пока не записан"), () =>
                {
                    WatchStore.Save(day, _folder);
                    _finished.Remove(day);
                });
        }

        public void Forget() => Try(T("Старые записи остались на диске"), () => WatchStore.Forget(_folder, DateTime.Now));

        private void Try(string trouble, Action action)
        {
            try
            {
                action();
                _broken.Remove(trouble);
            }
            catch (Exception error) when (IsTrouble(error))
            {
                if (_broken.Add(trouble)) Failed?.Invoke(trouble + ": " + error.Message.Trim());
            }
        }
    }
}
