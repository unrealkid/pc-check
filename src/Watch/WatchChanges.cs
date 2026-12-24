using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;

namespace PcCheck.Watch
{
    /// <summary>
    /// Раз в несколько минут сравнивает автозапуск, службы, учётные записи и защиту с тем, что было.
    /// Первый взгляд только запоминает: что появилось до него, покажет обычная проверка.
    /// </summary>
    internal sealed class WatchChanges
    {
        private static readonly TimeSpan Every = TimeSpan.FromMinutes(5), Settling = TimeSpan.FromMinutes(1);

        private readonly Func<TimeSpan, Task<Snapshot>> _collect;
        private History _known;
        private bool? _off;
        private DateTime _looked, _next;
        private Task<Snapshot> _looking;

        public WatchChanges(DateTime started, FileInspector files) : this(started, age => new Scanner(OwnFolder.Default, files).SetupAsync(age))
        {
        }

        internal WatchChanges(DateTime started, Func<TimeSpan, Task<Snapshot>> collect)
        {
            _collect = collect;
            _looked = started;
            // Сразу после входа в Windows компьютеру и так хватает работы.
            _next = started + Settling;
        }

        /// <summary>Что появилось с прошлого взгляда. Сам взгляд идёт в стороне и не задерживает остальное наблюдение.</summary>
        /// <param name="problem">Почему посмотреть не удалось.</param>
        public List<Episode> Take(DateTime now, out string problem)
        {
            problem = null;
            var news = new List<Episode>();
            if (_looking != null && _looking.IsCompleted)
            {
                if (_looking.IsFaulted) problem = _looking.Exception.GetBaseException().Message.Trim();
                else
                {
                    news = Compare(_looking.Result);
                    // Шаг, который не удался, сам ничего не сравнит: без этой строки журнал молчал бы о пробеле.
                    if (_looking.Result.Failed.Count > 0) problem = string.Join("; ", _looking.Result.Failed.Values.Select(v => v.Trim()).Distinct());
                }
                _looking = null;
            }
            // Часы могли перевести назад.
            if (_next - now > Every) _next = now;
            if (_looking != null || now < _next) return news;
            _next = now + Every;
            _looking = Task.Run(() => _collect(now - _looked + Settling));
            return news;
        }

        /// <summary>Сейчас ничего не читается.</summary>
        internal bool IsIdle => _looking == null;

        internal List<Episode> Compare(Snapshot s)
        {
            var news = new List<Episode>();
            s.Previous = _known;
            History next = ChangeChecks.Next(s);
            if (_known != null) news.AddRange(AddedItem.Since(s, next));
            _known = next;

            bool other = s.Defender.OtherActiveAntivirus.Count > 0;
            foreach (JournalFact j in s.Journal.Where(j => j.When > _looked && j.When <= s.TakenAt).OrderBy(j => j.When))
                // Когда ставят другой антивирус, Защитник уступает ему место сам.
                if (j.Kind == JournalKind.ExclusionAdded || j.Kind == JournalKind.ProtectionOff && !other)
                    news.Add(new Episode { Kind = EpisodeKind.Protection, Subject = j.Text ?? "", From = j.When });

            // Службу могли остановить и так, что в журнал ничего не попало. Молчание Защитника выключением не считается.
            bool? off = s.Failed.ContainsKey("defender") || !s.Defender.Available && !s.Defender.Stopped ? _off : !other && (s.Defender.Stopped || !s.Defender.RealTime);
            if (off == true && _off == false && !news.Any(e => e.Kind == EpisodeKind.Protection && e.Subject.Length == 0))
                news.Add(new Episode { Kind = EpisodeKind.Protection, Subject = "", From = s.TakenAt });
            _off = off;
            // Непрочитанный журнал Защитника в следующий раз читается с того же места, иначе новое исключение пропало бы навсегда.
            if (!s.Failed.ContainsKey("defenderlog")) _looked = s.TakenAt;
            return news;
        }
    }
}
