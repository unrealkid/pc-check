using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>Новая запись в автозапуске или новый пользователь так, как они лежат в журнале наблюдения.</summary>
    internal sealed class AddedItem
    {
        public KnownKind Kind { get; private set; }
        public Level Level { get; private set; }
        public bool Admin { get; private set; }
        public string Title { get; private set; }

        /// <summary>Что появилось или изменилось с прошлого взгляда. Оценка та же, что в полной проверке.</summary>
        public static IEnumerable<Episode> Since(Snapshot s, History next) => next.Items.Where(i => i.Appeared == s.TakenAt).Select(i =>
        {
            bool account = i.Kind == KnownKind.Account;
            Level level = account ? ChangeChecks.IsEnabled(i) ? Level.Warning : Level.Info
                : i.Entries.Select(ProgramChecks.LevelOf).Concat(new[] { Level.Info }).Max();
            AutostartFact entry = i.Entries.OrderByDescending(ProgramChecks.LevelOf).FirstOrDefault();
            FileFacts file = entry?.Payload ?? entry?.File;
            return new Episode
            {
                Kind = EpisodeKind.Added, From = s.TakenAt, Subject = file == null ? i.Title : Secrets.HideToKeep(file.Path), Severe = level == Level.Danger, Unsigned = file != null && file.Unsigned,
                Detail = string.Join("\n", i.Kind, level, account && ChangeChecks.IsAdmin(i) ? 1 : 0, i.Title),
            };
        });

        public static AddedItem Read(string detail)
        {
            string[] parts = detail.Split(new[] { '\n' }, 4);
            return new AddedItem { Kind = (KnownKind)Enum.Parse(typeof(KnownKind), parts[0]), Level = (Level)Enum.Parse(typeof(Level), parts[1]), Admin = parts[2] == "1", Title = parts[3] };
        }
    }
}
