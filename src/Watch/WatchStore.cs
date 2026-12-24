using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>Журнал наблюдения: один файл на день, старые дни удаляются сами.</summary>
    internal static class WatchStore
    {
        public const int KeptDays = 14;

        private const string Header = "Проверка ПК, журнал наблюдения, 1";
        private const string Prefix = "watch ";
        private const string TextName = "watch-log.txt";
        private const string Aside = ".unread";
        private const string DayFormat = "yyyy-MM-dd";
        private const string TimeFormat = "yyyy-MM-dd HH:mm:ss";

        private static string FileFor(string folder, DateTime date) => Path.Combine(folder, Prefix + date.ToString(DayFormat, CultureInfo.InvariantCulture) + ".txt");

        /// <summary>Журнал обычным текстом, его пишут по просьбе хозяина.</summary>
        public static string TextFile(string folder) => Path.Combine(folder, TextName);

        public static void Save(WatchDay day, string folder)
        {
            string path = FileFor(folder, day.Date);
            if (day.Unread && File.Exists(path))
            {
                File.Delete(path + Aside);
                File.Move(path, path + Aside);
                day.Note(F($"прежняя запись этого дня отложена в файл «{Path.GetFileName(path) + Aside}»"));
            }
            day.Unread = false;

            var lines = new List<string> { Header, OwnFolder.Line(new[] { "день", ((long)day.Watched.TotalSeconds).ToString(CultureInfo.InvariantCulture) }.Concat(day.Problems).ToArray()) };
            lines.AddRange(day.Episodes.Select(e => OwnFolder.Line("событие", e.Kind.ToString(), Time(e.From), Time(e.To), e.Subject, e.Detail, Flag(e.Unsigned), Flag(e.ByMicrosoft), Number(e.Cpu), Number(e.Gpu), Flag(e.StoppedOnReturn), Flag(e.Severe), Flag(e.Unverified), Flag(e.Home))));
            lines.AddRange(day.Programs.Select(p => OwnFolder.Line("программа", p.Path, Time(p.First), Time(p.Last), p.Starts.ToString(CultureInfo.InvariantCulture), Flag(p.Unsigned), Flag(p.OnlineAway), Flag(p.Unverified), Flag(p.HiddenCommand), string.Join(" ", p.Addresses))));
            lines.AddRange(day.Absences.Select(a => OwnFolder.Line("отсутствие", Time(a.From), Time(a.To), Flag(a.Locked))));
            OwnFolder.Write(path, lines);
        }

        /// <summary>День, который не удалось прочитать, остаётся в списке с причиной: пропажу журнала прятать нельзя.</summary>
        public static List<WatchDay> Load(string folder, DateTime from) =>
            Files(folder).Where(f => f.Item2 >= from.Date).OrderBy(f => f.Item2).Select(f => Read(f.Item1, f.Item2)).ToList();

        /// <summary>Журнал для отчёта. Наблюдение могли давно выключить, поэтому старое убирается и здесь.</summary>
        /// <param name="otherOwner">Хозяин компьютера, если проверка запущена не от его имени.</param>
        public static void Collect(Snapshot snapshot, string folder, bool running, string otherOwner = null)
        {
            if (otherOwner != null)
                snapshot.Note("watch", F($"Проверка идёт от имени «{Environment.UserName}», поэтому журнал наблюдения пользователя «{otherOwner}» отсюда не виден. Повторите проверку без прав администратора"));
            try
            {
                Forget(folder, snapshot.TakenAt);
            }
            catch (IOException error)
            {
                snapshot.Note("watch", F($"Старые записи наблюдения остались на диске: {error.Message}"));
            }
            snapshot.Watch = new WatchFact { Running = running, Days = Load(folder, snapshot.TakenAt.AddDays(1 - KeptDays)) };
        }

        public static WatchDay LoadDay(string folder, DateTime date)
        {
            string path = FileFor(folder, date);
            return File.Exists(path) ? Read(path, date.Date) : new WatchDay { Date = date.Date };
        }

        /// <summary>Удаляет старые дни и вчерашнюю текстовую копию. Занятый файл не мешает удалить остальные, о нём говорит ошибка в конце.</summary>
        public static void Forget(string folder, DateTime today)
        {
            List<string> old = Files(folder).Concat(Files(folder, Aside)).Where(f => f.Item2 < today.Date.AddDays(1 - KeptDays)).Select(f => f.Item1).ToList();
            if (File.Exists(TextFile(folder)) && File.GetLastWriteTime(TextFile(folder)) < today.AddDays(-1)) old.Add(TextFile(folder));
            string left = null;
            foreach (string path in old)
                try
                {
                    File.Delete(path);
                }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
                {
                    left = Path.GetFileName(path);
                }
            if (left != null) throw new IOException(F($"не удаляется старый журнал «{left}»"));
        }

        private static List<Tuple<string, DateTime>> Files(string folder, string suffix = "")
        {
            var result = new List<Tuple<string, DateTime>>();
            if (!Directory.Exists(folder)) return result;
            foreach (string path in Directory.GetFiles(folder, Prefix + "*.txt" + suffix))
                if (path.EndsWith(".txt" + suffix, StringComparison.OrdinalIgnoreCase)
                    && DateTime.TryParseExact(Path.GetFileName(path).Substring(Prefix.Length).Replace(".txt" + suffix, ""), DayFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date))
                    result.Add(Tuple.Create(path, date));
            return result;
        }

        private static WatchDay Read(string path, DateTime date)
        {
            var day = new WatchDay { Date = date };
            try
            {
                day.SavedAt = File.GetLastWriteTime(path);
                string[] lines = OwnFolder.Read(path);
                if (lines.Length < 2 || lines[0] != Header) throw new FormatException();
                foreach (string[] f in lines.Skip(1).Select(OwnFolder.Fields))
                    switch (f[0])
                    {
                        case "день":
                            day.Watched = TimeSpan.FromSeconds(long.Parse(f[1], CultureInfo.InvariantCulture));
                            foreach (string problem in f.Skip(2).Where(p => p.Length > 0)) day.Note(problem);
                            break;
                        case "событие":
                            var episode = new Episode
                            {
                                Kind = (EpisodeKind)Enum.Parse(typeof(EpisodeKind), f[1]), From = Time(f[2]), To = Time(f[3]), Subject = f[4], Detail = f[5],
                                Unsigned = f[6] == "1", ByMicrosoft = f[7] == "1", Cpu = Number(f[8]), Gpu = Number(f[9]), StoppedOnReturn = f[10] == "1", Severe = f[11] == "1", Unverified = f[12] == "1",
                                Home = f.Length > 13 && f[13] == "1",
                            };
                            // Файл лежит в профиле, и поправить его может кто угодно. Событие, которое нельзя оценить, уронило бы окно.
                            WatchChecks.Judge(episode);
                            day.Episodes.Add(episode);
                            break;
                        case "программа":
                            var program = new WatchedProgram { Path = f[1], First = Time(f[2]), Last = Time(f[3]), Starts = int.Parse(f[4], CultureInfo.InvariantCulture), Unsigned = f[5] == "1", OnlineAway = f[6] == "1", Unverified = f[7] == "1", HiddenCommand = f[8] == "1" };
                            program.Addresses.AddRange(f[9].Split(' ').Where(a => a.Length > 0));
                            day.Programs.Add(program);
                            break;
                        case "отсутствие":
                            day.Absences.Add(new Absence { From = Time(f[1]), To = Time(f[2]), Locked = f[3] == "1" });
                            break;
                        default: throw new FormatException();
                    }
            }
            catch (Exception error) when (error is FormatException || error is IndexOutOfRangeException || error is ArgumentException || error is OverflowException || error is IOException || error is UnauthorizedAccessException)
            {
                day.Unread = true;
                day.Note(error is IOException || error is UnauthorizedAccessException ? T("файл журнала не открылся") : T("файл журнала испорчен"));
            }
            return day;
        }

        private static string Flag(bool value) => value ? "1" : "0";
        private static string Number(double value) => value.ToString("0.#", CultureInfo.InvariantCulture);
        private static double Number(string text) => double.Parse(text, CultureInfo.InvariantCulture);
        private static string Time(DateTime value) => value.ToString(TimeFormat, CultureInfo.InvariantCulture);
        private static DateTime Time(string text) => DateTime.ParseExact(text, TimeFormat, CultureInfo.InvariantCulture);
    }
}
