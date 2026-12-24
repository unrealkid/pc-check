using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>
    /// Список с прошлой проверки. Для проверок с правами администратора он отдельный:
    /// они видят больше, и разница в правах выглядела бы как новые программы.
    /// </summary>
    internal sealed class HistoryStore
    {
        private const string Header = "Проверка ПК, список для сравнения, 1";
        private const string TimeFormat = "yyyy-MM-dd HH:mm:ss";

        private readonly string _own, _shared;
        private readonly Func<string, bool> _isTrusted;

        /// <param name="own">Папка хозяина: список обычной проверки.</param>
        /// <param name="shared">Папка, куда пишет только администратор: список полной.</param>
        public HistoryStore(string own, string shared, Func<string, bool> isTrusted = null)
        {
            _own = own;
            _shared = shared;
            _isTrusted = isTrusted ?? AdminFolder.IsTrusted;
        }

        public static HistoryStore Default => new HistoryStore(OwnFolder.Default, AdminFolder.Default);

        private string FileFor(bool elevated) => elevated ? Path.Combine(_shared, "last-full-check.txt") : Path.Combine(_own, "last-check.txt");

        /// <summary>Без прав администратора видно не больше, чем с ними, поэтому сравнить можно и с полной проверкой. Плохой список не мешает хорошему.</summary>
        public void Load(Snapshot snapshot)
        {
            var found = new List<History>();
            Exception failure = null;
            foreach (bool elevated in snapshot.Elevated ? new[] { true } : new[] { true, false })
                try
                {
                    string path = FileFor(elevated);
                    if (!File.Exists(path)) continue;
                    if (elevated && !(_isTrusted(_shared) && _isTrusted(path))) throw new InvalidDataException(T("список полной проверки мог подменить кто угодно, он не учитывается"));
                    found.Add(Read(path));
                }
                catch (Exception error) when (error is InvalidDataException || error is IOException || error is UnauthorizedAccessException)
                {
                    failure = error;
                    snapshot.KeepHistory |= elevated == snapshot.Elevated && !(error is InvalidDataException);
                }
            snapshot.Previous = found.OrderByDescending(h => h.TakenAt).FirstOrDefault();
            if (failure == null) return;
            if (snapshot.Previous == null) throw failure;
            snapshot.Note("history", F($"Один из двух списков для сравнения не прочитался: {failure.Message.Trim()}"));
        }

        /// <summary>Запоминает нынешний список для следующей проверки.</summary>
        public void Remember(Snapshot snapshot)
        {
            // О том, что прежний список не открылся, уже сказано в самой проверке.
            if (snapshot.KeepHistory) return;
            if (snapshot.Elevated) AdminFolder.Prepare(_shared);
            Save(ChangeChecks.Next(snapshot), snapshot.Elevated);
        }

        internal void Save(History history, bool elevated)
        {
            var lines = new List<string> { Header, Time(history.TakenAt), Kinds(history.Read), OwnFolder.Line(history.Closed.SelectMany(c => new[] { c.Value.ToString(), c.Key }).ToArray()) };
            lines.AddRange(history.Items.Select(i => OwnFolder.Line(i.Kind.ToString(), i.Id, i.Title, i.Value, i.Appeared == null ? "" : Time(i.Appeared.Value), i.Before, i.Print)));
            OwnFolder.Write(FileFor(elevated), lines);
        }

        private static History Read(string path)
        {
            string[] lines = OwnFolder.Read(path);
            try
            {
                if (lines.Length < 4 || lines[0] != Header) throw new FormatException();
                var history = new History { TakenAt = Time(lines[1]) };
                history.Read.UnionWith(Kinds(lines[2]));
                string[] closed = OwnFolder.Fields(lines[3]);
                for (int i = 0; i + 1 < closed.Length; i += 2) history.Closed[closed[i + 1]] = Kind(closed[i]);
                foreach (string[] fields in lines.Skip(4).Select(OwnFolder.Fields))
                    history.Items.Add(new KnownItem
                    {
                        Kind = Kind(fields[0]), Id = fields[1], Title = fields[2], Value = fields[3], Appeared = fields[4].Length == 0 ? (DateTime?)null : Time(fields[4]),
                        Before = fields[5].Length == 0 ? null : fields[5], Print = fields[6],
                    });
                return history;
            }
            catch (Exception error) when (error is FormatException || error is IndexOutOfRangeException || error is ArgumentException)
            {
                throw new InvalidDataException(T("список с прошлой проверки испорчен, сравнение начнётся заново"));
            }
        }

        private static string Kinds(IEnumerable<KnownKind> kinds) => OwnFolder.Line(kinds.Select(k => k.ToString()).ToArray());

        private static IEnumerable<KnownKind> Kinds(string line) => OwnFolder.Fields(line).Where(k => k.Length > 0).Select(Kind).ToList();

        private static KnownKind Kind(string text) => (KnownKind)Enum.Parse(typeof(KnownKind), text);

        private static string Time(DateTime value) => value.ToString(TimeFormat, CultureInfo.InvariantCulture);

        private static DateTime Time(string text) => DateTime.ParseExact(text, TimeFormat, CultureInfo.InvariantCulture);
    }
}
