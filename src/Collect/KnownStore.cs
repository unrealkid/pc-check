using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using PcCheck.Checks;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>
    /// Отметки «Я это знаю». Полная проверка верит только своему списку, куда пишет один администратор:
    /// иначе вирус без прав отметил бы знакомым себя.
    /// </summary>
    public sealed class KnownStore
    {
        private const string Header = "Проверка ПК, отмеченное знакомым, 1";
        private const string TimeFormat = "yyyy-MM-dd HH:mm:ss";
        private const string FileName = "known.txt";

        private readonly string _own, _shared;
        private readonly Func<string, bool> _isTrusted;
        private readonly Action<string> _prepare;
        private List<KnownMark> _marks = new List<KnownMark>();

        /// <param name="own">Папка хозяина: отметки обычной проверки.</param>
        /// <param name="shared">Папка, куда пишет только администратор: отметки полной.</param>
        public KnownStore(string own, string shared, Func<string, bool> isTrusted = null, Action<string> prepare = null)
        {
            _own = own;
            _shared = shared;
            _isTrusted = isTrusted ?? AdminFolder.IsTrusted;
            _prepare = prepare ?? AdminFolder.Prepare;
        }

        public static KnownStore Default => new KnownStore(OwnFolder.Default, AdminFolder.Default);

        private string FileFor(bool full) => Path.Combine(full ? _shared : _own, FileName);

        /// <summary>Плохой список не мешает хорошему, но о нём говорится.</summary>
        public void Load(bool full)
        {
            var marks = new List<KnownMark>();
            Exception failure = null;
            foreach (bool place in full ? new[] { true } : new[] { true, false })
                try
                {
                    marks.AddRange(Read(place));
                }
                catch (Exception error) when (error is InvalidDataException || error is IOException || error is UnauthorizedAccessException)
                {
                    failure = error;
                }
            _marks = marks;
            if (failure != null) throw failure;
        }

        /// <summary>Отмеченное и не изменившееся уходит из предупреждений. Изменившееся остаётся и объясняет почему.</summary>
        public void Apply(CheckResult result)
        {
            var changed = new List<KeyValuePair<Finding, string>>();
            var valid = new HashSet<KnownMark>();
            foreach (Finding finding in result.Findings.Where(f => f.CanMark).ToList())
            {
                List<KnownMark> marks = MarksFor(result, finding);
                if (marks.Count == 0) continue;
                string same = SameOf(finding), files = null;
                try
                {
                    files = FilesOf(finding);
                }
                catch (Exception error) when (IsUnreadable(error))
                {
                    // Прежний ли это файл, узнать нельзя, поэтому предупреждение остаётся и говорит об этом.
                }
                KnownMark mark = marks.FirstOrDefault(m => m.Same == same && m.Files == files);
                if (mark == null)
                {
                    changed.Add(new KeyValuePair<Finding, string>(finding, files));
                    continue;
                }
                valid.Add(mark);
                result.Accept(finding, mark);
            }

            foreach (var pair in changed)
            {
                // У одного задания бывает несколько команд. Отметка соседней ничего не говорит про эту.
                KnownMark last = MarksFor(result, pair.Key).Where(m => !valid.Contains(m)).OrderByDescending(m => m.When).FirstOrDefault();
                if (last == null) continue;
                string day = Words.Day(last.When);
                pair.Key.Returned = pair.Value == null ? F($"Вы отмечали это знакомым {day}, но сейчас не удалось проверить, прежний ли это файл")
                    : last.Files != pair.Value ? F($"Вы отмечали это знакомым {day}, но с тех пор файл изменился")
                    : F($"Вы отмечали это знакомым {day}, но с тех пор запись изменилась");
            }
        }

        /// <summary>Этот файл уже отмечали знакомым в какой-нибудь из проверок, и с тех пор он не изменился.</summary>
        public bool KnowsFile(string path)
        {
            List<KnownMark> marks = _marks.Where(m => m.Subject == Print(m.Check, path.ToUpperInvariant())).ToList();
            if (marks.Count == 0) return false;
            try
            {
                string files = Print(FilePrint.Of(path));
                return marks.Any(m => m.Files == files);
            }
            catch (Exception error) when (IsUnreadable(error))
            {
                // Прежний ли это файл, узнать нельзя, поэтому предупреждение остаётся.
                return false;
            }
        }

        /// <summary>Записывает отметку. Сам пункт меняет вызывающий, когда запись удалась.</summary>
        public KnownMark Remember(CheckResult result, Finding finding, bool full)
        {
            if (!finding.CanMark) throw new InvalidOperationException("Этот пункт нельзя отметить знакомым");
            string files;
            try
            {
                files = FilesOf(finding);
            }
            catch (Exception error) when (IsUnreadable(error))
            {
                throw new IOException(F($"файл не прочитался, и узнать его в следующий раз будет нельзя. {error.Message}"), error);
            }
            var mark = new KnownMark { When = DateTime.Now, Check = result.Id, Title = finding.Title, Subject = SubjectOf(result, finding), Same = SameOf(finding), Files = files, Full = full };
            if (full) _prepare(_shared);
            Save(Others(mark).Concat(new[] { mark }), full);
            return mark;
        }

        public void Forget(KnownMark mark, bool full)
        {
            if (mark.Full && !full) throw new UnauthorizedAccessException(T("отметку поставили при полной проверке, снять её может только администратор"));
            if (mark.Full) _prepare(_shared);
            Save(Others(mark), mark.Full);
        }

        /// <summary>Остальные отметки из файла. Он читается заново: рядом могло быть открыто второе окно программы.</summary>
        private List<KnownMark> Others(KnownMark mark)
        {
            try
            {
                return Read(mark.Full).Where(m => m.Check != mark.Check || m.Subject != mark.Subject || m.Same != mark.Same).ToList();
            }
            catch (InvalidDataException)
            {
                // О том, что список испорчен, уже сказано в отчёте. Прочитать его нельзя, поэтому он начинается заново.
                return new List<KnownMark>();
            }
        }

        private List<KnownMark> Read(bool full)
        {
            string path = FileFor(full);
            if (!File.Exists(path)) return new List<KnownMark>();
            if (full && !(_isTrusted(_shared) && _isTrusted(path))) throw new InvalidDataException(T("отметки полной проверки мог подменить кто угодно, они не учитываются"));
            string[] lines = OwnFolder.Read(path);
            try
            {
                if (lines.Length == 0 || lines[0] != Header) throw new FormatException();
                return lines.Skip(1).Select(OwnFolder.Fields).Select(f => new KnownMark
                {
                    When = DateTime.ParseExact(f[0], TimeFormat, CultureInfo.InvariantCulture), Check = f[1], Title = f[2], Subject = f[3], Same = f[4], Files = f[5], Full = full,
                }).ToList();
            }
            catch (Exception error) when (error is FormatException || error is IndexOutOfRangeException)
            {
                throw new InvalidDataException(T("список того, что вы отметили знакомым, испорчен. Отметьте пункты ещё раз"));
            }
        }

        private void Save(IEnumerable<KnownMark> marks, bool full) =>
            OwnFolder.Write(FileFor(full), new[] { Header }.Concat(marks.Select(m => OwnFolder.Line(m.When.ToString(TimeFormat, CultureInfo.InvariantCulture), m.Check, m.Title, m.Subject, m.Same, m.Files))).ToList());

        private List<KnownMark> MarksFor(CheckResult result, Finding finding)
        {
            string subject = SubjectOf(result, finding);
            return _marks.Where(m => m.Check == result.Id && m.Subject == subject).ToList();
        }

        private static string SubjectOf(CheckResult result, Finding finding) => Print(result.Id, finding.Identity.Subject.ToUpperInvariant());

        private static string SameOf(Finding finding) => Print(finding.Identity.Same);

        private static string FilesOf(Finding finding) => Print(finding.Identity.Files.Select(path =>
        {
            if (LocalFiles.IsRemote(path)) throw new IOException(T("Файл лежит на другом компьютере, программа его не открывает"));
            return finding.Identity.WithoutOpening ? FilePrint.Label(path) : FilePrint.Of(path);
        }).ToArray());

        private static string Print(params string[] parts) => FilePrint.Of(Encoding.UTF8.GetBytes(OwnFolder.Line(parts)));

        internal static bool IsUnreadable(Exception error) => error is IOException || error is UnauthorizedAccessException || error is ArgumentException || error is NotSupportedException;
    }
}
