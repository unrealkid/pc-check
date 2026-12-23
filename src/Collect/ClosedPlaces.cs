using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Model;

namespace PcCheck.Collect
{
    /// <summary>
    /// Что Windows не дала прочитать за один шаг сбора. Без прав администратора закрыто и обычное,
    /// но закрыть свою запись может и вирус, поэтому каждое такое место попадает в пробелы отчёта.
    /// </summary>
    internal sealed class ClosedPlaces
    {
        private const string AnotherUser = "настройки другого вошедшего пользователя";

        private readonly List<string> _names = new List<string>();

        public void Add(string name) => _names.Add(name);

        public void AddUser(string sid) => _names.Add(AnotherUser);

        public IEnumerable<string> Names => _names.Distinct(StringComparer.OrdinalIgnoreCase);

        public void NoteIn(Snapshot snapshot, string step)
        {
            if (_names.Count > 0) snapshot.Note(step, Text(Names));
        }

        public static string Text(IEnumerable<string> names) => "Windows не дала прочитать: " + Words.List(names.ToList());
    }
}
