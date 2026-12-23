using System.Collections.Generic;
using System.IO;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Collect
{
    /// <summary>Выбор хозяина: язык и проверка обновлений. Каждый параметр на своей строке, незнакомые остаются как есть.</summary>
    internal sealed class Settings
    {
        private const string LanguageName = "language", UpdatesName = "updates";

        private readonly string _path;
        private readonly SortedDictionary<string, string> _values = new SortedDictionary<string, string>(System.StringComparer.Ordinal);

        public Settings(string folder)
        {
            _path = Path.Combine(folder, "settings.txt");
            if (!File.Exists(_path)) return;
            foreach (string[] fields in OwnFolder.Read(_path).Select(OwnFolder.Fields).Where(f => f.Length == 2)) _values[fields[0]] = fields[1];
        }

        /// <summary>null: язык ещё не выбирали, берётся язык Windows.</summary>
        public string Language
        {
            get => _values.TryGetValue(LanguageName, out string code) && Lang.IsKnown(code) ? code : null;
            set => Save(LanguageName, value);
        }

        public bool ChecksUpdates
        {
            get => !_values.TryGetValue(UpdatesName, out string value) || value != "off";
            set => Save(UpdatesName, value ? "on" : "off");
        }

        private void Save(string name, string value)
        {
            _values[name] = value;
            OwnFolder.Write(_path, _values.Keys.Select(n => OwnFolder.Line(n, _values[n])));
        }
    }
}
