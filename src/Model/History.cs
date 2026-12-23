using System;
using System.Collections.Generic;

namespace PcCheck.Model
{
    public enum KnownKind { Autostart, Task, Service, Program, Account }

    /// <summary>То, что запускается само или может войти в компьютер. По нему видно, что появилось нового.</summary>
    public sealed class KnownItem
    {
        public KnownKind Kind { get; set; }

        /// <summary>По этому признаку запись узнаётся в следующий раз, даже если у программы сменилась версия.</summary>
        public string Id { get; set; }

        public string Title { get; set; }
        public string Value { get; set; }

        /// <summary>Отпечаток команды запуска. Сама команда не хранится: в ней бывают пароли.</summary>
        public string Print { get; set; } = "";

        /// <summary>Когда запись заметили впервые. Пусто: она была уже при первой проверке.</summary>
        public DateTime? Appeared { get; set; }

        /// <summary>Прежнее значение, если изменилась уже известная запись.</summary>
        public string Before { get; set; }

        /// <summary>Известно только во время проверки и в файл не пишется.</summary>
        public bool Unsigned { get; set; }

        /// <summary>Сами записи автозапуска, из которых получился этот пункт. В файл тоже не пишутся.</summary>
        public List<AutostartFact> Entries { get; } = new List<AutostartFact>();
    }

    /// <summary>Список на момент одной проверки.</summary>
    public sealed class History
    {
        public DateTime TakenAt { get; set; }

        /// <summary>Какие виды записей удалось прочитать. Про остальные сравнение молчит.</summary>
        public HashSet<KnownKind> Read { get; } = new HashSet<KnownKind>();

        /// <summary>Куда в тот раз не удалось заглянуть: найденное там теперь могло быть и раньше.</summary>
        public Dictionary<string, KnownKind> Closed { get; } = new Dictionary<string, KnownKind>(StringComparer.OrdinalIgnoreCase);

        public List<KnownItem> Items { get; } = new List<KnownItem>();
    }
}
