using System;

namespace PcCheck.Model
{
    /// <summary>Одна строка истории компьютера.</summary>
    public sealed class PastEvent
    {
        public DateTime When { get; set; }

        /// <summary>Когда закончилось. Пусто у мгновенных событий и там, где конец неизвестен.</summary>
        public DateTime? Until { get; set; }

        public Level Level { get; set; } = Level.Info;
        public string Title { get; set; }
        public string Detail { get; set; }

        /// <summary>Обычный запуск или включение камеры. Таких за день сотни, поэтому они показываются по просьбе.</summary>
        public bool Ordinary { get; set; }

        /// <summary>Началось, пока хозяина не было за компьютером. Известно, только если работало наблюдение.</summary>
        public bool WithoutOwner { get; set; }
    }
}
