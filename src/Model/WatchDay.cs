using System;
using System.Collections.Generic;

namespace PcCheck.Model
{
    /// <summary>Одна программа за день: когда работала и выходила ли в интернет.</summary>
    public sealed class WatchedProgram
    {
        public string Path { get; set; }
        public DateTime First { get; set; }
        public DateTime Last { get; set; }

        /// <summary>Сколько раз запускалась при наблюдении. Ноль: работала ещё до него.</summary>
        public int Starts { get; set; }

        public bool Unsigned { get; set; }

        /// <summary>Подпись проверить не удалось: файл закрыт, уже стёрт или лежит на другом компьютере.</summary>
        public bool Unverified { get; set; }

        /// <summary>Запускалась так, что Windows не показала команду, а без неё не видно, что программа делала.</summary>
        public bool HiddenCommand { get; set; }

        /// <summary>Выходила в интернет, пока за компьютером никого не было.</summary>
        public bool OnlineAway { get; set; }

        public List<string> Addresses { get; } = new List<string>();
    }

    public enum EpisodeKind { RemoteSession, RemoteTool, Incoming, Load, Command, Miner, Disguise, Pool, Stranger, Added, Protection }

    /// <summary>Событие с началом и концом, на которое стоит взглянуть.</summary>
    public sealed class Episode
    {
        public EpisodeKind Kind { get; set; }

        /// <summary>Файл программы. Для удалённого сеанса: имя пользователя.</summary>
        public string Subject { get; set; }

        public string Detail { get; set; }
        public DateTime From { get; set; }
        public DateTime To { get; set; }
        public bool Unsigned { get; set; }
        public bool Unverified { get; set; }
        public bool ByMicrosoft { get; set; }
        public double Cpu { get; set; }
        public double Gpu { get; set; }

        /// <summary>Команда точно вредная, а не просто странная.</summary>
        public bool Severe { get; set; }

        /// <summary>Подключались из своей сети, даже если адреса похожи на интернетные: у IPv6 они одного вида.</summary>
        public bool Home { get; set; }

        /// <summary>Нагрузка пропала, как только хозяин тронул мышь.</summary>
        public bool StoppedOnReturn { get; set; }
    }

    /// <summary>Хозяин отошёл: мышь и клавиатуру никто не трогал.</summary>
    public sealed class Absence
    {
        public DateTime From { get; set; }
        public DateTime To { get; set; }

        /// <summary>Экран был заблокирован, хотя бы часть этого времени.</summary>
        public bool Locked { get; set; }
    }

    public sealed class WatchDay
    {
        public DateTime Date { get; set; }

        /// <summary>Сколько времени за день наблюдение действительно работало.</summary>
        public TimeSpan Watched { get; set; }

        public List<WatchedProgram> Programs { get; } = new List<WatchedProgram>();
        public List<Episode> Episodes { get; } = new List<Episode>();
        public List<Absence> Absences { get; } = new List<Absence>();

        /// <summary>Чего в журнале не хватает и почему.</summary>
        public List<string> Problems { get; } = new List<string>();

        /// <summary>Когда день последний раз записан на диск.</summary>
        public DateTime? SavedAt { get; set; }

        /// <summary>На диске лежит запись этого дня, которую не удалось прочитать. Затирать её нельзя.</summary>
        public bool Unread { get; set; }

        public void Note(string problem)
        {
            if (Problems.Count < 10 && !Problems.Contains(problem)) Problems.Add(problem);
        }
    }

    public sealed class WatchFact
    {
        public bool Running { get; set; }
        public List<WatchDay> Days { get; set; } = new List<WatchDay>();
    }
}
