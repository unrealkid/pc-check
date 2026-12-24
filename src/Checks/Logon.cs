using System;
using System.Collections.Generic;
using System.Linq;
using PcCheck.Model;

namespace PcCheck.Checks
{
    /// <summary>
    /// Один сеанс удалённого рабочего стола. Windows пишет о нём в журнал сеансов, в журнал подключений и в журнал безопасности
    /// с разницей в секунды, поэтому близкие записи с одного адреса складываются в одну.
    /// </summary>
    internal sealed class Logon
    {
        private static readonly TimeSpan Close = TimeSpan.FromMinutes(1);

        private readonly List<JournalFact> _facts = new List<JournalFact>();

        private Logon(JournalFact first) => _facts.Add(first);

        public DateTime When => _facts[0].When;
        public string Address => _facts[0].Address;
        public IEnumerable<string> Users => _facts.Select(f => f.User);

        /// <summary>Журнал подключений записывает и того, кто увидел только экран входа. Войти такой человек мог и не суметь.</summary>
        public bool Entered => _facts.Any(f => !f.Unconfirmed);

        public string User => _facts.OrderBy(f => f.Unconfirmed).Select(f => f.User).FirstOrDefault(u => !string.IsNullOrEmpty(u));

        /// <summary>От старых к новым.</summary>
        /// <param name="network">Входы по сети, которые к рабочему столу не относятся.</param>
        public static List<Logon> Desktop(Snapshot s, out List<JournalFact> network)
        {
            var found = new List<Logon>();
            foreach (var address in s.Journal.Where(IsDesktop).GroupBy(j => j.Address))
            {
                Logon last = null;
                foreach (JournalFact j in address.OrderBy(j => j.When))
                    if (last != null && j.When - last.When <= Close) last._facts.Add(j);
                    else found.Add(last = new Logon(j));
            }

            network = new List<JournalFact>();
            ILookup<string, Logon> places = found.ToLookup(l => l.Address);
            foreach (JournalFact j in s.Journal.Where(j => j.Kind == JournalKind.NetworkLogon && !IsDesktop(j)))
                // Пароль для рабочего стола Windows проверяет ещё до сеанса и записывает это как обычный вход по сети.
                if (places[j.Address].FirstOrDefault(l => (l.When - j.When).Duration() <= Close) is Logon same) same._facts.Add(j);
                else network.Add(j);
            return found.OrderBy(l => l.When).ToList();
        }

        /// <summary>В журнале безопасности вход через рабочий стол отличается от остальных только видом 10.</summary>
        private static bool IsDesktop(JournalFact j) => j.Kind == JournalKind.RemoteDesktopLogon || (j.Kind == JournalKind.NetworkLogon && j.Text == "10");
    }
}
