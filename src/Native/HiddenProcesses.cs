using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

namespace PcCheck.Native
{
    /// <summary>
    /// Программа-невидимка вычёркивает себя из списка процессов, который читают диспетчер задач и антивирус.
    /// Но по номеру Windows всё равно открывает её процесс, поэтому номера перебираются подряд.
    /// </summary>
    internal static class HiddenProcesses
    {
        private const int Step = 4, LeastRange = 131072, Reserve = 40000;
        private const int AccessDenied = 5;

        private enum State { None, Alive, Exited, Closed }

        /// <param name="list">Список процессов, которым пользуются все программы.</param>
        /// <param name="closed">Номера, которых нет в списке и которые Windows не дала открыть.</param>
        public static List<int> Find(Func<ICollection<int>> list, out List<int> closed)
        {
            var listed = new HashSet<int>(list());
            int last = Math.Max(LeastRange, listed.Max() + Reserve);
            var found = new List<int>();
            for (int id = Step; id <= last; id += Step)
                if (!listed.Contains(id) && Look(id) is State state && (state == State.Alive || state == State.Closed)) found.Add(id);

            // За время перебора процессы появляются и закрываются. Спрятан только тот, кого нет в списке и после паузы.
            for (int round = 0; round < 2 && found.Count > 0; round++)
            {
                Thread.Sleep(200);
                listed = new HashSet<int>(list());
                found = found.Where(id => !listed.Contains(id) && Look(id) is State state && (state == State.Alive || state == State.Closed)).ToList();
            }
            closed = found.Where(id => Look(id) == State.Closed).ToList();
            return found.Where(id => Look(id) == State.Alive).ToList();
        }

        private static State Look(int id)
        {
            IntPtr process = OpenProcess(0x1000, false, id);
            if (process == IntPtr.Zero) return Marshal.GetLastWin32Error() == AccessDenied ? State.Closed : State.None;
            try
            {
                // Закрытый процесс Windows хранит, пока на него кто-то ссылается. В списке его нет, и это нормально.
                return GetProcessTimes(process, out _, out long exited, out _, out _) && exited == 0 ? State.Alive : State.Exited;
            }
            finally
            {
                CloseHandle(process);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
