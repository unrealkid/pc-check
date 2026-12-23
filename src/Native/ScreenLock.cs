using System;
using System.Runtime.InteropServices;

namespace PcCheck.Native
{
    /// <summary>Заблокирован ли сейчас экран сеанса, в котором работает программа.</summary>
    internal static class ScreenLock
    {
        private const int CurrentSession = -1, SessionInfoEx = 25;

        // WTSINFOEX: уровень, выравнивание до восьми байт, номер сеанса, состояние, затем признак блокировки.
        private const int FlagsOffset = 16, Locked = 0;

        /// <summary>Windows не ответила: считаем, что экран открыт, лишнего о хозяине не придумываем.</summary>
        public static bool IsLocked()
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, CurrentSession, SessionInfoEx, out IntPtr buffer, out int length)) return false;
            try
            {
                return length >= FlagsOffset + sizeof(int) && Marshal.ReadInt32(buffer) == 1 && Marshal.ReadInt32(buffer, FlagsOffset) == Locked;
            }
            finally
            {
                WTSFreeMemory(buffer);
            }
        }

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int what, out IntPtr buffer, out int length);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);
    }
}
