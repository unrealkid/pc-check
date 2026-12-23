using System;
using System.Management;
using System.Runtime.InteropServices;

namespace PcCheck.Native
{
    /// <summary>
    /// Автономная проверка Защитника: компьютер перезагружается и проверяется до запуска Windows, когда вирус ещё не работает.
    /// Программа только просит Защитника об этом, проверяет и лечит он сам.
    /// </summary>
    internal static class OfflineScan
    {
        /// <summary>Нужны права администратора. Ноль: Защитник согласился и сейчас перезагрузит компьютер. Иначе код отказа.</summary>
        public static int Start()
        {
            try
            {
                using (ManagementClass scan = Open())
                using (ManagementBaseObject answer = scan.InvokeMethod("Start", null, null))
                    return Code(answer?["ReturnValue"]);
            }
            catch (ManagementException error)
            {
                return (int)error.ErrorCode;
            }
            catch (COMException error)
            {
                return error.ErrorCode;
            }
            catch (UnauthorizedAccessException error)
            {
                return error.HResult;
            }
        }

        /// <summary>Пустой ответ не согласие: иначе программа пообещала бы перезагрузку, которой не будет.</summary>
        internal static int Code(object answer)
        {
            const int unexpected = unchecked((int)0x8000FFFF);
            return answer == null ? unexpected : unchecked((int)Convert.ToUInt32(answer));
        }

        internal static ManagementClass Open() => new ManagementClass(@"root\Microsoft\Windows\Defender", "MSFT_MpWDOScan", null);
    }
}
