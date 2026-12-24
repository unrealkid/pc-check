using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace PcCheck.Native
{
    /// <summary>Прокси, через который выходят в интернет службы Windows. Прокси пользователя на них не действует.</summary>
    internal static class SystemProxy
    {
        /// <summary>null: службы выходят напрямую.</summary>
        public static string Read()
        {
            const int named = 3;
            if (!WinHttpGetDefaultProxyConfiguration(out ProxyInfo info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                return info.Access == named ? Marshal.PtrToStringUni(info.Proxy) : null;
            }
            finally
            {
                GlobalFree(info.Proxy);
                GlobalFree(info.Bypass);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProxyInfo
        {
            public int Access;
            public IntPtr Proxy;
            public IntPtr Bypass;
        }

        [DllImport("winhttp.dll", SetLastError = true)]
        private static extern bool WinHttpGetDefaultProxyConfiguration(out ProxyInfo info);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalFree(IntPtr memory);
    }
}
