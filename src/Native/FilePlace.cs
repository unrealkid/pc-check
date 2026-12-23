using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static PcCheck.Model.Lang;

namespace PcCheck.Native
{
    /// <summary>Где открытый файл лежит на самом деле, какие бы ссылки ни стояли по дороге.</summary>
    internal static class FilePlace
    {
        /// <summary>Открывает саму папку, даже если на её месте ссылка. Пока она открыта, её нельзя удалить, переименовать или заменить.</summary>
        public static SafeFileHandle OpenFolder(string path)
        {
            const int listFolder = 1, openExisting = 3, folderItselfNotItsTarget = 0x02200000;
            SafeFileHandle handle = CreateFile(path, listFolder, FileShare.ReadWrite, IntPtr.Zero, openExisting, folderItselfNotItsTarget, IntPtr.Zero);
            if (handle.IsInvalid) throw Trouble(path);
            return handle;
        }

        public static string Of(SafeFileHandle handle)
        {
            var text = new StringBuilder(32768);
            int length = GetFinalPathNameByHandle(handle, text, text.Capacity, 0);
            if (length == 0 || length >= text.Capacity) throw Trouble(T("Windows не назвала место файла"));
            return text.ToString();
        }

        private static IOException Trouble(string what)
        {
            var error = new Win32Exception(Marshal.GetLastWin32Error());
            return new IOException(what + ": " + error.Message, error);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateFileW", SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, int access, FileShare share, IntPtr security, int mode, int flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
        private static extern int GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, int size, int flags);
    }
}
