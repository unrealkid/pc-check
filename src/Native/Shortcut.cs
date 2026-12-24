using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace PcCheck.Native
{
    /// <summary>Ярлык Windows.</summary>
    internal static class Shortcut
    {
        private const int Longest = 32768;

        private static IShellLink New() => (IShellLink)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("00021401-0000-0000-C000-000000000046")));

        public static void Create(string path, string target, string description)
        {
            IShellLink link = New();
            try
            {
                link.SetPath(target);
                link.SetWorkingDirectory(Path.GetDirectoryName(target));
                link.SetDescription(description);
                ((IPersistFile)link).Save(path, false);
            }
            finally
            {
                Marshal.FinalReleaseComObject(link);
            }
        }

        /// <summary>
        /// Что записано в ярлыке. Саму цель Windows при этом не ищет: ни на диске, ни в сети, ни с вопросом к человеку.
        /// Пустая цель: ярлык ведёт не к файлу, а, например, к разделу настроек.
        /// </summary>
        public static void Read(string path, out string target, out string arguments)
        {
            const int asWritten = 4;
            IShellLink link = New();
            try
            {
                ((IPersistFile)link).Load(path, 0);
                var text = new StringBuilder(Longest);
                link.GetPath(text, Longest, IntPtr.Zero, asWritten);
                target = text.ToString();
                text.Clear();
                link.GetArguments(text, Longest);
                arguments = text.ToString();
            }
            finally
            {
                Marshal.FinalReleaseComObject(link);
            }
        }

        [ComImport, InterfaceType(ComInterfaceType.InterfaceIsIUnknown), Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLink
        {
            void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder file, int size, IntPtr data, uint flags);
            void GetIDList(out IntPtr list);
            void SetIDList(IntPtr list);
            void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int size);
            void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
            void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder folder, int size);
            void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string folder);
            void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder arguments, int size);
            void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
            void GetHotkey(out short hotkey);
            void SetHotkey(short hotkey);
            void GetShowCmd(out int show);
            void SetShowCmd(int show);
            void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder icon, int size, out int index);
            void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string icon, int index);
            void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
            void Resolve(IntPtr window, uint flags);
            void SetPath([MarshalAs(UnmanagedType.LPWStr)] string file);
        }
    }
}
