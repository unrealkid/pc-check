using System;
using System.IO;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>
    /// Одно обращение к пути вида \\адрес\папка уже шлёт запрос чужому серверу, а такие пути вирусы и оставляют
    /// в автозапуске. Поэтому сетевые файлы программа узнаёт по виду и не трогает.
    /// </summary>
    public static class LocalFiles
    {
        public static bool Exists(string path) => !IsRemote(path) && File.Exists(PathForm.Long(path));

        public static bool IsRemote(string path)
        {
            string text = (path ?? "").Trim().Trim('"').Replace('/', '\\');
            if (text.StartsWith(@"\\", StringComparison.Ordinal))
            {
                bool device = text.StartsWith(@"\\?\", StringComparison.Ordinal) || text.StartsWith(@"\\.\", StringComparison.Ordinal);
                return !device || text.Substring(4).StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase);
            }
            bool drive = text.Length > 1 && text[1] == ':' && (text[0] | 0x20) >= 'a' && (text[0] | 0x20) <= 'z';
            return drive && new DriveInfo(text.Substring(0, 1)).DriveType == DriveType.Network;
        }
    }
}
