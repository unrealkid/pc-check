using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PcCheck.Collect
{
    /// <summary>
    /// Реестр всех вошедших пользователей. Программа может работать от имени другого администратора,
    /// поэтому одного HKEY_CURRENT_USER мало.
    /// </summary>
    internal static class Hives
    {
        public static List<string> UserSids() =>
            Registry.Users.GetSubKeyNames().Where(s => IsPerson(s) && !s.EndsWith("_Classes", StringComparison.Ordinal)).ToList();

        /// <summary>Вошедшие пользователи, чьи настройки открыты. О закрытых узнаёт <paramref name="closed"/>.</summary>
        public static List<string> OpenUsers(Action<string> closed)
        {
            var result = new List<string>();
            foreach (string sid in UserSids())
            {
                bool open = true;
                using (OpenUser(sid, "SOFTWARE", _ => open = false))
                    if (open) result.Add(sid);
                    else closed(sid);
            }
            return result;
        }

        public static RegistryKey OpenUser(string sid, string path, Action<string> closed = null) => Open(Registry.Users, sid + "\\" + path, closed);

        public static RegistryKey OpenMachine(string path, bool view32 = false, Action<string> closed = null)
        {
            RegistryView view = view32 ? RegistryView.Registry32 : Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
            using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                return Open(root, path, closed);
        }

        /// <summary>null и когда раздела нет, и когда он закрыт. О закрытом узнаёт <paramref name="closed"/>: это не одно и то же.</summary>
        public static RegistryKey Open(RegistryKey root, string path, Action<string> closed = null)
        {
            try
            {
                return root.OpenSubKey(path, false);
            }
            catch (Exception error) when (error is SecurityException || error is UnauthorizedAccessException)
            {
                closed?.Invoke(path);
                return null;
            }
        }

        public static int Number(RegistryKey key, string name, int missing) =>
            key?.GetValue(name) is int number ? number : missing;

        /// <summary>Текст из чужого раздела: %APPDATA% там относится к его хозяину, а не к тому, кто запустил проверку.</summary>
        public static string Text(RegistryKey key, string name, string home = null)
        {
            if (home == null) return key?.GetValue(name)?.ToString();
            string text = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
            return Expand(text, home);
        }

        public static string Expand(string text, string home) =>
            text == null ? null : Environment.ExpandEnvironmentVariables(home == null ? text : Variable.Replace(text, m => home + Folders[m.Groups[1].Value]));

        private static readonly Dictionary<string, string> Folders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["USERPROFILE"] = "", ["APPDATA"] = @"\AppData\Roaming", ["LOCALAPPDATA"] = @"\AppData\Local", ["TEMP"] = @"\AppData\Local\Temp", ["TMP"] = @"\AppData\Local\Temp",
        };

        private static readonly Regex Variable = new Regex("%(USERPROFILE|APPDATA|LOCALAPPDATA|TEMP|TMP)%", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static List<string> ProfileFolders() => Profiles().Values.ToList();

        /// <summary>Папки профилей всех пользователей по их кодам, в том числе не вошедших.</summary>
        public static Dictionary<string, string> Profiles()
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            using (RegistryKey list = OpenMachine(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
            {
                foreach (string sid in (list?.GetSubKeyNames() ?? new string[0]).Where(IsPerson))
                    using (RegistryKey profile = Open(list, sid))
                        if (profile?.GetValue("ProfileImagePath") is string folder && Directory.Exists(folder)) result[sid] = folder;
            }
            return result;
        }

        private static bool IsPerson(string sid) =>
            sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.StartsWith("S-1-12-1-", StringComparison.Ordinal);
    }
}
