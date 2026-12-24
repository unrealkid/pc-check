using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using static PcCheck.Model.Lang;

namespace PcCheck.Collect
{
    /// <summary>
    /// Место для списка полной проверки. Читают его все, пишет только администратор: иначе вирус без прав
    /// вписал бы себя в старый список и в следующий раз не выглядел бы новым.
    /// </summary>
    internal static class AdminFolder
    {
        private static readonly SecurityIdentifier Administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier Windows = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier Everyone = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        public static string Default => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), OwnProgram.Id);

        /// <summary>Папку с таким именем мог заранее создать кто угодно, а файл в неё перенести. Поэтому важно, чьи они.</summary>
        public static bool IsTrusted(string place)
        {
            FileAttributes about = File.GetAttributes(place);
            if ((about & FileAttributes.ReparsePoint) != 0) return false;
            FileSystemSecurity rights = (about & FileAttributes.Directory) != 0 ? (FileSystemSecurity)Directory.GetAccessControl(place, AccessControlSections.Owner) : File.GetAccessControl(place, AccessControlSections.Owner);
            IdentityReference owner = rights.GetOwner(typeof(SecurityIdentifier));
            return Administrators.Equals(owner) || Windows.Equals(owner);
        }

        /// <summary>Создаёт папку или убеждается, что она своя. Нужны права администратора.</summary>
        public static void Prepare(string folder)
        {
            try
            {
                DirectorySecurity rights = Rights();
                if (!Directory.Exists(folder)) Directory.CreateDirectory(folder, rights);
                if (!IsTrusted(folder)) throw new IOException(F($"папку {folder} создал кто-то без прав администратора, запись отменена"));
                Directory.SetAccessControl(folder, rights);
            }
            catch (InvalidOperationException error)
            {
                // Так .NET сообщает, что назначить владельцем администраторов Windows не дала.
                throw new IOException(F($"не удалось закрыть папку {folder} от посторонних: {error.Message}"), error);
            }
        }

        internal static DirectorySecurity Rights()
        {
            const InheritanceFlags inside = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var rights = new DirectorySecurity();
            rights.SetOwner(Administrators);
            rights.SetAccessRuleProtection(true, false);
            rights.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, inside, PropagationFlags.None, AccessControlType.Allow));
            rights.AddAccessRule(new FileSystemAccessRule(Windows, FileSystemRights.FullControl, inside, PropagationFlags.None, AccessControlType.Allow));
            rights.AddAccessRule(new FileSystemAccessRule(Everyone, FileSystemRights.ReadAndExecute, inside, PropagationFlags.None, AccessControlType.Allow));
            return rights;
        }
    }
}
