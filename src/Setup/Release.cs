using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using static PcCheck.Model.Lang;

namespace PcCheck.Setup
{
    /// <summary>Выпуск программы на GitHub. Всё, что не похоже на настоящий выпуск, отвергается здесь.</summary>
    internal sealed class Release
    {
        public const string Owner = "unrealkid";
        public const string Home = "https://github.com/" + Owner + "/pc-check";

        /// <summary>Хранилище названо номером, а не именем: освободившееся имя на GitHub может занять кто угодно, а номер не повторяется.</summary>
        public const string LatestAddress = "https://api.github.com/repositories/1509456283/releases/latest";

        private const string DownloadRoot = Home + "/releases/download/";
        private const string HashPrefix = "sha256:";

        /// <summary>Архив программы занимает меньше мегабайта. Больше этого не скачивается ничего.</summary>
        public const int LargestPackage = 30 * 1024 * 1024;

        public static Version Installed => Short(Assembly.GetExecutingAssembly().GetName().Version);

        public Version Version { get; private set; }
        public string Address { get; private set; }
        public long Size { get; private set; }

        /// <summary>SHA-256 архива: его GitHub считает сам при загрузке.</summary>
        public string Hash { get; private set; }

        public string Page => Home + "/releases/tag/v" + Version;
        public bool IsNewer => Version > Installed;

        public static string PackageName(Version version) => "PcCheck-" + version + ".zip";

        public static Release Read(Stream answer)
        {
            Answer read;
            try
            {
                read = (Answer)new DataContractJsonSerializer(typeof(Answer)).ReadObject(answer);
            }
            catch (SerializationException error)
            {
                throw new InvalidDataException(T("GitHub ответил непонятно"), error);
            }
            if (read?.Tag == null || !Version.TryParse(read.Tag.TrimStart('v'), out Version version) || version.Build < 0) throw new InvalidDataException(T("GitHub ответил непонятно"));

            version = Short(version);
            string name = PackageName(version);
            Asset package = read.Assets?.FirstOrDefault(a => a.Name == name);
            if (package == null) throw new InvalidDataException(F($"в выпуске {version} нет файла {name}"));
            if (package.Address != DownloadRoot + read.Tag + "/" + name) throw new InvalidDataException(F($"файл {name} лежит не там, где должен"));
            if (package.Size <= 0 || package.Size > LargestPackage) throw new InvalidDataException(F($"у файла {name} странный размер"));
            if (package.Digest == null || !package.Digest.StartsWith(HashPrefix, StringComparison.Ordinal) || package.Digest.Length != HashPrefix.Length + 64)
                throw new InvalidDataException(F($"GitHub не прислал отпечаток файла {name}, без него обновление не проверить"));
            return new Release { Version = version, Address = package.Address, Size = package.Size, Hash = package.Digest.Substring(HashPrefix.Length).ToLowerInvariant() };
        }

        private static Version Short(Version version) => new Version(version.Major, version.Minor, version.Build);

        [DataContract]
        private sealed class Answer
        {
            [DataMember(Name = "tag_name")] public string Tag { get; set; }
            [DataMember(Name = "assets")] public List<Asset> Assets { get; set; }
        }

        [DataContract]
        private sealed class Asset
        {
            [DataMember(Name = "name")] public string Name { get; set; }
            [DataMember(Name = "browser_download_url")] public string Address { get; set; }
            [DataMember(Name = "size")] public long Size { get; set; }
            [DataMember(Name = "digest")] public string Digest { get; set; }
        }
    }
}
