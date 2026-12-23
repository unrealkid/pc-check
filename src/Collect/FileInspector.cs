using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using PcCheck.Model;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>Сведения о файлах с общим кэшем: один файл проверяется один раз за осмотр.</summary>
    public sealed class FileInspector
    {
        private const int Most = 10000;

        private readonly ConcurrentDictionary<string, Entry> _cache = new ConcurrentDictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        private readonly bool _lasting;

        /// <param name="lasting">Работает часами. Файл проверяется заново, как только изменился, иначе подмену не заметить.</param>
        public FileInspector(bool lasting = false) => _lasting = lasting;

        public FileFacts Get(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            string full = Resolve(PathForm.Plain(path)), stamp = _lasting ? Stamp(full) : "";
            if (_lasting && _cache.Count > Most) _cache.Clear();
            // Файл, который не дался, каждый раз спрашиваем снова: он мог появиться или открыться.
            return _cache.AddOrUpdate(full, p => new Entry(stamp, () => Inspect(p)), (p, old) => stamp != null && old.Stamp == stamp ? old : new Entry(stamp, () => Inspect(p))).Facts;
        }

        /// <summary>null: файл не дался. Из-за одного странного пути вроде a.txt:b.exe наблюдение не должно останавливаться.</summary>
        internal static string Stamp(string path)
        {
            try
            {
                if (LocalFiles.IsRemote(path)) return "";
                var file = new FileInfo(path);
                return file.Exists ? file.Length + "|" + file.LastWriteTimeUtc.Ticks + "|" + file.CreationTimeUtc.Ticks : null;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException || error is SecurityException || error is NotSupportedException || error is ArgumentException)
            {
                return null;
            }
        }

        /// <summary>Подписи проверяются параллельно, но не на всех ядрах, чтобы компьютер не подвисал.</summary>
        public void Warm(IEnumerable<string> paths)
        {
            var options = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Math.Min(6, Environment.ProcessorCount / 2)) };
            Parallel.ForEach(paths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase), options, p => Get(p));
        }

        private static string Resolve(string path)
        {
            if (path.IndexOf('\\') >= 0 || path.IndexOf('/') >= 0) return !LocalFiles.Exists(path) && LocalFiles.Exists(path + ".exe") ? path + ".exe" : path;
            var folders = new List<string>
            {
                Environment.SystemDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0"),
                Path.Combine(Environment.SystemDirectory, "drivers"),
            };
            folders.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';').Where(f => f.Trim().Length > 0));
            foreach (string folder in folders)
            {
                string candidate = folder.Trim().Trim('"').TrimEnd('\\') + "\\" + path;
                if (LocalFiles.Exists(candidate)) return candidate;
                if (LocalFiles.Exists(candidate + ".exe")) return candidate + ".exe";
            }
            return path;
        }

        private FileFacts Inspect(string path)
        {
            var facts = new FileFacts { Path = path, Remote = LocalFiles.IsRemote(path) };
            if (facts.Remote) return facts;
            try
            {
                // FileInfo.Exists на закрытый файл отвечает «нет», поэтому сначала спрашиваем атрибуты: они различают эти случаи.
                File.GetAttributes(path);
                var info = new FileInfo(path);
                facts.Exists = info.Exists;
                if (!info.Exists) return facts;
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0 && StorePackages.AliasTarget(path) is string target)
                {
                    path = facts.Path = target;
                    info = new FileInfo(path);
                    facts.Exists = info.Exists;
                    if (!info.Exists) return facts;
                }
                facts.HiddenFile = (info.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                facts.Created = info.CreationTime;
                FileVersionInfo version = FileVersionInfo.GetVersionInfo(path);
                facts.Description = Clean(version.FileDescription) ?? Clean(version.ProductName);
                facts.OriginalName = Clean(version.OriginalFilename);
                facts.Signature = Signatures.Verify(path, out string signer);
                facts.Signer = signer;
                if (facts.Signature == Signature.NotSigned) TrustPackage(facts);
            }
            catch (UnauthorizedAccessException)
            {
                facts.Unreadable = true;
            }
            catch (Exception error) when (error is IOException || error is ArgumentException || error is NotSupportedException)
            {
                facts.Signature = Signature.Unknown;
            }
            return facts;
        }

        private void TrustPackage(FileFacts facts)
        {
            string root = StorePackages.RootOf(facts.Path);
            if (root == null || facts.Path.EndsWith(StorePackages.SignatureFile, StringComparison.OrdinalIgnoreCase)) return;
            FileFacts package = Get(Path.Combine(root, StorePackages.SignatureFile));
            if (!package.Trusted) return;
            facts.Signature = Signature.Valid;
            facts.Signer = package.Signer;
            facts.Packaged = true;
        }

        private sealed class Entry
        {
            private readonly Lazy<FileFacts> _facts;

            public Entry(string stamp, Func<FileFacts> inspect)
            {
                Stamp = stamp;
                _facts = new Lazy<FileFacts>(inspect, LazyThreadSafetyMode.ExecutionAndPublication);
            }

            public string Stamp { get; }
            public FileFacts Facts => _facts.Value;
        }

        private static string Clean(string text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();
    }
}
