using System;
using System.IO;
using System.Linq;
using System.Text;
using PcCheck.Model;
using PcCheck.Native;

namespace PcCheck.Collect
{
    /// <summary>
    /// Узнаёт майнер, которому сменили имя и описание: внутри остаются протокол пула и названия способов добычи.
    /// Файл только читается, а смотреть стоит лишь программы без подписи издателя.
    /// </summary>
    internal static class MinerWords
    {
        private const int Enough = 3, Block = 1 << 20;
        private const long Longest = 64L << 20;

        /// <summary>Разговор с пулом. Без него майнер не работает, поэтому хотя бы одно такое слово обязательно.</summary>
        private static readonly byte[][] Pool = Words("stratum+tcp", "stratum+ssl", "stratum2+tcp", "mining.subscribe", "mining.submit", "mining.authorize");

        private static readonly byte[][] Method = Words("donate-level", "randomx", "cryptonight", "kawpow", "ethash", "autolykos", "ghostrider", "cuckaroo", "hashrate", "rig-id", "nicehash", "xmrig");

        private static readonly int Overlap = Pool.Concat(Method).Max(w => w.Length) - 1;

        /// <summary>Подписанной программе верим по подписи.</summary>
        public static void Look(FileFacts file)
        {
            if (file == null || file.MinerInside != null || !file.Unsigned || file.Remote) return;
            try
            {
                file.MinerInside = AreIn(file.Path, out bool whole);
                file.SearchedPartly = !whole && file.MinerInside == false;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                // Файл закрыли или стёрли, пока его читали. Он остаётся непросмотренным, а о таких файлах говорит проверка подписи.
            }
        }

        public static bool AreIn(string path) => AreIn(path, out _);

        /// <param name="whole">Файл просмотрен до конца. Майнеры раздувают себя пустотой, чтобы большой файл не проверяли, поэтому начало смотрим всегда.</param>
        private static bool AreIn(string path, out bool whole)
        {
            using (var file = new FileStream(PathForm.Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, Block, FileOptions.SequentialScan))
            {
                whole = file.Length <= Longest;
                return AreIn(file);
            }
        }

        internal static bool AreIn(Stream file)
        {
            var pool = new bool[Pool.Length];
            var method = new bool[Method.Length];
            var buffer = new byte[Overlap + Block];
            int kept = 0;
            long seen = 0;
            for (int read = file.Read(buffer, 0, Block); read > 0 && seen < Longest; read = file.Read(buffer, kept, Block))
            {
                seen += read;
                int length = kept + read;
                Mark(buffer, length, Pool, pool);
                Mark(buffer, length, Method, method);
                if (pool.Any(f => f) && pool.Count(f => f) + method.Count(f => f) >= Enough) return true;
                kept = Math.Min(Overlap, length);
                Buffer.BlockCopy(buffer, length - kept, buffer, 0, kept);
            }
            return false;
        }

        private static void Mark(byte[] buffer, int length, byte[][] words, bool[] found)
        {
            for (int i = 0; i < words.Length; i++)
                if (!found[i]) found[i] = Contains(buffer, length, words[i]);
        }

        private static bool Contains(byte[] buffer, int length, byte[] word)
        {
            for (int at = Array.IndexOf(buffer, word[0], 0, length); at >= 0 && at <= length - word.Length; at = Array.IndexOf(buffer, word[0], at + 1, length - at - 1))
            {
                int same = 1;
                while (same < word.Length && buffer[at + same] == word[same]) same++;
                if (same == word.Length) return true;
            }
            return false;
        }

        private static byte[][] Words(params string[] words) => words.Select(Encoding.ASCII.GetBytes).ToArray();
    }
}
