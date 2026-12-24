using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using PcCheck.Checks;
using PcCheck.Collect;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Watch
{
    /// <summary>
    /// Решает, о чём из замеченного сказать хозяину и когда. Об одном и том же раз в день. Чужой вход, новая учётная запись,
    /// выключенная защита и всё опасное идут сразу, остальное ждёт паузы и приходит одним сообщением.
    /// </summary>
    internal sealed class WatchNews
    {
        private const int Longest = 250;
        private static readonly TimeSpan Quiet = TimeSpan.FromMinutes(2);

        /// <summary>О чём можно молчать, если файл отмечен «Я это знаю». Чужой вход, команды и выключенная защита сюда не входят.</summary>
        private static readonly HashSet<EpisodeKind> OfFile = new HashSet<EpisodeKind> { EpisodeKind.Load, EpisodeKind.Miner, EpisodeKind.Disguise, EpisodeKind.Pool, EpisodeKind.Stranger, EpisodeKind.Added };

        private static readonly HashSet<EpisodeKind> AtOnce = new HashSet<EpisodeKind> { EpisodeKind.RemoteSession, EpisodeKind.RemoteTool, EpisodeKind.Incoming, EpisodeKind.Protection };

        private readonly Func<string, bool> _isKnown;
        private readonly HashSet<string> _told = new HashSet<string>();
        private readonly List<Finding> _waiting = new List<Finding>();
        private DateTime _spoke;

        public WatchNews(string folder) : this(path => IsKnown(folder, path))
        {
        }

        /// <param name="isKnown">Отметил ли хозяин этот файл как знакомый.</param>
        internal WatchNews(Func<string, bool> isKnown) => _isKnown = isKnown;

        /// <summary>Готовая фраза, если сказать нужно сейчас, иначе null.</summary>
        public string Add(Episode episode, DateTime now)
        {
            Finding finding = WatchChecks.Judge(episode);
            if (finding.Level < Level.Warning) return null;
            bool danger = finding.Level == Level.Danger;
            if (!danger && OfFile.Contains(episode.Kind) && finding.FilePath != null && _isKnown(finding.FilePath)) return null;

            // Выключиться второй раз защита может, только если между этим её включали: молчать об этом нельзя.
            bool repeats = episode.Kind == EpisodeKind.Protection && danger;
            // Имя у вируса может быть таким же, как у безобидной программы, о которой уже сказали. Различают их папка и команда.
            string about = danger ? episode.Subject + "|" + (episode.Detail ?? "").Split('\n').Last() : "";
            if (!_told.Add(now.ToString("yyyyMMdd") + finding.Level + finding.Title + "|" + about) && !repeats) return null;

            if (danger || AtOnce.Contains(episode.Kind) || IsAccount(episode)) return Say(finding, now);
            _waiting.Add(finding);
            return Due(now);
        }

        /// <summary>Что накопилось, пока сообщения не шли подряд. null: говорить нечего или рано.</summary>
        public string Due(DateTime now)
        {
            // Часы могли перевести назад.
            if (_waiting.Count == 0 || now - _spoke < Quiet && now >= _spoke) return null;
            List<Finding> all = _waiting.ToList();
            _waiting.Clear();
            if (all.Count == 1) return Say(all[0], now);
            _spoke = now;
            return Judgement.Short(T("Странное за сегодня") + ": " + string.Join(". ", all.Select(f => f.Title)), Longest);
        }

        private string Say(Finding finding, DateTime now)
        {
            _spoke = now;
            return Judgement.Short(finding.Title + ". " + finding.Why, Longest);
        }

        private static bool IsAccount(Episode episode) => episode.Kind == EpisodeKind.Added && AddedItem.Read(episode.Detail).Kind == KnownKind.Account;

        private static bool IsKnown(string folder, string path)
        {
            var known = new KnownStore(folder, AdminFolder.Default);
            try
            {
                known.Load(false);
            }
            catch (Exception error) when (error is InvalidDataException || error is IOException || error is UnauthorizedAccessException)
            {
                // Испорченный список не повод молчать. То, что прочиталось, уже загружено, а о поломке скажет проверка.
            }
            return known.KnowsFile(path);
        }
    }
}
