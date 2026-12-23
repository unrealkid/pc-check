using System.Text.RegularExpressions;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>Чем программа выдаёт себя с первого взгляда: именем, местом и подписью.</summary>
    public enum Trait { None, Miner, MinerInside, Trojan, DoubleExtension, FakeSystem, HiddenFile }

    /// <summary>
    /// Одни и те же приметы для значка у часов и для истории. Просто неизвестная или неподписанная программа приметой
    /// не считается: иначе уведомление приходило бы на каждую самоделку и каждый установщик.
    /// </summary>
    internal static class Traits
    {
        private static readonly Regex DoubleExtension = new Regex(@"\.(jpe?g|png|pdf|docx?|xlsx?|txt|mp4|mp3|zip|rar)\s*\.(exe|scr|com|pif|bat|cmd)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly Regex WindowsFolder = new Regex(@"^[a-z]:\\(windows|windows\.old|\$windows\.~\w+)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <param name="file">null: подпись не проверяли, судить приходится по имени и месту.</param>
        public static Trait Of(string path, FileFacts file)
        {
            string name = Judgement.FileName(path);
            if (Catalog.MinerName.IsMatch(name) || Catalog.MinerName.IsMatch(file?.OriginalName ?? "")) return Trait.Miner;
            if (file != null && file.Trusted) return Trait.None;
            if (Catalog.TrojanName.IsMatch(name)) return Trait.Trojan;
            if (DoubleExtension.IsMatch(name)) return Trait.DoubleExtension;
            if (Catalog.SystemNames.Contains(name) && path.IndexOf('\\') > 0 && !WindowsFolder.IsMatch(path)) return Trait.FakeSystem;
            if (file != null && file.Unsigned && file.HiddenFile && Judgement.ZoneOf(path) != Zone.Normal) return Trait.HiddenFile;
            return file?.MinerInside == true ? Trait.MinerInside : Trait.None;
        }

        /// <summary>Слова внутри файла доказывают меньше, чем имя: они есть и у честных программ для майнинга, и у тех, что ищут майнеры.</summary>
        public static Level LevelOf(Trait trait) => trait == Trait.None ? Level.Ok : trait == Trait.MinerInside ? Level.Warning : Level.Danger;

        public static string Title(Trait trait, string name)
        {
            switch (trait)
            {
                case Trait.Miner: return F($"Работал майнер: {name}");
                case Trait.MinerInside: return F($"Похоже на переименованный майнер: {name}");
                case Trait.Trojan: return F($"Запускался троян: {name}");
                case Trait.FakeSystem: return F($"Программа выдаёт себя за часть Windows: {name}");
                default: return F($"Запускалась подозрительная программа: {name}");
            }
        }

        public static string Why(Trait trait)
        {
            switch (trait)
            {
                case Trait.Miner: return T("Название или команда совпадают с известными программами для добычи криптовалюты");
                case Trait.MinerInside: return T("Подписи издателя нет, а внутри файла есть слова, по которым узнают майнеры: адреса пулов и способы добычи");
                case Trait.Trojan: return T("Имя совпадает с известным трояном");
                case Trait.DoubleExtension: return T("Программа прикидывается документом или картинкой: у файла два расширения");
                case Trait.FakeSystem: return T("Настоящий файл с таким именем лежит в папке Windows, а этот запущен из другого места");
                default: return T("Файл скрыт от глаз, не подписан и лежит там, куда программа может записаться без разрешения");
            }
        }
    }
}
