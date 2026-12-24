using System;
using System.Linq;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>Насколько тревожно одно событие из журнала наблюдения и что о нём сказать.</summary>
    internal static class EpisodeChecks
    {
        public static Finding Judge(Episode e)
        {
            string name = Judgement.FileName(e.Subject);
            var finding = new Finding { Level = Level.Warning, FilePath = e.Subject, Advice = T("Если программа вам незнакома, проверьте файл на VirusTotal и запустите автономную проверку Защитника Windows") };
            switch (e.Kind)
            {
                case EpisodeKind.RemoteSession:
                    finding.Title = F($"Кто-то работал на компьютере удалённо: {e.Subject}");
                    finding.Why = string.IsNullOrEmpty(e.Detail) ? T("Был открыт сеанс удалённого рабочего стола Windows") : F($"Был открыт сеанс удалённого рабочего стола Windows, адрес {e.Detail}");
                    finding.Advice = CutOff;
                    // Имя пользователя с доменом похоже на путь, но файла за ним нет.
                    finding.FilePath = null;
                    break;
                case EpisodeKind.RemoteTool:
                    finding.Title = F($"Работала программа удалённого доступа: {T(e.Detail)}");
                    finding.Why = T("Через неё можно видеть экран и управлять мышью");
                    finding.Advice = CutOff;
                    break;
                case EpisodeKind.Incoming:
                    Incoming(e, name, finding);
                    break;
                case EpisodeKind.Load:
                    Load(e, name, finding);
                    break;
                case EpisodeKind.Command:
                    finding.Level = e.Severe ? Level.Danger : Level.Warning;
                    finding.Title = F($"Запускалась подозрительная команда: {name}");
                    finding.Why = e.Severe ? T("Она похожа на то, как вирусы скачивают себя или отключают защиту") : T("Она скрыта от глаз или запускает сценарий из необычного места");
                    finding.With((e.Detail ?? "").Split('\n').Select(c => F($"Команда: {c}")).ToArray());
                    break;
                case EpisodeKind.Miner:
                    Traced(Trait.Miner, name, finding);
                    break;
                case EpisodeKind.Disguise:
                    Traced((Trait)Enum.Parse(typeof(Trait), e.Detail), name, finding);
                    break;
                case EpisodeKind.Pool:
                    Pool(e, name, finding);
                    break;
                case EpisodeKind.Stranger:
                    finding.Title = F($"Программа без подписи из необычного места вышла в интернет: {name}");
                    finding.Why = T("Временные и общие папки: любимое место вирусов, но так работают и некоторые установщики");
                    finding.With(Addresses(e));
                    break;
                case EpisodeKind.Added:
                    Added(AddedItem.Read(e.Detail), finding);
                    break;
                case EpisodeKind.Protection:
                    Protection(e, finding);
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(e), e.Kind, null);
            }
            if (finding.FilePath != null && finding.FilePath.IndexOf('\\') > 0) finding.With(File(e));
            else finding.FilePath = null;
            return finding;
        }

        private static string CutOff => T("Если это не вы и не человек, которому вы разрешили доступ, отключите интернет и смените пароли с другого устройства");

        private static string File(Episode e) => e.Unsigned ? F($"Файл: {e.Subject}, без подписи издателя") : e.Unverified ? F($"Файл: {e.Subject}, подпись проверить не удалось") : F($"Файл: {e.Subject}");

        private static string[] Addresses(Episode e) => (e.Detail ?? "").Split(' ').Where(a => a.Length > 0).Select(a => F($"Адрес: {a}")).ToArray();

        private static void Traced(Trait trait, string name, Finding finding)
        {
            finding.Level = Traits.LevelOf(trait);
            finding.Title = Traits.Title(trait, name);
            finding.Why = Traits.Why(trait);
            finding.Advice = T("Если вы не ставили эту программу, запустите полную проверку антивируса");
        }

        private static void Pool(Episode e, string name, Finding finding)
        {
            if (e.Subject.IndexOf('\\') < 0)
            {
                finding.Title = F($"Компьютер обращался к сайту для майнинга: {e.Subject}");
                finding.Why = T("Этот адрес недавно запрашивала какая-то программа или браузер");
                finding.Advice = T("Если вы не открывали этот сайт сами, на компьютере может быть скрытый майнер");
                return;
            }
            finding.Title = F($"{name} подключена к порту, который любят майнеры");
            finding.Why = T("Порт сам по себе ничего не доказывает, но у программы нет подтверждённой подписи издателя");
            finding.Advice = T("Проверьте файл на VirusTotal");
            finding.With(Addresses(e));
        }

        private static void Incoming(Episode e, string name, Finding finding)
        {
            string[] parts = (e.Detail ?? "").Split(' ');
            int.TryParse(parts[0], out int port);
            string entrance = port == 3389 ? T("удалённый рабочий стол") : Catalog.RemotePorts.TryGetValue(port, out string known) ? known : null;
            bool outside = !e.Home && parts.Skip(1).Any(Judgement.IsPublic);
            finding.Level = entrance == null ? Level.Info : Level.Warning;
            if (entrance == null)
            {
                finding.Title = outside ? F($"К компьютеру подключались из интернета: {name}") : F($"К компьютеру подключались из вашей сети: {name}");
                finding.Why = F($"Другие компьютеры соединялись с программой {name}. Так работают игры и раздачи");
            }
            else
            {
                finding.Title = outside ? F($"К компьютеру подключались из интернета через {entrance}") : F($"К компьютеру подключались из вашей сети через {entrance}");
                finding.Why = T("Через этот вход управляют компьютером или выполняют на нём команды. Даже неудачная попытка выглядит так же");
                finding.Advice = CutOff;
            }
            finding.With(parts.Length > 1 ? F($"Порт: {parts[0]}, адреса: {string.Join(", ", parts.Skip(1))}") : F($"Порт: {parts[0]}"));
        }

        private static void Load(Episode e, string name, Finding finding)
        {
            bool idle = Catalog.IsIdle(name, e.Subject);
            bool doubtful = idle || (e.Unsigned || e.Unverified) && (e.StoppedOnReturn || Judgement.ZoneOf(e.Subject) != Zone.Normal);
            finding.Level = !doubtful ? Level.Info : e.StoppedOnReturn && Judgement.ZoneOf(e.Subject) == Zone.Unusual ? Level.Danger : Level.Warning;
            finding.Title = e.StoppedOnReturn ? F($"{name} нагружала компьютер без вас и затихла, когда вы вернулись") : F($"{name} нагружала компьютер без вас");
            finding.Why = idle ? T("Эта системная программа обычно почти ничего не делает. Долгая нагрузка бывает, когда внутри неё прячется майнер")
                : doubtful ? T("Так ведут себя майнеры, которые прячутся от хозяина.") + " " + (e.Unsigned ? T("У программы нет подписи издателя") : T("Подпись программы проверить не удалось"))
                : e.ByMicrosoft ? T("Windows сама обслуживает компьютер, когда за ним никого нет") : T("Для обновлений, обработки видео и резервных копий это нормально");
            finding.With(F($"Процессор: {Math.Round(e.Cpu)} %, видеокарта: {Math.Round(e.Gpu)} %"));
        }

        private static void Added(AddedItem item, Finding finding)
        {
            string title = StoredText.Shown(item.Title);
            finding.Level = item.Level;
            if (item.Kind == KnownKind.Account)
            {
                finding.Title = item.Admin ? F($"Появилась или изменилась учётная запись администратора: {title}") : F($"Появилась или изменилась учётная запись: {title}");
                finding.Why = T("Через новую или усиленную учётную запись можно вернуться на компьютер, даже если вы сменили свой пароль");
                finding.Advice = T("Если вы никого не добавляли, отключите интернет и удалите лишнего: Параметры, Учётные записи");
                return;
            }
            finding.Title = item.Kind == KnownKind.Service ? F($"Появилась или изменилась служба: {title}") : item.Kind == KnownKind.Task ? F($"Появилось или изменилось задание планировщика: {title}") : F($"Новое в автозагрузке: {title}");
            finding.Why = item.Level == Level.Danger ? T("Так закрепляются вирусы: программа запускается сама, а её файл или команда выглядят опасно")
                : item.Level == Level.Warning ? T("Программа теперь запускается сама, а подтвердить её издателя не удалось")
                : T("Так делают многие программы при установке и обновлении");
            if (item.Level == Level.Danger) finding.Advice = T("Если вы ничего не устанавливали в это время, запустите полную проверку антивируса");
        }

        private static void Protection(Episode e, Finding finding)
        {
            if (e.Subject.Length == 0)
            {
                finding.Level = Level.Danger;
                finding.Title = T("Защита Windows в реальном времени выключилась");
                finding.Why = T("Пока она выключена, вирус может запуститься незаметно");
                finding.Advice = T("Если вы не выключали её сами, включите: Безопасность Windows, Защита от вирусов и угроз");
                return;
            }
            bool risky = ProtectionChecks.IsRiskyExclusion(e.Subject);
            finding.FilePath = null;
            finding.Level = risky ? Level.Danger : Level.Warning;
            finding.Title = F($"Антивирусу запретили проверять: {e.Subject}");
            finding.Why = risky ? T("Майнеры и трояны добавляют такие исключения, чтобы их не нашли") : T("Файлы в этом месте он больше не проверяет");
            finding.Advice = T("Если вы не добавляли это исключение сами, удалите его: Безопасность Windows, Защита от вирусов и угроз, Исключения");
        }
    }
}
