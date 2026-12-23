using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using PcCheck.Model;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    /// <summary>Чужой код внутри обычных программ: так вирус работает под видом браузера или Проводника.</summary>
    internal static class MemoryChecks
    {
        private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private const long Suspicious = 512 * 1024;

        private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

        /// <summary>Общая папка программы: у Chrome библиотеки лежат глубже, чем он сам, у Steam выше.</summary>
        private static readonly Regex Home = new Regex(@"^.*?\\(program files( \(x86\))?|appdata\\(local|locallow|roaming)(\\programs)?|programdata)\\(?!programs\\)[^\\]+\\", Options);

        /// <summary>.NET хранит здесь готовые копии своих библиотек и не подписывает их. Писать сюда может только администратор.</summary>
        private static readonly Regex Prepared = new Regex(@"\\windows\\assembly\\nativeimages_", Options);

        private static string Scan => T("Запустите автономную проверку Защитника Windows: она смотрит до загрузки Windows, когда чужой код ещё не работает");

        public static void Inside(Snapshot s, CheckResult r)
        {
            var ordinary = new List<string>();
            foreach (var group in s.Memory.Where(m => m.Program != null).GroupBy(m => m.Program.Path.ToLowerInvariant()))
            {
                FileFacts program = group.First().Program;
                AddReplaced(group, program, r);
                AddLoose(group, program, r);
                // Про неподписанную программу скажет другая проверка, её библиотеки ничего не добавят.
                if (!program.Trusted) continue;
                foreach (FileFacts library in group.SelectMany(m => m.Libraries).Where(f => f.Unsigned || f.Remote).GroupBy(f => f.Path.ToLowerInvariant()).Select(g => g.First()))
                    AddLibrary(program, library, ordinary, r);
                AddMissing(group, program, r);
            }

            if (ordinary.Count > 0)
                r.Findings.Add(new Finding
                {
                    Level = Level.Info,
                    Title = F($"Чужие файлы без подписи внутри программ: {ordinary.Count}"),
                    Why = T("Так работают дополнения: архиватор в меню Проводника, счётчик кадров в игре. Просмотрите список: всё ли вам знакомо"),
                    Advice = T("Незнакомый файл проверьте на VirusTotal"),
                }.With(ordinary.OrderBy(x => x).Take(25).ToArray()).With(ordinary.Count > 25 ? F($"И ещё {ordinary.Count - 25}") : null));

            Judgement.NoteUnverified(r, s.Memory.SelectMany(m => m.Libraries));
            r.Summary = s.GuardedPrograms == 0
                ? F($"Чужого кода не видно. Проверено программ: {s.Memory.Count}")
                : F($"Чужого кода не видно. Проверено программ: {s.Memory.Count}, ещё {s.GuardedPrograms} Windows охраняет сама");
        }

        private static void AddReplaced(IEnumerable<MemoryFact> group, FileFacts program, CheckResult r)
        {
            if (!group.Any(m => m.Replaced)) return;
            bool system = IsWindows(program);
            r.Findings.Add(new Finding
            {
                Level = system ? Level.Danger : Level.Warning,
                Title = F($"Под именем {Judgement.FileName(program.Path)} работает другой код"),
                Why = system
                    ? T("Программа запущена, но её собственного файла в памяти нет. Вирусы запускают обычную программу и подменяют её содержимое")
                    : T("Программа запущена, но её собственного файла в памяти нет. Вирусы запускают обычную программу и подменяют её содержимое. Изредка так устроена защита игр от взлома"),
                Advice = Scan,
                FilePath = program.Path,
            }.With(F($"Файл: {program.Path}"), Judgement.SignatureText(program)));
        }

        /// <summary>Windows не даёт стереть загруженный файл обычным способом. Если его нет, кто-то постарался это обойти.</summary>
        private static void AddMissing(IEnumerable<MemoryFact> group, FileFacts program, CheckResult r)
        {
            List<string> missing = group.SelectMany(m => m.Libraries).Where(f => !f.Exists && !f.Remote && !f.Unreadable).Select(f => f.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            List<string> unknown = missing.Where(p => p.Length < 2 || p[1] != ':').ToList();
            if (unknown.Count > 0) r.Note(F($"Не удалось проверить файлы на диске без буквы: {Words.List(unknown.Select(Judgement.FileName).ToList())}"));
            foreach (string path in missing.Except(unknown))
                r.Findings.Add(new Finding
                {
                    Level = Level.Warning,
                    Title = F($"В программе {Judgement.FileName(program.Path)} работает файл, которого нет на диске: {Judgement.FileName(path)}"),
                    Why = T("Проверить такой файл нельзя. Вирусы стирают себя с диска и остаются в памяти, изредка то же бывает после обновления или когда вынули флешку"),
                    Advice = Scan,
                    FilePath = program.Path,
                }.With(F($"Программа: {program.Path}"), F($"Файл: {path}")));
        }

        private static void AddLoose(IEnumerable<MemoryFact> group, FileFacts program, CheckResult r)
        {
            // Обычным программам код без файла нужен для своих дел, а программам Windows без .NET и сценариев он ни к чему.
            if (!IsWindows(program)) return;
            long size = group.Where(m => m.Compiler == null).Select(m => m.LooseCode).DefaultIfEmpty(0).Max();
            if (size < Suspicious) return;
            r.Findings.Add(new Finding
            {
                Level = Level.Warning,
                Title = F($"Внутри {Judgement.FileName(program.Path)} есть код, которого нет ни в одном файле"),
                Why = T("Так прячется вирус, который не оставляет файла на диске. Антивирусы и программы, меняющие вид Windows, делают то же самое"),
                Advice = Scan,
                FilePath = program.Path,
            }.With(F($"Программа: {program.Path}"), F($"Размер кода без файла: {size / 1024} КБ")));
        }

        private static void AddLibrary(FileFacts program, FileFacts library, List<string> ordinary, CheckResult r)
        {
            if (Prepared.IsMatch(library.Path)) return;
            string name = Judgement.FileName(program.Path);
            Zone zone = Judgement.ZoneOf(library.Path);
            bool own = library.Path.StartsWith(HomeOf(program.Path), StringComparison.OrdinalIgnoreCase);
            bool target = IsWindows(program) || Catalog.Browser.IsMatch(name);

            string why = null;
            if (own && zone == Zone.Unusual) why = T("Программа подписана, а файл рядом с ней нет, и всё это лежит в необычном для программ месте. Вирусы кладут свою библиотеку рядом с чужой честной программой");
            else if (own && library.Signature != Signature.Changed) return;
            else if (!own && library.Remote) why = T("Файл загружен с другого компьютера в сети");
            else if (!own && target && zone != Zone.Normal) why = zone == Zone.Unusual
                ? T("Файл не подписан издателем и лежит в необычном для программ месте. Так крадут пароли, но так же работают и программы, которые меняют вид Windows")
                : T("Файл не подписан издателем и лежит в папке пользователя, куда программа может записаться без разрешения. Так крадут пароли, но так же работают и программы, которые меняют вид Windows");

            if (why == null)
            {
                ordinary.Add(library.Signature == Signature.Changed ? F($"{name}: {library.Path}, изменён после подписи") : name + ": " + library.Path);
                return;
            }
            r.Findings.Add(new Finding
            {
                Level = Level.Warning,
                Title = F($"В программу {name} загружен чужой файл {Judgement.FileName(library.Path)}"),
                Why = why,
                Advice = T("Если вы не ставили такое дополнение, проверьте файл на VirusTotal и запустите автономную проверку Защитника Windows"),
                FilePath = library.Path,
                Identity = library.Remote ? null : new Identity(program.Path + "|" + library.Path) { Files = new[] { library.Path } },
            }.With(F($"Файл: {library.Path}"), F($"Внутри программы: {program.Path}"), Judgement.SignatureText(library)));
        }

        private static string HomeOf(string program)
        {
            Match home = Home.Match(program);
            return home.Success ? home.Value : program.Substring(0, program.Length - Judgement.FileName(program).Length);
        }

        private static bool IsWindows(FileFacts program) => program.ByMicrosoft && program.Path.StartsWith(Windows, StringComparison.OrdinalIgnoreCase);
    }
}
