using System;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using PcCheck.Collect;
using PcCheck.Setup;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    /// <summary>Что известно о новой версии. Одно состояние на главное окно и настройки.</summary>
    public sealed class UpdateState : Observable
    {
        private readonly IReleases _releases;
        private readonly Action<string> _start;
        private Release _found;
        private string _problem;
        private bool _asked, _busy;

        /// <param name="start">Открывает окно обновления с такими параметрами. В тестах подменяется.</param>
        internal UpdateState(IReleases releases = null, Action<string> start = null)
        {
            _releases = releases;
            _start = start ?? OpenUpdate;
        }

        public bool IsFound => _found != null && _found.IsNewer;
        public bool IsIdle => !_busy;
        public string FoundText => IsFound ? F($"Вышла версия {_found.Version}") : null;
        public string Page => _found?.Page;

        /// <summary>Пусто, пока никто не спрашивал.</summary>
        public string Status => Glue(_busy ? T("Спрашиваю у GitHub") : _problem ?? (IsFound ? FoundText : _asked ? T("Последняя версия уже стоит") : null));
        public bool HasStatus => Status != null;

        public async Task Look()
        {
            if (_busy) return;
            _busy = true;
            _problem = null;
            Changed();
            Releases own = _releases == null ? new Releases() : null;
            try
            {
                _found = await (_releases ?? own).LatestAsync(CancellationToken.None);
                _asked = true;
            }
            catch (Exception error) when (error is IOException || error is InvalidDataException || error is TimeoutException || error is HttpRequestException)
            {
                _problem = F($"Узнать о новой версии не удалось: {error.Message}");
            }
            finally
            {
                own?.Dispose();
                _busy = false;
                Changed();
            }
        }

        /// <summary>null: окно обновления открывается, программу можно закрывать. Иначе почему не вышло.</summary>
        public string Start()
        {
            try
            {
                _start(OwnProgram.UpdateArgument + " " + OwnProgram.LanguageArgument + " " + Code);
                return null;
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                return F($"Обновление не началось: {error.Message}");
            }
        }

        private static void OpenUpdate(string arguments)
        {
            bool administrator = !Scanner.IsElevated && Updater.NeedsAdministrator(OwnProgram.Path);
            var start = new ProcessStartInfo(OwnProgram.Path, arguments) { UseShellExecute = administrator };
            if (administrator) start.Verb = "runas";
            Process.Start(start)?.Dispose();
        }
    }
}
