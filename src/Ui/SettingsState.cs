using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using PcCheck.Collect;
using PcCheck.Model;
using PcCheck.Watch;
using static PcCheck.Model.Lang;

namespace PcCheck.Ui
{
    /// <summary>Что показывает и меняет окно настроек.</summary>
    public sealed class SettingsState : Observable
    {
        private readonly Settings _settings;
        private readonly IWatchControl _watch;
        private readonly Action _restart;
        private readonly bool _hasResults;
        private Language _language;
        private string _notice;
        private bool _busy;

        internal SettingsState(Settings settings, IWatchControl watch, bool hasResults, Action restart)
        {
            _settings = settings;
            _watch = watch;
            _hasResults = hasResults;
            _restart = restart;
            _language = Languages.First(l => l.Code == Code);
        }

        public IReadOnlyList<Language> Languages => All;

        public Language Language
        {
            get => _language;
            set
            {
                if (value == null) return;
                _language = value;
                Changed();
            }
        }

        public bool IsLanguageChanged => _language.Code != Code;
        public bool IsIdle => !_busy;
        public string ApplyText => _busy ? T("Открываю заново") : T("Открыть заново");
        public string RestartHint => Glue(T("Чтобы сменить язык, программа откроется заново.") + (_hasResults ? " " + T("Результаты этой проверки закроются: если они нужны, сначала сохраните отчёт.") : ""));

        public bool ChecksUpdates => _settings.ChecksUpdates;
        public string UpdatesHint => Glue(T("Программа спросит у GitHub номер последней версии. Сведения о компьютере она не передаёт"));
        public string VersionText => F($"Версия {Version}");
        public static string Version => Assembly.GetExecutingAssembly().GetName().Version.ToString(3);

        public string Notice { get => _notice; private set { _notice = Glue(value); Changed(); } }
        public bool HasNotice => _notice != null;

        public void SetUpdates(bool on)
        {
            try
            {
                _settings.ChecksUpdates = on;
                Notice = null;
            }
            catch (Exception error) when (error is IOException || error is UnauthorizedAccessException)
            {
                Notice = F($"Не удалось сохранить настройку: {error.Message}");
            }
        }

        /// <summary>true: новое окно уже открывается, это можно закрывать.</summary>
        public async Task<bool> Apply()
        {
            _busy = true;
            Notice = null;
            try
            {
                string code = _language.Code;
                await Task.Run(() =>
                {
                    _settings.Language = code;
                    // Значок у часов живёт отдельно и говорил бы на прежнем языке до перезагрузки.
                    if (_watch.IsRunning && _watch.Obstacle == null)
                    {
                        _watch.Stop();
                        _watch.Start();
                    }
                    _restart();
                });
                return true;
            }
            catch (Exception error) when (WatchControl.IsExpected(error))
            {
                _busy = false;
                Notice = F($"Не удалось сменить язык: {error.Message}");
                return false;
            }
        }
    }
}
