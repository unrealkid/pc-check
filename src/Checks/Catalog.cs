using System.Collections.Generic;
using System.Text.RegularExpressions;
using static PcCheck.Model.Lang;

namespace PcCheck.Checks
{
    public sealed class KnownTool
    {
        public KnownTool(string name, string pattern, bool oftenAbused = false, string note = null, string title = null)
        {
            Name = name;
            Title = title ?? name;
            Pattern = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            OftenAbused = oftenAbused;
            Note = note;
        }

        /// <summary>У программ удалённого доступа одинаково на любом языке: записывается в журнал наблюдения.</summary>
        public string Name { get; }

        /// <summary>Название для показа. Торговые названия везде одинаковые.</summary>
        public string Title { get; }

        public Regex Pattern { get; }

        /// <summary>Эту программу мошенники регулярно ставят скрытно, без ведома хозяина.</summary>
        public bool OftenAbused { get; }

        public string Note { get; }
    }

    /// <summary>Известные программы и адреса. Список пополняется здесь, правила его только читают.</summary>
    public static class Catalog
    {
        public static readonly KnownTool[] RemoteTools =
        {
            new KnownTool("AnyDesk", @"^anydesk"),
            new KnownTool("TeamViewer", @"^(teamviewer|tv_w32|tv_x64)"),
            new KnownTool("RustDesk", @"^rustdesk"),
            new KnownTool("Удалённый рабочий стол Chrome", @"^(remoting_host|remoting_desktop|chrome remote desktop host)", title: T("Удалённый рабочий стол Chrome")),
            new KnownTool("Быстрая помощь Windows", @"^(quickassist|quick assist$)", title: T("Быстрая помощь Windows")),
            new KnownTool("Удалённый помощник Windows", @"^msra(\.exe)?$", title: T("Удалённый помощник Windows")),
            new KnownTool("Parsec", @"^(parsec|pservice\.exe)"),
            new KnownTool("Splashtop", @"^(splashtop|srserver|sragent|srmanager|strwinclt)", true),
            new KnownTool("RMS, Remote Utilities", @"^(rutserv|rfusclient|remote utilities|remote manipulator|rms (host|агент|хост))", true),
            new KnownTool("LiteManager", @"^(litemanager|romserver|romfusclient|romviewer)", true),
            new KnownTool("Ammyy Admin", @"^(ammyy|aa_v\d)", true),
            new KnownTool("Radmin", @"^(rserver3|radmin server|radmin viewer|radmin\.exe)", true),
            new KnownTool("NetSupport", @"^(client32\.exe|netsupport|pcictlui)", true),
            new KnownTool("ScreenConnect", @"^(screenconnect|connectwise ?control)", true),
            new KnownTool("MeshCentral", @"^mesh ?agent", true),
            new KnownTool("Atera", @"^(ateraagent|atera agent)", true),
            new KnownTool("SimpleHelp", @"^(simplehelp|simpleservice\.exe|remote access(winlauncher|service))", true),
            new KnownTool("Action1", @"^action1", true),
            new KnownTool("Tactical RMM", @"^(tacticalrmm|tactical rmm)", true),
            new KnownTool("PDQ Connect", @"^pdq-?connect", true),
            new KnownTool("Level RMM", @"^level(-windows)?(-amd64)?\.exe$", true),
            new KnownTool("FleetDeck", @"^fleetdeck", true),
            new KnownTool("Supremo", @"^supremo", true),
            new KnownTool("AeroAdmin", @"^aeroadmin", true),
            new KnownTool("DWService", @"^(dwagent|dwagsvc|dwservice)", true),
            new KnownTool("UltraVNC", @"^(ultravnc|winvnc(?!4))", true),
            new KnownTool("TightVNC", @"^(tightvnc|tvnserver)", true),
            new KnownTool("RealVNC", @"^(vncserver|realvnc|winvnc4|vnc server)"),
            new KnownTool("TigerVNC", @"^(tigervnc|winvnc4)"),
            new KnownTool("Zoho Assist", @"^(zohours|zoho assist|za_connect)", true),
            new KnownTool("LogMeIn, GoTo", @"^(logmein(?!.?hamachi)|lmiguardian|gotoassist|g2a|goto resolve|gotoresolve)", true),
            new KnownTool("ISL Light", @"^(isllight|isl light|islalwayson)", true),
            new KnownTool("Getscreen.me", @"^getscreen"),
            new KnownTool("Ассистент", @"^(assistant_service|ассистент$|ассистент \d)"),
            new KnownTool("RuDesktop", @"^rudesktop"),
            new KnownTool("HopToDesk", @"^hoptodesk"),
            new KnownTool("NoMachine", @"^(nomachine|nxserver|nxservice)"),
            new KnownTool("Sunshine", @"^sunshine(svc)?(\.exe)?$"),
            new KnownTool("Bomgar, BeyondTrust", @"^(bomgar|beyondtrust remote)", true),
            new KnownTool("PsExec", @"^psexesvc", true, T("Служба PsExec появляется, когда на компьютере удалённо выполняли команды.")),
        };

        /// <summary>Законные программы, которые умеют двигать мышь и печатать. Их легко принять за чужое управление.</summary>
        public static readonly KnownTool[] InputTools =
        {
            new KnownTool("Claude", @"^claude(\.exe)?$", false, T("Помощник с ИИ. Если ему разрешено управление компьютером, он сам двигает мышь и открывает окна.")),
            new KnownTool("Codex", @"^codex", false, T("Помощник с ИИ. Может сам запускать программы и команды, а с разрешения и управлять окнами.")),
            new KnownTool("ChatGPT", @"^chatgpt(\.exe)?$", false, T("Помощник с ИИ. Режим агента может сам работать в окнах и браузере.")),
            new KnownTool("AutoHotkey", @"^autohotkey", false, T("Выполняет сценарии, которые нажимают клавиши и двигают мышь.")),
            new KnownTool("AutoIt", @"^autoit3", false, T("Выполняет сценарии, которые нажимают клавиши и двигают мышь.")),
            new KnownTool("Power Automate", @"^pad\.(robot|console\.host)", false, T("Выполняет записанные действия с мышью и окнами.")),
            new KnownTool("UiPath", @"^uirobot", false, T("Выполняет записанные действия с мышью и окнами.")),
            new KnownTool(T("Запись макросов"), @"^(tinytask|macrorecorder|jitbit|pulover|opautoclicker|autoclicker)", false, T("Повторяет записанные движения мыши.")),
            new KnownTool(T("Мышь без границ"), @"^(mousewithoutborders|powertoys\.mousewithoutborders)", false, T("Одна мышь на несколько компьютеров: курсором можно управлять с соседнего.")),
            new KnownTool("Synergy, Barrier, Deskflow", @"^(synergy|barriers?|barrierc|input-?leap|deskflow)", false, T("Одна мышь на несколько компьютеров: курсором можно управлять с соседнего.")),
        };

        /// <summary>Порты, через которые заходят на чужой компьютер. Порт 3389 проверяется отдельно: у удалённого рабочего стола есть своя настройка.</summary>
        public static readonly Dictionary<int, string> RemotePorts = new Dictionary<int, string>
        {
            [22] = "SSH", [23] = "Telnet", [4899] = "Radmin", [5800] = "VNC", [5900] = "VNC", [5901] = "VNC", [5985] = "WinRM", [5986] = "WinRM",
        };

        public static readonly Regex MinerName = new Regex(
            @"^(xmrig|xmr-stak|minerd|cpuminer|nbminer|t-rex(\.exe)?$|lolminer|phoenixminer|gminer|teamredminer|ethminer|ethdcrminer|nanominer|srbminer|wildrig|cgminer|bfgminer|ccminer|bzminer|onezerominer|nheqminer|excavator\.exe|nicehash|kryptex|minergate|unmineable|honeyminer|cudominer|cudo miner|betterhash|winminer)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static readonly Regex MinerCommand = new Regex(
            @"(stratum\d?\+(tcp|ssl|tls)://|stratum2?://|--donate-level|--cinit-|--randomx|--algo[= ]+(rx/|randomx|kawpow|ethash|etchash|autolykos|cryptonight|cn/|ghostrider)|-a\s+(rx/0|kawpow|ethash|etchash|randomx)\b|--coin[= ]+(monero|xmr|rvn|etc)\b|--nicehash\b|\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static readonly Regex MiningPool = new Regex(
            @"(^|\.)(nanopool\.org|minexmr\.com|supportxmr\.com|hashvault\.pro|moneroocean\.stream|2miners\.com|herominers\.com|unmineable\.com|c3pool\.(com|org)|xmrpool\.(eu|net)|monerohash\.com|minergate\.com|f2pool\.com|ethermine\.org|flypool\.org|woolypooly\.com|p2pool\.io|dwarfpool\.com|viabtc\.(com|net|io)|antpool\.com|poolin\.com|kryptex\.network|nicehash\.com|flexpool\.io|hiveon\.(com|net)|zergpool\.com|zpool\.ca|prohashing\.com|gulf\.moneroocean\.stream|rplant\.xyz|xmrig\.com)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static readonly HashSet<int> MiningPorts = new HashSet<int>
        {
            3333, 3334, 4444, 5555, 5730, 6666, 7777, 9999, 10128, 10343, 13333, 13531, 14433, 14444, 20128, 33333, 45560, 45700,
        };

        /// <summary>
        /// Редкие слова узнаются по началу имени. Обычными словами называют и игры, и честные программы,
        /// поэтому такое имя должно совпасть целиком: warzone2100.exe и quasar-app.exe трояну не принадлежат.
        /// </summary>
        public static readonly Regex TrojanName = new Regex(
            @"^((remcos|asyncrat|dcrat(?!e)|njrat|xworm|venomrat|darkcomet|nanocore|orcusrat|limerat|lokibot|raccoonstealer|gh0st|poisonivy|cobaltstrike|meterpreter|sectoprat|pulsarrat)|((asyncclient|netwire|warzone|redline|lumma(c2)?|vidar|havoc|sliver|quasar)([ ._-]?(rat|stealer))?|(havoc|sliver|quasar)[ ._-]?(client|server))( ?\(\d+\))?(\.exe)?$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Драйверы, которые дают программе полный доступ к железу. Нужны и мониторингу, и майнерам.</summary>
        public static readonly Regex HardwareDriver = new Regex(
            @"(winring0|inpoutx64|inpout32|rtcore64|(?<![a-z])gdrv|dbutil|physmem|kprocesshacker|procexp15[0-2]|aswarpot|zemana)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Библиотеки, которые сами создают код в памяти: .NET, сценарии, драйверы видеокарт, запуск обычных программ на ARM.</summary>
        public static readonly Regex Compiler = new Regex(
            @"^(clr|clrjit|coreclr|mrt\w*|jscript\w*|vbscript|chakra\w*|edgehtml|mshtml|v8\w*|mozjs\w*|jvm|mono\w*|python\w*|lua\w*|d3d10warp|nvwgf\w*|nvd3d\w*|nvoglv\w*|nvopencl\w*|nvcuda\w*|ati\w*|amd\w*|igd\w*|igc\w*|ig\w+icd\w*|opengl32sw|libglesv2|xtajit\w*)\.dll$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Браузеры: в них лежат пароли, поэтому чужой код целится сюда.</summary>
        public static readonly Regex Browser = new Regex(
            @"^(chrome|msedge|firefox|opera|opera_gx|brave|browser|vivaldi|chromium|iexplore|waterfox|librewolf)\.exe$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Где должны лежать системные программы. Под их именами прячутся чаще всего.</summary>
        public static readonly HashSet<string> SystemNames = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
            "taskhostw.exe", "taskhost.exe", "dwm.exe", "conhost.exe", "runtimebroker.exe", "sihost.exe", "fontdrvhost.exe",
            "dllhost.exe", "audiodg.exe", "ctfmon.exe", "searchindexer.exe", "taskmgr.exe", "wuauclt.exe", "lsm.exe", "logonui.exe",
            "userinit.exe", "werfault.exe", "dashost.exe", "explorer.exe",
        };

        /// <summary>Эти программы почти ничего не делают сами. Долгая нагрузка значит, что внутри работает чужой код.</summary>
        private static readonly HashSet<string> IdleSystemNames = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
        {
            "conhost.exe", "notepad.exe", "cmd.exe", "nslookup.exe", "dialer.exe", "attrib.exe", "calc.exe", "sihost.exe", "ctfmon.exe",
            "winlogon.exe", "smss.exe", "explorer.exe",
        };

        /// <summary>Инструменты сборки из самой Windows: ими почти никто не пользуется, поэтому в них и прячутся. Те же имена в папке Visual Studio работают всерьёз.</summary>
        private static readonly HashSet<string> IdleBuildNames = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
        {
            "regasm.exe", "regsvcs.exe", "installutil.exe", "msbuild.exe", "vbc.exe", "addinprocess.exe", "aspnet_compiler.exe",
        };

        private static readonly Regex WindowsFolder = new Regex(@"^[a-z]:\\windows\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static bool IsIdle(string name, string path) => IdleSystemNames.Contains(name) || IdleBuildNames.Contains(name) && WindowsFolder.IsMatch(path ?? "");

        /// <summary>Кнопки экрана входа: они работают до ввода пароля.</summary>
        public static readonly Regex EntranceProgram = new Regex(
            @"^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static readonly Regex SecurityProgram = new Regex(
            @"^(msmpeng|mpcmdrun|mssense|nissrv|securityhealth\w*|smartscreen|mrt|avp\w*|ekrn|egui|avast\w*|avgui|avguard|bdagent|dwengine|dwscanner|mbam\w*|hitmanpro\w*|autoruns\w*|360\w*|cureit\w*|kvrt|adwcleaner\w*)\.exe$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// Сайты антивирусов и узлы, с которых обновляются Windows, Защитник и сами антивирусы. Остальные поддомены не считаются:
        /// блокировщики слежки честно закрывают vortex.data.microsoft.com, watson и сбор статистики.
        /// </summary>
        public static readonly Regex ProtectedSite = new Regex(
            @"^(((www|support|help|free|forum|downloads?|updates?|upgrade|liveupdate)\.)?(kaspersky\.(com|ru)|drweb\.(com|ru)|virustotal\.com|malwarebytes\.com|eset\.(com|ru)|esetnod32\.ru|avast\.(com|ru)|avg\.com|avira\.com|bitdefender\.com|mcafee\.com|norton\.com|sophos\.com|360totalsecurity\.com|safezone\.cc|virusinfo\.info|cyberforum\.ru)"
            + @"|([\w-]+\.)?upd\.kaspersky\.com|dnl-\d+\.geo\.kaspersky\.com|downloads\d*\.kaspersky-labs\.com|(update|download)\.geo\.drweb\.com|um\d+\.eset\.com|([\w-]+\.)*u\.avcdn\.net|([\w-]+\.)*avira-update\.com|[\w-]*cdn[\w-]*\.mbamupdates\.com|sirius\.mwbsys\.com|liveupdate\.symantec(liveupdate)?\.com|update\.nai\.com|(d\d\.)?sophosupd\.(com|net)"
            + @"|((www|support|download|windowsupdate|definitionupdates|ntservicepack|defender)\.)?microsoft\.com|([\w-]+\.)*windowsupdate\.com|(?!statsfe)([\w-]+\.)*update\.microsoft\.com|([\w-]+\.)*delivery\.mp\.microsoft\.com|([\w-]+\.)*(wdcp|wdcpalt|wd|smartscreen)\.microsoft\.com)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        public static readonly Regex PersonalSite = new Regex(
            @"(^|\.)(google\.(com|ru)|yandex\.(ru|com)|ya\.ru|vk\.(com|ru)|ok\.ru|mail\.ru|gosuslugi\.ru|sberbank\.ru|online\.sberbank\.ru|tbank\.ru|tinkoff\.ru|vtb\.ru|alfabank\.ru|paypal\.com|facebook\.com|instagram\.com|youtube\.com|steampowered\.com|steamcommunity\.com|binance\.com)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }
}
