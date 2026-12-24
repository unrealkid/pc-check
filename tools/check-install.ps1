# Настоящие установка, проверка и удаление. Только для одноразового компьютера: меняет Program Files, реестр и список исключений Defender.
param(
    [Parameter(Mandatory)][string]$Program,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Этот сценарий ставит и удаляет программу по-настоящему, поэтому работает только на одноразовых машинах GitHub' }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).ProviderPath
$setup = Join-Path $env:RUNNER_TEMP 'PcCheck-Setup.exe'
Copy-Item -LiteralPath $Program -Destination $setup
$folder = Join-Path $env:ProgramFiles 'PcCheck'
$installed = Join-Path $folder 'PcCheck.exe'
$entry = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PcCheck'
$menu = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'PC Check.lnk'
$desktop = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'PC Check.lnk'
$data = Join-Path $env:ProgramData 'PcCheck'

function Start-Program([string]$path, [string[]]$with) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process -FilePath $path -ArgumentList $with -PassThru
    if (-not $process.WaitForExit(180000)) { $process.Kill(); throw "Не закончила за три минуты: $with" }
    Write-Host ("{0}: code {1}, {2:N1} s" -f ($with -join ' '), $process.ExitCode, $clock.Elapsed.TotalSeconds)
    if ($process.ExitCode -ne 0) { throw "Код $($process.ExitCode): $with" }
}
function Assert-That([bool]$fact, [string]$what) {
    if (-not $fact) { throw "Не так: $what" }
    Write-Host "ok: $what"
}

Start-Program $setup '--install', '--desktop', '--language', 'en'
Assert-That ((Get-FileHash $installed).Hash -eq (Get-FileHash $setup).Hash) 'installed file is the same program'
$about = Get-ItemProperty $entry
Assert-That ($about.DisplayName -eq 'PC Check' -and $about.InstallLocation -eq $folder) 'listed in Windows apps'
$shell = New-Object -ComObject WScript.Shell
foreach ($link in $menu, $desktop) { Assert-That ((Test-Path $link) -and $shell.CreateShortcut($link).TargetPath -eq $installed) "shortcut $link" }

Start-Program $setup '--install', '--language', 'en'
Assert-That ((Test-Path $menu) -and -not (Test-Path $desktop)) 'second install over the first keeps only the asked shortcuts'

Add-MpPreference -ExclusionPath 'C:\left-by-a-miner' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007 } -ErrorAction SilentlyContinue |
    ForEach-Object { $_.ToXml() } | Where-Object { $_ -match 'Exclusions' } | Select-Object -First 10 | Out-File (Join-Path $Out 'defender-5007.xml') -Encoding utf8

foreach ($language in 'en', 'ru', 'de') {
    $report = Join-Path $Out "report-$language.txt"
    Start-Program $installed '--report', "`"$report`"", '--language', $language
    Assert-That ((Get-Item $report).Length -gt 3000) "report in $language"
}
Assert-That (Test-Path $data) 'list for the next comparison is saved'
Get-Content (Join-Path $Out 'report-en.txt') -Encoding UTF8 | Write-Host

Start-Program $installed '--remove', '--data', '--language', 'en'
foreach ($left in $folder, $entry, $menu, $desktop, $data) { Assert-That (-not (Test-Path $left)) "nothing left at $left" }
$pending = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations
Assert-That ([bool]($pending -match 'PcCheck-[0-9a-f]{32}\.old')) 'the running file will be deleted at the next restart'
