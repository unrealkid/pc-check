# Запускает программу в Windows Sandbox: чистая Windows, полные права, без интернета. После закрытия песочницы от неё ничего не остаётся.
# Запуск: powershell -File check-in-sandbox.ps1 -Program "..\Проверка ПК.exe" -Out C:\папка-для-отчётов
# Второй отчёт нужен, чтобы увидеть ложные новости при сравнении с первым.
param(
    [Parameter(Mandatory)][string]$Program,
    [Parameter(Mandatory)][string]$Out,
    [int]$Minutes = 6
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Program -PathType Leaf)) { throw "Нет файла программы: $Program" }
$sandbox = Join-Path $env:WINDIR 'System32\WindowsSandbox.exe'
if (-not (Test-Path -LiteralPath $sandbox)) { throw 'Windows Sandbox не установлена или ждёт перезагрузки компьютера' }
if (Get-Process WindowsSandbox* -ErrorAction SilentlyContinue) { throw 'Песочница уже открыта, вторая не запустится' }
$source = Join-Path $Out 'in'
$reports = Join-Path $Out 'out'
foreach ($folder in $source, $reports) {
    if ((Test-Path -LiteralPath $folder) -and (Get-ChildItem -LiteralPath $folder -Force)) { throw "Папка занята прошлым запуском: $folder" }
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
}
$source = (Resolve-Path -LiteralPath $source).ProviderPath
$reports = (Resolve-Path -LiteralPath $reports).ProviderPath
Copy-Item -LiteralPath $Program -Destination (Join-Path $source 'PcCheck.exe')

@'
@echo off
start "" /wait C:\check\in\PcCheck.exe --report C:\check\out\report-1.txt
>C:\check\out\code-1.txt echo %errorlevel%
start "" /wait C:\check\in\PcCheck.exe --report C:\check\out\report-2.txt
>C:\check\out\code-2.txt echo %errorlevel%
shutdown /s /t 0
'@ | Set-Content -LiteralPath (Join-Path $source 'run.cmd') -Encoding Ascii

$config = Join-Path $Out 'check.wsb'
@"
<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <MemoryInMB>2048</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($source))</HostFolder>
      <SandboxFolder>C:\check\in</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($reports))</HostFolder>
      <SandboxFolder>C:\check\out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>C:\check\in\run.cmd</Command>
  </LogonCommand>
</Configuration>
"@ | Set-Content -LiteralPath $config -Encoding UTF8

Start-Process -FilePath $sandbox -ArgumentList "`"$config`""
$last = Join-Path $reports 'code-2.txt'
$limit = (Get-Date).AddMinutes($Minutes)
while (-not (Test-Path -LiteralPath $last)) {
    if ((Get-Date) -gt $limit) { throw "За $Minutes мин. отчёты не появились. Песочница осталась открытой, посмотрите, что в её окне" }
    Start-Sleep -Seconds 2
}
foreach ($number in 1, 2) { "Отчёт ${number}: код $((Get-Content -LiteralPath (Join-Path $reports "code-$number.txt")).Trim()), $(Join-Path $reports "report-$number.txt")" }
