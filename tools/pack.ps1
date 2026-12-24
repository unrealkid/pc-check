# Собирает файлы выпуска: установщик (та же программа под другим именем) и архив, из которого программа обновляет себя.
param(
    [Parameter(Mandatory)][string]$Program,
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'

$about = (Get-Item -LiteralPath $Program).VersionInfo
$version = '{0}.{1}.{2}' -f $about.FileMajorPart, $about.FileMinorPart, $about.FileBuildPart
if ($Tag -ne "v$version") { throw "Метка $Tag не подходит к программе версии $version" }
if (Test-Path -LiteralPath $Out) { throw "Папка уже есть: $Out" }

$root = Split-Path $PSScriptRoot
$content = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Path $Out, $content | Out-Null
Copy-Item -LiteralPath $Program -Destination (Join-Path $content 'PcCheck.exe')
Copy-Item -LiteralPath (Join-Path $root 'README.md'), (Join-Path $root 'LICENSE') -Destination $content
Compress-Archive -Path (Join-Path $content '*') -DestinationPath (Join-Path $Out "PcCheck-$version.zip")
Copy-Item -LiteralPath $Program -Destination (Join-Path $Out "PcCheck-Setup-$version.exe")
Remove-Item -LiteralPath $content -Recurse
Get-ChildItem -LiteralPath $Out | Get-FileHash -Algorithm SHA256 | ForEach-Object { '{0}  {1}' -f $_.Hash.ToLowerInvariant(), (Split-Path $_.Path -Leaf) }
