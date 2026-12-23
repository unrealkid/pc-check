# Собирает значок программы из icon.xaml, а мелкие размеры из icon-small.xaml: подробный рисунок в них не разобрать.
# Запуск: powershell -File make-icon.ps1 -Out ..\src\app.ico
param([Parameter(Mandatory)][string]$Out)
Add-Type -AssemblyName PresentationCore, PresentationFramework, WindowsBase

function ConvertTo-Png([string]$Drawing, [int]$Size) {
    $picture = [System.Windows.Markup.XamlReader]::Parse([System.IO.File]::ReadAllText((Join-Path $PSScriptRoot $Drawing)))
    $scale = $Size / $picture.Width
    $picture.LayoutTransform = New-Object System.Windows.Media.ScaleTransform $scale, $scale
    $area = New-Object System.Windows.Rect 0, 0, $Size, $Size
    $picture.Measure($area.Size)
    $picture.Arrange($area)
    $bitmap = New-Object System.Windows.Media.Imaging.RenderTargetBitmap $Size, $Size, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($picture)
    $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $memory = New-Object System.IO.MemoryStream
    $encoder.Save($memory)
    , $memory.ToArray()
}

$images = foreach ($size in 16, 20, 24, 32, 40, 48, 64, 128, 256) {
    $drawing = if ($size -lt 40) { 'icon-small.xaml' } else { 'icon.xaml' }
    , @($size, (ConvertTo-Png $drawing $size))
}

$stream = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter $stream
$writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($image in $images) {
    $edge = if ($image[0] -eq 256) { 0 } else { $image[0] }
    $writer.Write([byte]$edge); $writer.Write([byte]$edge); $writer.Write([byte]0); $writer.Write([byte]0)
    $writer.Write([uint16]1); $writer.Write([uint16]32); $writer.Write([uint32]$image[1].Length); $writer.Write([uint32]$offset)
    $offset += $image[1].Length
}
foreach ($image in $images) { $writer.Write([byte[]]$image[1]) }
[System.IO.File]::WriteAllBytes($Out, $stream.ToArray())
