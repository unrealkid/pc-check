using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

// Все библиотеки берутся из папки Windows. Иначе .NET сначала ищет их рядом с программой, а рядом могли подложить чужую.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: InternalsVisibleTo("PcCheck.Tests")]
