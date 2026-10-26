[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$nativeRoot=Split-Path $PSScriptRoot -Parent
$pins=[ordered]@{}
foreach($relative in @('x64/dlp-capture.dll','x64/dlp-capture-inject.exe','x64/dlp-capture-host.exe','x64/capture-launch.exe','x86/dlp-capture.dll','x86/dlp-capture-inject.exe','x86/capture-launch.exe')) {
    $path=Join-Path (Join-Path $nativeRoot 'out') $relative
    $pins[$relative]=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
}
$source=Join-Path $nativeRoot '..\src\capture\native-pins.json'
[IO.File]::WriteAllText([IO.Path]::GetFullPath($source),($pins|ConvertTo-Json),(New-Object Text.UTF8Encoding($false)))
Write-Output 'Pinned seven native payload files. Build the Rust agent after this step.'
