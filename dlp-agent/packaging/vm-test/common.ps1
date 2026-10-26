# Shared helpers. Dot-sourced by the numbered scripts. Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$script:Root = 'C:\DLP-Install'
$script:ExpectedZipHash = '767CAF26CA0A2252F992D0BFEA42C8C17F178A32AFCED3536AAD413994368742'
function Info($m) { Write-Host $m -ForegroundColor Cyan }
function Ok($m)   { Write-Host $m -ForegroundColor Green }
function Bad($m)  { Write-Host $m -ForegroundColor Red }
function Require-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
        throw 'Run this from an ELEVATED PowerShell (Run as administrator).'
    }
}
