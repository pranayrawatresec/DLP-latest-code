$ErrorActionPreference = 'Stop'
$errorFile = 'C:\Users\Public\stage-capture-domain-r4-error.txt'
trap {
    $_ | Format-List * -Force | Out-String | Set-Content -LiteralPath $errorFile -Encoding UTF8
    exit 1
}
$archive = 'C:\Users\Public\DLP-Capture-Domain-V1-20261014-r4.zip'
$publicRoot = [IO.Path]::GetFullPath('C:\Users\Public')
$target = [IO.Path]::GetFullPath('C:\Users\Public\capture-domain-update-20261014')
if ([IO.Path]::GetDirectoryName($target) -ne $publicRoot -or [IO.Path]::GetFileName($target) -ne 'capture-domain-update-20261014') {
    throw 'Refusing to replace an unexpected extraction target.'
}
if (Test-Path -LiteralPath $target) {
    Remove-Item -LiteralPath $target -Recurse -Force
}
Expand-Archive -LiteralPath $archive -DestinationPath $publicRoot -Force
if (-not (Test-Path -LiteralPath (Join-Path $target 'verify-package.ps1'))) {
    throw 'Archive extraction did not produce the expected package folder.'
}
