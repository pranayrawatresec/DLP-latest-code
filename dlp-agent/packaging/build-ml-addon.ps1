[CmdletBinding()]
param([string]$SourceRoot='',[switch]$RefreshScriptsOnly)
$ErrorActionPreference='Stop'
if(-not $SourceRoot){$SourceRoot=Join-Path $PSScriptRoot '..\..\Document_classification'}
$SourceRoot=[IO.Path]::GetFullPath($SourceRoot)
$root=Join-Path $PSScriptRoot 'ml-addon-20261005'
$installer=Join-Path $root 'Install-ML.ps1'
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($installer,[ref]$tokens,[ref]$parseErrors)
if($parseErrors.Count){throw 'ML installer parse failed.'}
$assignment=$ast.FindAll({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -eq 'artifacts'},$false)|Select-Object -First 1
if($null -eq $assignment){throw 'Pinned artifact list not found.'}
$artifacts=@(Invoke-Expression $assignment.Right.Extent.Text)
foreach($artifact in $artifacts) {
    $from=if($artifact.path -eq 'model\tokenizer.json'){'backbone\tokenizer.json'}else{$artifact.path}
    $source=Join-Path $SourceRoot $from
    if((Get-Item -LiteralPath $source).Length -ne $artifact.size -or (Get-FileHash -LiteralPath $source).Hash -ne $artifact.hash){throw "ML source does not match pinned release: $from"}
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'upgrade-20261005\Upgrade-DLP.ps1') -Destination (Join-Path $root 'Endpoint-Maintenance.ps1') -Force
if((Get-FileHash -LiteralPath (Join-Path $root 'Endpoint-Maintenance.ps1')).Hash -ne '77CB8B2A1D59CF95B08D9D92B350AEAEC55D26F47EC60E31D4B3855EA0939B9A'){throw 'Updater maintenance functions changed; review and update the installer pin first.'}
foreach($artifact in $artifacts) {
    $from=if($artifact.path -eq 'model\tokenizer.json'){'backbone\tokenizer.json'}else{$artifact.path}
    $destination=Join-Path $root ('payload\'+$artifact.path)
    if((Test-Path -LiteralPath $destination) -and (Get-FileHash -LiteralPath $destination).Hash -eq $artifact.hash){continue}
    New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force|Out-Null
    Copy-Item -LiteralPath (Join-Path $SourceRoot $from) -Destination $destination -Force
    if((Get-FileHash -LiteralPath $destination).Hash -ne $artifact.hash){throw "ML staging hash mismatch: $($artifact.path)"}
}
$manifest=[ordered]@{release='2026-10-05-ml-addon';modelVersion='V6.2.01';architecture='Windows x64';runtimeVersion=(Get-Item -LiteralPath (Join-Path $root 'payload\runtime\onnxruntime.dll')).VersionInfo.FileVersion;contents=@()}
$files=@(Get-ChildItem -LiteralPath $root -Recurse -File|Where-Object {$_.Name -ne 'manifest.json'}|Sort-Object FullName)
foreach($file in $files) {
    $relative=$file.FullName.Substring($root.Length+1).Replace('\','/')
    $manifest.contents+=,[ordered]@{name=$relative;length=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName).Hash}
}
if($manifest.contents.Count -ne 11){throw 'Unexpected ML package contents.'}
$manifest|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $root 'manifest.json') -Encoding UTF8
$archive=Join-Path $PSScriptRoot 'DLP-ML-Addon-20261005.zip'
$workArchive=$archive+'.building'
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
if($RefreshScriptsOnly) {
    Copy-Item -LiteralPath $archive -Destination $workArchive -Force
    $stream=[IO.File]::Open($workArchive,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $zip=New-Object IO.Compression.ZipArchive($stream,[IO.Compression.ZipArchiveMode]::Update,$false)
}else {
    $stream=[IO.File]::Open($workArchive,[IO.FileMode]::Create,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $zip=New-Object IO.Compression.ZipArchive($stream,[IO.Compression.ZipArchiveMode]::Create,$false)
}
try {
    foreach($file in @(Get-ChildItem -LiteralPath $root -Recurse -File|Sort-Object FullName)) {
        $relative=$file.FullName.Substring($root.Length+1).Replace('\','/')
        if($RefreshScriptsOnly -and $relative.StartsWith('payload/')){continue}
        if($RefreshScriptsOnly){$existing=$zip.GetEntry($relative);if($null -ne $existing){$existing.Delete()}}
        Write-Output "Compressing $relative"
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file.FullName,$relative,[IO.Compression.CompressionLevel]::Optimal)
    }
}finally{$zip.Dispose();$stream.Dispose()}
$zip=[IO.Compression.ZipFile]::OpenRead($workArchive)
$sha=[Security.Cryptography.SHA256]::Create()
try {
    if($zip.Entries.Count -ne 12){throw 'Unexpected ML ZIP entry count.'}
    foreach($entry in $zip.Entries) {
        $file=Join-Path $root $entry.FullName
        if(-not (Test-Path -LiteralPath $file -PathType Leaf)){throw "Unexpected ML ZIP entry: $($entry.FullName)"}
        $content=$entry.Open()
        try{$hash=([BitConverter]::ToString($sha.ComputeHash($content))).Replace('-','')}finally{$content.Dispose()}
        if($hash -ne (Get-FileHash -LiteralPath $file).Hash){throw "ML ZIP data mismatch: $($entry.FullName)"}
    }
}finally{$sha.Dispose();$zip.Dispose()}
Move-Item -LiteralPath $workArchive -Destination $archive -Force
[pscustomobject]@{archive=$archive;bytes=(Get-Item -LiteralPath $archive).Length;sha256=(Get-FileHash -LiteralPath $archive).Hash;entriesVerified=12}|ConvertTo-Json
