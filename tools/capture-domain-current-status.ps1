$ErrorActionPreference = 'Stop'
$env:DLP_AGENT_CONFIG = 'C:\ProgramData\DLPAgent\agent.toml'
& 'C:\Program Files\DLP Agent\dlp-agent.exe' capture-status --json |
    Set-Content -LiteralPath 'C:\Users\Public\capture-domain-current-status.json' -Encoding UTF8
if ($LASTEXITCODE -ne 0) { throw "capture-status failed with exit code $LASTEXITCODE" }
