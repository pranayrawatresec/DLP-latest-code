$ErrorActionPreference = 'Continue'

$out = 'C:\Users\Public\capture-domain-boot-diagnosis.txt'
$lines = [System.Collections.Generic.List[string]]::new()

function Add-Section([string]$Name) {
    $lines.Add('')
    $lines.Add(('===== {0} =====' -f $Name))
}

function Add-Command([string]$Name, [scriptblock]$Command) {
    Add-Section $Name
    try {
        $value = & $Command 2>&1 | Out-String -Width 400
        $lines.Add($value.TrimEnd())
    }
    catch {
        $lines.Add(('ERROR: {0}' -f $_.Exception.Message))
    }
    $lines | Set-Content -LiteralPath $out -Encoding UTF8
}

$lines.Add(('CollectedUtc={0:o}' -f [DateTime]::UtcNow))
$lines.Add(('Identity={0}' -f [Security.Principal.WindowsIdentity]::GetCurrent().Name))

Add-Command 'BOOT' {
    Get-CimInstance Win32_OperatingSystem |
        Select-Object Caption, Version, LastBootUpTime, LocalDateTime |
        Format-List
}

Add-Command 'SESSIONS' {
    quser.exe
}

Add-Command 'WINLOGON' {
    Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' |
        Select-Object Shell, Userinit, AutoRestartShell |
        Format-List
}

Add-Command 'USER-SHELL' {
    Get-ItemProperty 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue |
        Select-Object Shell |
        Format-List
}

Add-Command 'SHELL-PROCESSES' {
    Get-CimInstance Win32_Process |
        Where-Object { $_.Name -in @('explorer.exe','userinit.exe','winlogon.exe','sihost.exe','dwm.exe','ShellExperienceHost.exe','StartMenuExperienceHost.exe','SearchUI.exe','SearchApp.exe','RuntimeBroker.exe','dllhost.exe','ctfmon.exe','dlp-agent.exe') } |
        Select-Object Name, ProcessId, ParentProcessId, SessionId, ExecutablePath, CommandLine |
        Sort-Object SessionId, Name |
        Format-Table -AutoSize -Wrap
}

Add-Command 'SERVICES' {
    Get-CimInstance Win32_Service |
        Where-Object { $_.Name -in @('DLPAgent','dlpflt','VMTools','Appinfo','ProfSvc','UserManager','gpsvc','EventLog') } |
        Select-Object Name, State, StartMode, ExitCode, ProcessId, PathName |
        Sort-Object Name |
        Format-Table -AutoSize -Wrap
}

Add-Command 'FILTERS' {
    fltmc.exe filters
}

Add-Command 'CODE-INTEGRITY-STATUS' {
    $ci = Get-CimInstance -Namespace 'root\Microsoft\Windows\CI' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $ci | Format-List *
    Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue | Format-List *
}

Add-Command 'POLICY-AND-BINARY-HASHES' {
    $paths = @(
        'C:\Windows\System32\CodeIntegrity\SiPolicy.p7b',
        'C:\Program Files\DLP Agent\dlp-agent.exe',
        'C:\Windows\System32\drivers\dlpflt.sys'
    )
    foreach ($path in $paths) {
        if (Test-Path -LiteralPath $path) {
            Get-Item -LiteralPath $path | Select-Object FullName, Length, LastWriteTime
            Get-FileHash -LiteralPath $path -Algorithm SHA256
        }
        else {
            'MISSING: ' + $path
        }
    }
}

Add-Command 'INSTALL-STATE' {
    $state = 'C:\ProgramData\DLPAgent\capture-domain-policy\install-state.json'
    if (Test-Path -LiteralPath $state) { Get-Content -LiteralPath $state -Raw } else { 'MISSING' }
}

Add-Command 'PENDING-RENAME' {
    (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
}

Add-Command 'CAPTURE-STATUS' {
    $exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'
    if (Test-Path -LiteralPath $exe) {
        $statusOut = 'C:\Users\Public\capture-status-diagnosis.txt'
        $process = Start-Process -FilePath $exe -ArgumentList @('capture-status','--json') -RedirectStandardOutput $statusOut -RedirectStandardError ($statusOut + '.err') -PassThru -WindowStyle Hidden
        if ($process.WaitForExit(10000)) {
            Get-Content -LiteralPath $statusOut -Raw -ErrorAction SilentlyContinue
            Get-Content -LiteralPath ($statusOut + '.err') -Raw -ErrorAction SilentlyContinue
        }
        else {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            'TIMED OUT after 10 seconds'
        }
    }
    else { 'AGENT EXE MISSING' }
}

$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$eventQueries = @(
    @{ Name = 'CODE-INTEGRITY-EVENTS'; Log = 'Microsoft-Windows-CodeIntegrity/Operational' },
    @{ Name = 'WINLOGON-EVENTS'; Log = 'Microsoft-Windows-Winlogon/Operational' },
    @{ Name = 'APPLICATION-EVENTS'; Log = 'Application' },
    @{ Name = 'SYSTEM-EVENTS'; Log = 'System' }
)
foreach ($query in $eventQueries) {
    Add-Command $query.Name {
        Get-WinEvent -FilterHashtable @{ LogName = $query.Log; StartTime = $boot } -MaxEvents 300 -ErrorAction SilentlyContinue |
            Where-Object {
                $query.Log -like '*CodeIntegrity*' -or
                $query.Log -like '*Winlogon*' -or
                $_.LevelDisplayName -in @('Critical','Error','Warning') -or
                $_.ProviderName -match 'Service Control Manager|User Profiles|Winlogon|Application Error|Application Hang|Desktop Window Manager'
            } |
            Select-Object -First 120 TimeCreated, Id, LevelDisplayName, ProviderName, Message |
            Format-List
    }
}

Add-Command 'DLP-LOG-TAILS' {
    Get-ChildItem 'C:\ProgramData\DLPAgent' -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @('.log','.txt','.jsonl') } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 10 |
        ForEach-Object {
            '--- ' + $_.FullName + ' ---'
            Get-Content -LiteralPath $_.FullName -Tail 120 -ErrorAction SilentlyContinue
        }
}

$lines | Set-Content -LiteralPath $out -Encoding UTF8
