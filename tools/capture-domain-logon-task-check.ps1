$ErrorActionPreference = 'Continue'
$result = [ordered]@{
    checked = Get-Date -Format 'o'
    sessions = @(Get-CimInstance Win32_LogonSession | Select-Object LogonId,LogonType,StartTime)
    tasks = @(Get-ScheduledTask -TaskName 'DLP-Capture-*' -ErrorAction SilentlyContinue | ForEach-Object {
        $info = $_ | Get-ScheduledTaskInfo
        [pscustomobject]@{
            TaskName = $_.TaskName
            State = [string]$_.State
            LastRunTime = $info.LastRunTime
            LastTaskResult = $info.LastTaskResult
            NextRunTime = $info.NextRunTime
        }
    })
    processes = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('notepad.exe','powershell.exe','winlogon.exe','userinit.exe') } | ForEach-Object {
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
        [pscustomobject]@{
            Name = $_.Name
            Pid = $_.ProcessId
            SessionId = $_.SessionId
            Owner = if($owner.ReturnValue -eq 0){$owner.Domain+'\'+$owner.User}else{'unavailable'}
            CommandLine = $_.CommandLine
        }
    })
    profileExists = Test-Path 'C:\ProgramData\DLPAgent\capture-domain-v1.json'
    resultExists = Test-Path 'C:\ProgramData\DLPAgent\capture-domain-profile-result.txt'
}
$result | ConvertTo-Json -Depth 6 | Set-Content 'C:\Users\Public\capture-domain-logon-task-check.json' -Encoding UTF8
