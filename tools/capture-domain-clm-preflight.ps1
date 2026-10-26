$ErrorActionPreference = 'Stop'
$output = 'C:\Users\Public\capture-domain-clm-preflight.json'
$passwordToken = (New-Guid).Guid -replace '-',''
$password = 'Dlp!' + (($passwordToken[0..17]) -join '') + '7a'
$secure = ConvertTo-SecureString $password -AsPlainText -Force
$device = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
$null = Get-Command Get-LocalUser,New-LocalUser,Add-LocalGroupMember,Register-ScheduledTask
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile'
$probe = [ordered]@{
    languageMode = [string]$ExecutionContext.SessionState.LanguageMode
    umciStatus = [int]$device.UsermodeCodeIntegrityPolicyEnforcementStatus
    passwordLength = $password.Length
    secureStringCreated = ($null -ne $secure)
    scheduledTaskPrincipalCreated = ($null -ne $principal)
    scheduledTaskSettingsCreated = ($null -ne $settings)
    scheduledTaskActionCreated = ($null -ne $action)
}
$probe | ConvertTo-Json | Set-Content -LiteralPath $output -Encoding UTF8
