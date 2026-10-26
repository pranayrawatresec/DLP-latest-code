$d='C:\ProgramData\DLPAgent'
foreach($f in 'read-deny-policy.json','ml-policy.json','trusted-readers.json','capture-policy.json'){ "=== $f"; Get-Content "$d\$f" -Raw }
"=== ml-verdicts.log (lines mentioning samples/sensitive, last 8)"
Select-String -Path "$d\ml-verdicts.log" -Pattern 'sensitive|samples' | Select-Object -Last 8 | ForEach-Object { $_.Line.Substring(0,[Math]::Min(300,$_.Line.Length)) }
"=== ml-verdicts.log last 3"
Get-Content "$d\ml-verdicts.log" -Tail 3 | ForEach-Object { $_.Substring(0,[Math]::Min(300,$_.Length)) }
