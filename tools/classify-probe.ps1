# Run in the VM's own PowerShell (the interactive desktop session), NOT through
# vmrun: a program started by vmrun is outside that session's untrusted-reader
# set, so the result would not mean anything.
#
# DENIED  = the agent classifies the file as sensitive and the read-deny rule
#           refused this (untrusted) reader.
# ALLOWED = the file is not seen as sensitive, or this reader is trusted.
foreach ($f in 'sensitive_document.txt','sensitive_file.txt','notes.txt') {
    $p = "C:\Users\pranay\Desktop\samples\$f"
    try { $n = ([IO.File]::ReadAllBytes($p)).Length; "{0,-22} ALLOWED ({1} bytes)" -f $f,$n }
    catch { "{0,-22} DENIED" -f $f }
}
