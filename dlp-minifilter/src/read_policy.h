#pragma once
/* Live read-deny knobs (user -> kernel), so a console change to the read-deny
 * mode or fail behaviour applies without a reboot. The registry values
 * (ExfilReadBlockEnabled / ExfilReadFailBlock) still seed both at DriverEntry,
 * so protection is right from the first read of a boot before the agent runs;
 * this message only replaces them while the agent is connected.
 * First ULONG is the magic; it must not collide with any other message on
 * \DlpFltPort ("DlpP" bytes). */
#define DLP_READ_POLICY_VERSION  0x50706c44u
#define DLP_READ_POLICY_PROTOCOL 1u

/* Same values as DLP_EXFILREAD_* in dlpflt.h. */
#define DLP_READ_POLICY_MODE_MAX 2u

typedef struct _DLP_READ_POLICY {
    ULONG Version;   /* = DLP_READ_POLICY_VERSION                       */
    ULONG Protocol;  /* = DLP_READ_POLICY_PROTOCOL                      */
    ULONG Mode;      /* 0 off, 1 enforce, 2 monitor (DLP_EXFILREAD_*)    */
    ULONG FailBlock; /* 1 = deny reads whose content cannot be verified */
} DLP_READ_POLICY, *PDLP_READ_POLICY;

static __inline BOOLEAN DlpReadPolicyValid(const DLP_READ_POLICY *Policy)
{
    return Policy != NULL &&
           Policy->Version == DLP_READ_POLICY_VERSION &&
           Policy->Protocol == DLP_READ_POLICY_PROTOCOL &&
           Policy->Mode <= DLP_READ_POLICY_MODE_MAX &&
           Policy->FailBlock <= 1u;
}

/* Who read-deny restricts, per posture. Blocklist: only PIDs the agent listed.
 * Allowlist: every PID the agent did NOT grant. Before the agent's first grant
 * push of this boot the allowlist table is empty, so that rule would make every
 * boot process (smss, csrss, services, winlogon) untrusted. There is no agent yet
 * to classify their reads, so fail-block would deny Windows its own files and the
 * PC could not start (seen 2026-12-07). Until the first grant set arrives, nobody
 * is restricted, the same as blocklist's empty table before the agent's push.
 * GrantsReady is never cleared: an agent that dies later leaves enforcement on. */
static __inline BOOLEAN DlpExfilRestricted(BOOLEAN Allowlist, BOOLEAN GrantsReady, BOOLEAN Listed)
{
    if (Allowlist) return GrantsReady && !Listed;
    return Listed;
}

/* Windows-file safety (after the 2026-12-07 boot brick). Read-deny must never
 * stop Windows itself. The driver applies two rules on top of the posture above:
 *
 *  1. A file OWNED BY TrustedInstaller is a Windows component file: it is never
 *     inspected and never blocked, for any reader. Only Windows servicing can
 *     own a file as TrustedInstaller; a user's copy of one is owned by the user.
 *  2. Lenient ("could not check", timeout or agent absent ALLOW; a CONFIRMED
 *     sensitive match denies):
 *       - a file under a Windows / Program Files root (DlpOsProtectedPath) that
 *         is owned by SYSTEM or Administrators: the agent's "still inspecting"
 *         answer also allows, since only an administrator can write there;
 *       - any read by a Windows service (session 0, primary token LocalSystem /
 *         LocalService / NetworkService, not impersonating) of any other file:
 *         "still inspecting" holds the read (or mapping) back until the agent
 *         answers, so a third-party service cannot take a large sensitive
 *         document whole before its scan ends. The agent is up and answering
 *         whenever that happens, so this cannot stop Windows starting.
 *     A sensitive document an admin or a service put there is still blocked
 *     once the agent has classified it.
 *
 * DlpOsProtectedPath takes a VOLUME-RELATIVE, normalized path ("\Windows\..."),
 * as Chars WCHARs (not NUL-terminated). The user-writable folders inside
 * \Windows are left out, so a user cannot stash a file in one to get the
 * lenient rule; their files are owned by the user anyway. */
static __inline WCHAR DlpOsAsciiUpper(WCHAR C)
{
    return (C >= L'a' && C <= L'z') ? (WCHAR)(C - (L'a' - L'A')) : C;
}

/* Path equals Prefix, or continues with a separator or a stream (":"). */
static __inline BOOLEAN DlpOsPathUnder(const WCHAR *Path, USHORT Chars, const WCHAR *Prefix)
{
    USHORT i;
    for (i = 0; Prefix[i] != 0; ++i) {
        if (i >= Chars || DlpOsAsciiUpper(Path[i]) != DlpOsAsciiUpper(Prefix[i])) return FALSE;
    }
    return (BOOLEAN)(i == Chars || Path[i] == L'\\' || Path[i] == L':');
}

static __inline BOOLEAN DlpOsProtectedPath(const WCHAR *Path, USHORT Chars)
{
    static const WCHAR *const roots[] = {
        L"\\Windows", L"\\Program Files", L"\\Program Files (x86)",
        L"\\System Volume Information", L"\\$Extend", L"\\Boot", L"\\EFI", L"\\Recovery",
        L"\\pagefile.sys", L"\\hiberfil.sys", L"\\swapfile.sys", L"\\bootmgr", L"\\BOOTNXT",
    };
    /* Folders under \Windows that a standard user can create files in. */
    static const WCHAR *const userWritable[] = {
        L"\\Windows\\Temp", L"\\Windows\\Tasks", L"\\Windows\\tracing", L"\\Windows\\debug",
        L"\\Windows\\PLA", L"\\Windows\\Registration\\CRMLog",
        L"\\Windows\\System32\\spool", L"\\Windows\\System32\\Tasks",
        L"\\Windows\\System32\\Tasks_Migrated", L"\\Windows\\System32\\com\\dmp",
        L"\\Windows\\System32\\FxsTmp", L"\\Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys",
        L"\\Windows\\SysWOW64\\Tasks", L"\\Windows\\SysWOW64\\com\\dmp", L"\\Windows\\SysWOW64\\FxsTmp",
    };
    ULONG i;
    BOOLEAN under = FALSE;
    if (Path == NULL || Chars == 0) return FALSE;
    for (i = 0; i < sizeof(roots) / sizeof(roots[0]); ++i) {
        if (DlpOsPathUnder(Path, Chars, roots[i])) { under = TRUE; break; }
    }
    if (!under) return FALSE;
    for (i = 0; i < sizeof(userWritable) / sizeof(userWritable[0]); ++i) {
        if (DlpOsPathUnder(Path, Chars, userWritable[i])) return FALSE;
    }
    return TRUE;
}

/* Stream-context OsFileClass values (stamped with ContentVersion + 1). */
#define DLP_OS_FILE_NONE     0
#define DLP_OS_FILE_LENIENT  1   /* rule 2: SYSTEM/Administrators-owned under an OS root */
#define DLP_OS_FILE_WINDOWS  2   /* rule 1: owned by TrustedInstaller                  */

