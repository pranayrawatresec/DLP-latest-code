#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/read_policy.h"

/* Pinned layout: the Rust agent mirrors this struct (kguard ReadPolicyMessage). */
typedef char layout_is_16_bytes[sizeof(DLP_READ_POLICY) == 16 ? 1 : -1];

static ULONG checks;
static void check(int ok, const char *message)
{
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static DLP_READ_POLICY policy(ULONG mode, ULONG failBlock)
{
    DLP_READ_POLICY p;
    p.Version = DLP_READ_POLICY_VERSION;
    p.Protocol = DLP_READ_POLICY_PROTOCOL;
    p.Mode = mode;
    p.FailBlock = failBlock;
    return p;
}

int main(void)
{
    DLP_READ_POLICY p;
    ULONG mode;

    for (mode = 0; mode <= 2; ++mode) {
        p = policy(mode, 0); check(DlpReadPolicyValid(&p), "off/enforce/monitor accepted");
        p = policy(mode, 1); check(DlpReadPolicyValid(&p), "fail-block accepted");
    }
    p = policy(3, 0); check(!DlpReadPolicyValid(&p), "unknown mode rejected");
    p = policy(1, 2); check(!DlpReadPolicyValid(&p), "non-boolean fail-block rejected");
    p = policy(1, 0); p.Protocol = 2; check(!DlpReadPolicyValid(&p), "future protocol rejected");
    p = policy(1, 0); p.Version = 1; check(!DlpReadPolicyValid(&p), "DLP_CONFIG version is not a read policy");
    check(!DlpReadPolicyValid(NULL), "NULL rejected");
    /* Distinct from every other magic on \DlpFltPort. */
    check(DLP_READ_POLICY_VERSION != 0x58706C44u && DLP_READ_POLICY_VERSION != 0x52706C44u &&
          DLP_READ_POLICY_VERSION != 0x53706C44u && DLP_READ_POLICY_VERSION != 0x796E6544u &&
          DLP_READ_POLICY_VERSION != 0x42706c44u && DLP_READ_POLICY_VERSION != 0x43706143u &&
          DLP_READ_POLICY_VERSION != 0x49706c44u && DLP_READ_POLICY_VERSION != 0x4d706c44u &&
          DLP_READ_POLICY_VERSION != 0x52766d44u && DLP_READ_POLICY_VERSION != 1u,
          "magic does not collide");

    /* Boot safety (2026-12-07): allowlist posture with an empty table, before the
     * agent's first grant set, must restrict nobody, or Windows cannot boot. */
    check(!DlpExfilRestricted(TRUE, FALSE, FALSE), "allowlist before first grants: boot process not restricted");
    check(!DlpExfilRestricted(TRUE, FALSE, TRUE), "allowlist before first grants: nothing restricted");
    check(DlpExfilRestricted(TRUE, TRUE, FALSE), "allowlist after grants: ungranted PID restricted");
    check(!DlpExfilRestricted(TRUE, TRUE, TRUE), "allowlist after grants: granted PID free");
    check(DlpExfilRestricted(FALSE, FALSE, TRUE), "blocklist: listed PID restricted regardless of grants");
    check(DlpExfilRestricted(FALSE, TRUE, TRUE), "blocklist: listed PID restricted");
    check(!DlpExfilRestricted(FALSE, FALSE, FALSE), "blocklist: unlisted PID free");
    check(!DlpExfilRestricted(FALSE, TRUE, FALSE), "blocklist: unlisted PID free after grants");
    /* Windows-file safety: OS roots in, user-writable \Windows folders out. */
    {
        static const struct { const WCHAR *path; BOOLEAN os; } cases[] = {
            { L"\\Windows", TRUE },
            { L"\\Windows\\System32\\kernel32.dll", TRUE },
            { L"\\WINDOWS\\system32\\config\\SOFTWARE", TRUE },
            { L"\\Windows\\WinSxS\\amd64_x\\a.dll:Zone.Identifier", TRUE },
            { L"\\Program Files\\DLP Agent\\dlp-agent.exe", TRUE },
            { L"\\Program Files (x86)\\Common Files\\x.dll", TRUE },
            { L"\\pagefile.sys", TRUE },
            { L"\\System Volume Information\\tracking.log", TRUE },
            { L"\\Windows\\Temp\\secret.docx", FALSE },
            { L"\\windows\\tasks\\a.txt", FALSE },
            { L"\\Windows\\System32\\spool\\PRINTERS\\00001.SPL", FALSE },
            { L"\\Windows\\System32\\Tasks\\x", FALSE },
            { L"\\Windows\\System32\\Tasks_Migrated\\x", FALSE },
            { L"\\Windows\\SysWOW64\\com\\dmp\\x", FALSE },
            { L"\\Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys\\k", FALSE },
            { L"\\Windows\\tracing\\x.docx", FALSE },
            { L"\\WindowsApps\\x", FALSE },              /* prefix needs a boundary */
            { L"\\Windows.old\\Users\\a\\secret.docx", FALSE },
            { L"\\Program Files Backup\\secret.docx", FALSE },
            { L"\\Users\\a\\Desktop\\secret.docx", FALSE },
            { L"\\ProgramData\\Microsoft\\x", FALSE },
            { L"\\", FALSE },
        };
        size_t i;
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            check(DlpOsProtectedPath(cases[i].path, (USHORT)wcslen(cases[i].path)) == cases[i].os,
                  "OS-protected path table");
        }
        /* Length is honoured: a buffer that only continues into \Windows is not it. */
        check(!DlpOsProtectedPath(L"\\Win", 4), "short prefix is not \\Windows");
        check(!DlpOsProtectedPath(L"\\Windows\\System32", 0), "empty length");
        check(DlpOsProtectedPath(L"\\Windows\\Temp", 8), "length cut at \\Windows");
        check(!DlpOsProtectedPath(NULL, 5), "NULL path");
    }
    printf("read-policy tests passed (%lu checks)\n", checks);
    return 0;
}
