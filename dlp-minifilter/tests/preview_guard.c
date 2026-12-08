#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "../src/preview_guard.h"

static ULONG checks;
static void check(int ok, const char *message)
{
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static ULONG role(const WCHAR *path) { return DlpPreviewRoleOfImage(path, (USHORT)wcslen(path)); }

int main(void)
{
    /* Roles come from the final path component, any case, any path form. */
    check(role(L"\\Device\\HarddiskVolume3\\Windows\\explorer.exe") == DLP_PREVIEW_ROLE_SHELL, "nt path explorer");
    check(role(L"C:\\WINDOWS\\Explorer.EXE") == DLP_PREVIEW_ROLE_SHELL, "win32 path explorer, mixed case");
    check(role(L"explorer.exe") == DLP_PREVIEW_ROLE_SHELL, "bare name");
    check(role(L"C:\\Windows\\System32\\prevhost.exe") == DLP_PREVIEW_ROLE_HOST, "64-bit preview host");
    check(role(L"C:\\Windows\\SysWOW64\\PREVHOST.EXE") == DLP_PREVIEW_ROLE_HOST, "32-bit preview host");
    check(role(L"C:\\Program Files\\Windows Media Player\\wmprph.exe") == DLP_PREVIEW_ROLE_HOST, "media previewer");
    check(role(L"C:\\Program Files\\Microsoft Office\\root\\Office16\\VPREVIEW.EXE") == DLP_PREVIEW_ROLE_HOST, "visio previewer");
    /* Near misses are not hosts. */
    check(role(L"C:\\Windows\\System32\\notepad.exe") == DLP_PREVIEW_ROLE_NONE, "viewer");
    check(role(L"C:\\Windows\\System32\\dllhost.exe") == DLP_PREVIEW_ROLE_NONE, "generic surrogate");
    check(role(L"C:\\x\\explorer.exe.bak") == DLP_PREVIEW_ROLE_NONE, "suffix");
    check(role(L"C:\\x\\myexplorer.exe") == DLP_PREVIEW_ROLE_NONE, "prefix");
    check(role(L"C:\\x\\explorer.ex") == DLP_PREVIEW_ROLE_NONE, "truncated");
    check(role(L"C:\\explorer.exe\\notepad.exe") == DLP_PREVIEW_ROLE_NONE, "directory named like the shell");
    check(role(L"") == DLP_PREVIEW_ROLE_NONE, "empty");

    /* The copy engine keeps working; everything else the shell reads is checked. */
    check(!DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_SHELL, TRUE, TRUE), "shell copy source is not classified");
    check(DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_SHELL, TRUE, FALSE), "shell preview stream is classified");
    check(!DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_SHELL, FALSE, FALSE), "copy unknowable: shell left alone");
    check(DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_HOST, FALSE, FALSE), "host always classified");
    check(DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_HOST, TRUE, TRUE), "host gets no copy exemption");
    check(!DlpPreviewGuardApplies(DLP_PREVIEW_ROLE_NONE, TRUE, FALSE), "other processes untouched");

    /* Only a positive match refuses. */
    check(DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_SHELL, TRUE, FALSE, TRUE), "shell preview of sensitive file denied");
    check(!DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_SHELL, TRUE, FALSE, FALSE), "shell preview of clean/unknown allowed");
    check(!DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_SHELL, TRUE, TRUE, TRUE), "shell copy of sensitive file allowed");
    check(DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_HOST, TRUE, TRUE, TRUE), "host read of sensitive file denied");
    check(!DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_HOST, FALSE, FALSE, FALSE), "host fail-safe verdict allowed");
    check(!DlpPreviewGuardDeny(DLP_PREVIEW_ROLE_NONE, TRUE, FALSE, TRUE), "no role, no guard");

    printf("preview_guard: %lu checks passed\n", checks);
    return 0;
}
