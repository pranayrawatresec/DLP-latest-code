#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/section_sync.h"

static ULONG checks;
static void check(int ok, const char *message)
{
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}

int main(void)
{
    static const ULONG writable[] = { PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY };
    static const ULONG readonly[] = { PAGE_READONLY, PAGE_EXECUTE_READ, PAGE_EXECUTE, PAGE_NOACCESS };
    ULONG i;

    for (i = 0; i < ARRAYSIZE(writable); ++i) {
        /* A process's own writable section on a write handle: mapped writer. */
        check(DlpSectionMayWriteWithoutIrp(TRUE, writable[i], FALSE), "user writable section is a mapped writer");
        /* Cache Manager for buffered I/O on a write handle (SQLite, logs): not one. */
        check(!DlpSectionMayWriteWithoutIrp(TRUE, writable[i], TRUE), "cache-manager section is not a mapped writer");
        /* No write access: the section cannot be mapped writable. */
        check(!DlpSectionMayWriteWithoutIrp(FALSE, writable[i], FALSE), "read-only handle cannot map for write");
    }
    for (i = 0; i < ARRAYSIZE(readonly); ++i) {
        check(!DlpSectionMayWriteWithoutIrp(TRUE, readonly[i], FALSE), "read-only protection is not a writer");
    }
    /* Protection flags combined with modifiers keep their meaning. */
    check(DlpSectionMayWriteWithoutIrp(TRUE, PAGE_READWRITE | PAGE_NOCACHE, FALSE), "modifier bits do not hide write");

    printf("section_sync: %lu checks passed\n", checks);
    return 0;
}
