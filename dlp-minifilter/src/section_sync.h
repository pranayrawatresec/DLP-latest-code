/* Which data-section creations can change a file's bytes WITHOUT an
 * IRP_MJ_WRITE reaching this filter?
 *
 * IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION serves two different callers:
 *
 *  - Cache Manager initialising caching for ordinary buffered I/O. The file
 *    system calls CcInitializeCacheMap from inside its own read/write, so a
 *    file-system request is in progress on the thread (IoGetTopLevelIrp() is
 *    non-NULL). Cc always asks for PAGE_READWRITE, and the file object is
 *    whichever handle did the first buffered I/O -- for a database or any app
 *    that opens its own file read/write, a writer. Every change through that
 *    cache still arrives as IRP_MJ_WRITE (paging writes included), which
 *    invalidates the stream in DlpPreWrite. It is NOT a mapped writer.
 *
 *  - A process creating its own section (CreateFileMapping/NtCreateSection),
 *    which enters with no file-system request in progress. A writable view of
 *    that section changes bytes with no write IRP, so the stream can no longer
 *    prove an unchanged content interval.
 *
 * Treating the first case as the second made WritableMapped stick on every
 * file a program opened read/write and read buffered (SQLite databases, logs,
 * documents held open by their editor). With it set, no read-deny verdict is
 * ever stored or served, so every untrusted open re-read and re-scanned the
 * unchanged file (~5 scans/s of one 70 MB SQLite file, 2026-11-30).
 */
#ifndef DLP_SECTION_SYNC_H
#define DLP_SECTION_SYNC_H

#define DLP_SECTION_WRITE_PROTECTIONS \
    (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

static __forceinline BOOLEAN
DlpSectionMayWriteWithoutIrp(BOOLEAN WriteAccess, ULONG PageProtection, BOOLEAN FileSystemRequestActive)
{
    if (FileSystemRequestActive) return FALSE;   /* Cache Manager, inside the FS */
    return WriteAccess && (PageProtection & DLP_SECTION_WRITE_PROTECTIONS) != 0;
}
#endif
