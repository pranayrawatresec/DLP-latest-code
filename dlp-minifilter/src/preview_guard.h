/* Preview guard: the shell and the preview hosts never display a sensitive file.
 *
 * Explorer's preview pane runs each preview handler in a surrogate process
 * (prevhost.exe; Windows Media Player's previewer runs in wmprph.exe and
 * Visio's in vpreview.exe). Both the host and Explorer are signed "Microsoft
 * Windows", which the starter reader allowlist trusts, so neither was ever
 * refused a sensitive read and the pane showed classified documents in a
 * window that capture protection does not cover (hold.rs SHELL_HOSTS).
 *
 * Two different processes do the read, depending on the handler:
 *
 *  - File-initialised handlers open the file inside the host. A preview host
 *    has no other job, so it is refused every sensitive read.
 *
 *  - Stream-initialised handlers (the inbox TXT and RTF previewers, Edge's PDF
 *    previewer: the low-integrity ones) never open the file. Explorer opens it
 *    and hands the host a stream, so every byte is read by explorer.exe.
 *    Explorer also reads files to copy them, which must keep working: the copy
 *    engine (CopyFile/CopyFile2) marks its source open, and the kernel reports
 *    that through IoCheckFileObjectOpenedAsCopySource (Windows 10 2004+). Any
 *    other Explorer read of a sensitive file -- preview stream, thumbnail,
 *    property handler -- is refused. Where the kernel cannot tell a copy
 *    (older Windows), Explorer is left alone rather than breaking copy.
 *
 * Matching by image NAME is safe here: it can only ever add a restriction, so
 * a tool renamed to explorer.exe gains nothing.
 *
 * Pure: no kernel calls, so tests/preview_guard.c exercises it in user mode.
 */
#ifndef DLP_PREVIEW_GUARD_H
#define DLP_PREVIEW_GUARD_H

#define DLP_PREVIEW_ROLE_NONE  0u
#define DLP_PREVIEW_ROLE_SHELL 1u  /* explorer.exe: preview stream, thumbnails, copy */
#define DLP_PREVIEW_ROLE_HOST  2u  /* a preview-handler surrogate: nothing but previews */

/* One remembered process role. Created == 0 marks a free slot. */
#define DLP_PREVIEW_ROLE_MAX 32
typedef struct _DLP_PREVIEW_ROLE_ENTRY {
    ULONG    Pid;
    ULONG    Role;
    LONGLONG Created;
} DLP_PREVIEW_ROLE_ENTRY;

static __forceinline BOOLEAN
DlpPreviewNameEquals(_In_reads_(Chars) const WCHAR *Leaf, USHORT Chars, _In_z_ const WCHAR *Name)
{
    USHORT i;
    for (i = 0; i < Chars; ++i) {
        WCHAR a = Leaf[i], b = Name[i];
        if (b == L'\0') return FALSE;
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
        if (a != b) return FALSE;
    }
    return Name[Chars] == L'\0';
}

/* Role of a process from its full image path (any form: NT device path or
 * Win32 path; only the final component is used). */
static __forceinline ULONG
DlpPreviewRoleOfImage(_In_reads_(Chars) const WCHAR *Path, USHORT Chars)
{
    static const WCHAR *const hosts[] = { L"prevhost.exe", L"wmprph.exe", L"vpreview.exe" };
    USHORT start = Chars;
    ULONG i;
    while (start > 0 && Path[start - 1] != L'\\' && Path[start - 1] != L'/') --start;
    if (DlpPreviewNameEquals(Path + start, (USHORT)(Chars - start), L"explorer.exe"))
        return DLP_PREVIEW_ROLE_SHELL;
    for (i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i)
        if (DlpPreviewNameEquals(Path + start, (USHORT)(Chars - start), hosts[i]))
            return DLP_PREVIEW_ROLE_HOST;
    return DLP_PREVIEW_ROLE_NONE;
}

/* Whether this open must be classified at all. A copy-source open by the shell
 * is the copy engine and is never touched; neither is the shell where copy
 * cannot be recognised. */
static __forceinline BOOLEAN
DlpPreviewGuardApplies(ULONG Role, BOOLEAN CopyKnown, BOOLEAN CopySource)
{
    if (Role == DLP_PREVIEW_ROLE_HOST) return TRUE;
    if (Role == DLP_PREVIEW_ROLE_SHELL) return CopyKnown && !CopySource;
    return FALSE;
}

/* Refuse only a POSITIVE sensitive match: a fail-safe verdict (unreadable,
 * timeout, no bundle yet) must never stop Explorer opening ordinary files. */
static __forceinline BOOLEAN
DlpPreviewGuardDeny(ULONG Role, BOOLEAN CopyKnown, BOOLEAN CopySource, BOOLEAN Positive)
{
    return Positive && DlpPreviewGuardApplies(Role, CopyKnown, CopySource);
}
#endif
