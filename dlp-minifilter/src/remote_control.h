/* Bounded, separately versioned remote read-policy contract. Also exercised by
 * native user-mode tests; no user pointers or dynamic allocation in this file. */
#ifndef DLP_REMOTE_CONTROL_H
#define DLP_REMOTE_CONTROL_H

#define DLP_REMOTE_VERSION 0x52766d44u
#define DLP_REMOTE_PROTOCOL_V1 1u
#define DLP_REMOTE_PROTOCOL_V2 2u
#define DLP_REMOTE_PROTOCOL 3u
#define DLP_REMOTE_QUERY 0u
#define DLP_REMOTE_REPLACE 1u
#define DLP_REMOTE_OFF 0u
#define DLP_REMOTE_ENFORCE 1u
#define DLP_REMOTE_AUDIT 2u
#define DLP_REMOTE_SCOPE_DIRECTORIES 0u
#define DLP_REMOTE_SCOPE_ALL_FILES 1u
#define DLP_REMOTE_UNKNOWN_BLOCK 0u
#define DLP_REMOTE_UNKNOWN_AUDIT 1u
#define DLP_REMOTE_MAX_SESSIONS 64u
#define DLP_REMOTE_MAX_PROCESSES 128u
#define DLP_REMOTE_MAX_ROOTS 16u
#define DLP_REMOTE_ROOT_CHARS 512u

typedef struct _DLP_REMOTE_SESSION {
    ULONG SessionId;
    ULONG Reserved;
    ULONGLONG LogonId; /* WTS inventory identity; zero means unknown, never an allow grant */
} DLP_REMOTE_SESSION;

typedef struct _DLP_REMOTE_PROCESS {
    ULONG ProcessId;
    ULONG Reserved;
    ULONGLONG Created; /* GetProcessTimes FILETIME / PsGetProcessCreateTimeQuadPart */
} DLP_REMOTE_PROCESS;

/* Retain the exact v1 wire contract for existing scoped agents. */
typedef struct _DLP_REMOTE_UPDATE_V1 {
    ULONG Version;
    ULONG Protocol;
    ULONG Operation;
    ULONG Mode;
    ULONGLONG Generation;
    ULONG SessionCount;
    ULONG RootCount;
    DLP_REMOTE_SESSION Sessions[DLP_REMOTE_MAX_SESSIONS];
    WCHAR Roots[DLP_REMOTE_MAX_ROOTS][DLP_REMOTE_ROOT_CHARS];
} DLP_REMOTE_UPDATE_V1;

typedef struct _DLP_REMOTE_UPDATE_V2 {
    ULONG Version;
    ULONG Protocol;
    ULONG Operation;
    ULONG Mode;
    ULONGLONG Generation;
    ULONG SessionCount;
    ULONG RootCount;
    ULONG Scope;
    ULONG UnknownAction;
    DLP_REMOTE_SESSION Sessions[DLP_REMOTE_MAX_SESSIONS];
    WCHAR Roots[DLP_REMOTE_MAX_ROOTS][DLP_REMOTE_ROOT_CHARS];
} DLP_REMOTE_UPDATE_V2;

typedef struct _DLP_REMOTE_UPDATE {
    ULONG Version;
    ULONG Protocol;
    ULONG Operation;
    ULONG Mode;
    ULONGLONG Generation;
    ULONG SessionCount;
    ULONG RootCount;
    ULONG Scope;
    ULONG UnknownAction;
    ULONG ProcessCount;
    ULONG Reserved;
    DLP_REMOTE_SESSION Sessions[DLP_REMOTE_MAX_SESSIONS];
    WCHAR Roots[DLP_REMOTE_MAX_ROOTS][DLP_REMOTE_ROOT_CHARS];
    DLP_REMOTE_PROCESS Processes[DLP_REMOTE_MAX_PROCESSES];
} DLP_REMOTE_UPDATE;

typedef struct _DLP_REMOTE_ACK {
    ULONG Version;
    ULONG Protocol;
    ULONG Status;
    ULONG Mode;
    ULONGLONG Generation;
    ULONG SessionCount;
    ULONG RootCount;
    ULONG Scope;
    ULONG UnknownAction;
    ULONG ProcessCount;
    ULONG Reserved;
} DLP_REMOTE_ACK;

#define DLP_REMOTE_ACK_V1_BYTES 32u
#define DLP_REMOTE_ACK_V2_BYTES 40u
C_ASSERT(sizeof(DLP_REMOTE_SESSION) == 16);
C_ASSERT(sizeof(DLP_REMOTE_PROCESS) == 16);
C_ASSERT(sizeof(DLP_REMOTE_UPDATE_V1) == 17440);
C_ASSERT(sizeof(DLP_REMOTE_UPDATE_V2) == 17448);
C_ASSERT(sizeof(DLP_REMOTE_UPDATE) == 19504);
C_ASSERT(sizeof(DLP_REMOTE_ACK) == 48);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, Generation) == 16);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, Scope) == 32);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, UnknownAction) == 36);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, ProcessCount) == 40);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, Sessions) == 48);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, Roots) == 1072);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_UPDATE, Processes) == 17456);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_ACK, Scope) == DLP_REMOTE_ACK_V1_BYTES);
C_ASSERT(FIELD_OFFSET(DLP_REMOTE_ACK, ProcessCount) == DLP_REMOTE_ACK_V2_BYTES);

/* The caller first copies the full wire input into an allocation of sizeof
 * DLP_REMOTE_UPDATE. Normalize only a recognized protocol with its exact size;
 * otherwise offsets must never be guessed. memmove supports the v1 overlap. */
static __inline BOOLEAN DlpRemoteNormalize(DLP_REMOTE_UPDATE *Update, ULONG InputBytes)
{
    ULONG sessionsOffset, rootsOffset;
    if (Update->Version != DLP_REMOTE_VERSION) return FALSE;
    if (Update->Protocol == DLP_REMOTE_PROTOCOL)
        return InputBytes == sizeof(DLP_REMOTE_UPDATE);
    if (Update->Protocol == DLP_REMOTE_PROTOCOL_V1 && InputBytes == sizeof(DLP_REMOTE_UPDATE_V1)) {
        sessionsOffset = FIELD_OFFSET(DLP_REMOTE_UPDATE_V1, Sessions);
        rootsOffset = FIELD_OFFSET(DLP_REMOTE_UPDATE_V1, Roots);
    } else if (Update->Protocol == DLP_REMOTE_PROTOCOL_V2 && InputBytes == sizeof(DLP_REMOTE_UPDATE_V2)) {
        sessionsOffset = FIELD_OFFSET(DLP_REMOTE_UPDATE_V2, Sessions);
        rootsOffset = FIELD_OFFSET(DLP_REMOTE_UPDATE_V2, Roots);
    } else return FALSE;
    RtlMoveMemory(Update->Roots, (const UCHAR *)Update + rootsOffset, sizeof(Update->Roots));
    RtlMoveMemory(Update->Sessions, (const UCHAR *)Update + sessionsOffset, sizeof(Update->Sessions));
    if (Update->Protocol == DLP_REMOTE_PROTOCOL_V1) {
        Update->Scope = DLP_REMOTE_SCOPE_DIRECTORIES;
        Update->UnknownAction = DLP_REMOTE_UNKNOWN_BLOCK;
    }
    Update->Protocol = DLP_REMOTE_PROTOCOL;
    Update->ProcessCount = 0;
    Update->Reserved = 0;
    RtlZeroMemory(Update->Processes, sizeof(Update->Processes));
    return TRUE;
}

static __inline BOOLEAN DlpRemoteLegacyProcessesRepresentable(ULONG Protocol, ULONG ProcessCount)
{
    return Protocol == DLP_REMOTE_PROTOCOL || ProcessCount == 0;
}

static __inline BOOLEAN DlpRemoteV1Representable(ULONG Mode, ULONG Scope, ULONG UnknownAction)
{
    /* Off has no restricted sessions or roots and no active scope/action.
     * An old client can truthfully observe that disabled state. */
    return Mode == DLP_REMOTE_OFF ||
        (Scope == DLP_REMOTE_SCOPE_DIRECTORIES && UnknownAction == DLP_REMOTE_UNKNOWN_BLOCK);
}

/* Classifiers always retain UNKNOWN as unresolved. Only the enforcement
 * decision changes for the explicitly selected audit-unknown policy. */
static __inline BOOLEAN DlpRemoteShouldDeny(ULONG Mode, ULONG UnknownAction, BOOLEAN Positive)
{
    return Mode == DLP_REMOTE_ENFORCE && (Positive || UnknownAction == DLP_REMOTE_UNKNOWN_BLOCK);
}

static __inline ULONG DlpRemoteRootLength(const WCHAR *Root)
{
    ULONG i;
    for (i = 0; i < DLP_REMOTE_ROOT_CHARS; ++i) {
        if (Root[i] == L'\0') return i;
    }
    return 0; /* no terminator: reject, never silently truncate */
}

static __inline BOOLEAN DlpRemoteRootValid(const WCHAR *Root)
{
    static const WCHAR prefix[] = L"\\Device\\";
    ULONG n = DlpRemoteRootLength(Root), i, segment = 8;
    BOOLEAN volumeEnded = FALSE;
    if (n < 11 || Root[n - 1] == L'\\') return FALSE;
    for (i = 0; i < 8; ++i) {
        WCHAR c = Root[i], want = prefix[i];
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        if (want >= L'A' && want <= L'Z') want += L'a' - L'A';
        if (c != want) return FALSE;
    }
    for (i = 8; i <= n; ++i) {
        WCHAR c = Root[i];
        if (c == L':' || c == L'/' || c == L'*' || c == L'?' || (c != 0 && c < 32)) return FALSE;
        if (c == L'\\' || c == 0) {
            ULONG count = i - segment;
            if (count == 0 || (count == 1 && Root[segment] == L'.') ||
                (count == 2 && Root[segment] == L'.' && Root[segment + 1] == L'.')) return FALSE;
            if (c == L'\\') volumeEnded = TRUE;
            segment = i + 1;
        }
    }
    return volumeEnded; /* never accept \\Device\\Volume as a protected root */
}

static __inline BOOLEAN DlpRemoteSessionMatches(const DLP_REMOTE_SESSION *Entry,
                                                ULONG SessionId)
{
    /* Restrictions cover the visible session, including RunAs/secondary-logon
     * processes whose AuthenticationId differs from the WTS user's token. A
     * stale session entry may remain restrictive until safe inventory replaces
     * it; an identity mismatch must never authorize exposed desktop data. */
    return SessionId != 0 && Entry->SessionId == SessionId;
}

static __inline BOOLEAN DlpRemoteProcessMatches(const DLP_REMOTE_PROCESS *Entry,
                                                ULONG ProcessId, ULONGLONG Created)
{
    /* PID alone is never an identity: a recycled PID must not restrict an
     * unrelated service. No blanket restriction on session zero or SYSTEM. */
    return ProcessId > 4 && Created != 0 && Entry->ProcessId == ProcessId && Entry->Created == Created;
}

static __inline BOOLEAN DlpRemoteRequestorMatches(const DLP_REMOTE_UPDATE *Update,
                                                ULONG SessionId, ULONG ProcessId, ULONGLONG Created)
{
    ULONG i;
    if (Update->Mode == DLP_REMOTE_OFF) return FALSE;
    for (i = 0; i < Update->ProcessCount; ++i) {
        if (DlpRemoteProcessMatches(&Update->Processes[i], ProcessId, Created)) return TRUE;
    }
    for (i = 0; i < Update->SessionCount; ++i) {
        if (DlpRemoteSessionMatches(&Update->Sessions[i], SessionId)) return TRUE;
    }
    return FALSE;
}

static __inline BOOLEAN DlpRemoteGenerationNew(ULONGLONG Requested, ULONGLONG Applied)
{
    return Requested != 0 && Requested > Applied;
}

static __inline BOOLEAN DlpRemoteGroupGrants(ULONG Attributes)
{
    return (Attributes & 0x00000004u) != 0 && (Attributes & 0x00000010u) == 0;
}

static __inline BOOLEAN DlpRemoteAuditEmit(LONG Previous, LONG Mask, BOOLEAN Reported)
{
    return (Previous & Mask) == 0 && !Reported;
}

static __inline BOOLEAN DlpRemotePrefixBoundary(USHORT RootBytes, const WCHAR *Path, USHORT PathBytes)
{
    return RootBytes <= PathBytes && (RootBytes == PathBytes ||
        Path[RootBytes / sizeof(WCHAR)] == L'\\' || Path[RootBytes / sizeof(WCHAR)] == L':');
}

static __inline BOOLEAN DlpRemoteUpdateValid(const DLP_REMOTE_UPDATE *Update)
{
    ULONG i, j;
    if (Update->Version != DLP_REMOTE_VERSION || Update->Protocol != DLP_REMOTE_PROTOCOL ||
        Update->Operation != DLP_REMOTE_REPLACE || Update->Mode > DLP_REMOTE_AUDIT ||
        Update->Generation == 0 || Update->SessionCount > DLP_REMOTE_MAX_SESSIONS ||
        Update->RootCount > DLP_REMOTE_MAX_ROOTS || Update->Scope > DLP_REMOTE_SCOPE_ALL_FILES ||
        Update->UnknownAction > DLP_REMOTE_UNKNOWN_AUDIT || Update->Reserved != 0 ||
        Update->ProcessCount > DLP_REMOTE_MAX_PROCESSES) return FALSE;
    if (Update->Mode == DLP_REMOTE_OFF && (Update->SessionCount != 0 || Update->RootCount != 0 ||
        Update->ProcessCount != 0)) return FALSE;
    if (Update->Scope == DLP_REMOTE_SCOPE_ALL_FILES && Update->RootCount != 0) return FALSE;
    if (Update->Mode != DLP_REMOTE_OFF && Update->Scope == DLP_REMOTE_SCOPE_DIRECTORIES &&
        Update->RootCount == 0) return FALSE;
    for (i = 0; i < Update->SessionCount; ++i) {
        if (Update->Sessions[i].SessionId == 0 || Update->Sessions[i].SessionId == 0xffffffffu ||
            Update->Sessions[i].Reserved != 0) return FALSE;
        for (j = 0; j < i; ++j) {
            if (Update->Sessions[j].SessionId == Update->Sessions[i].SessionId) return FALSE;
        }
    }
    for (i = 0; i < Update->ProcessCount; ++i) {
        if (Update->Processes[i].ProcessId <= 4 || Update->Processes[i].ProcessId == 0xffffffffu ||
            Update->Processes[i].Created == 0 || Update->Processes[i].Reserved != 0) return FALSE;
        for (j = 0; j < i; ++j) {
            if (Update->Processes[j].ProcessId == Update->Processes[i].ProcessId) return FALSE;
        }
    }
    for (i = 0; i < Update->RootCount; ++i) {
        if (!DlpRemoteRootValid(Update->Roots[i])) return FALSE;
    }
    return TRUE;
}

/* A legacy out-of-scope ALLOW is not evidence that content was inspected. */
static __inline BOOLEAN DlpRemoteCleanReusable(LONG Verdict, LONG ClassifiedClean,
                                               LONG Version, LONG CurrentVersion,
                                               LONG Epoch, LONG CurrentEpoch,
                                               LONG Writing, LONG Mapped, LONG Publishing)
{
    return Verdict == 2 && ClassifiedClean != 0 && Version == CurrentVersion &&
        Epoch == CurrentEpoch && Writing == 0 && Mapped == 0 && Publishing == 0;
}
#endif
