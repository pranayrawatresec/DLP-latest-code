/*++

dlpflt.h  --  DLP filesystem minifilter, shared header.

This header defines the message contract carried over the filter communication
port \DlpFltPort (SPEC section 4). The two message-payload structs
(DLP_SCAN_REQUEST / DLP_SCAN_REPLY) are the ONLY thing shared with the
user-mode client: the Rust agent (dlp-agent/src/kguard) mirrors them with
#[repr(C)]. Keep the two definitions byte-for-byte in sync and bump Version on
any layout change.

The remaining declarations (guarded by _KERNEL_MODE) are internal to the driver
and are consumed by dlpflt.c and comms.c only.

--*/

#ifndef DLPFLT_H
#define DLPFLT_H

/* Base Windows integer/WCHAR types for the shared structs below. In the driver
 * these come from fltKernel.h; a hypothetical user-mode C consumer pulls them
 * from windows.h. (The Rust client does NOT include this header -- it mirrors
 * the structs with #[repr(C)].) */
#ifdef _KERNEL_MODE
#include <fltKernel.h>
#else
#include <windows.h>
#endif

/* ------------------------------------------------------------------------- *
 *  Shared port message contract (SPEC section 4)                            *
 *  Fixed layout; mirrored on the Rust side with #[repr(C)].                 *
 * ------------------------------------------------------------------------- */

/* Wire protocol version. Bump on ANY change to the structs below. */
#define DLP_MSG_VERSION      4
#include "capture_control.h"

/* Verdict values carried in DLP_SCAN_REPLY.Verdict. */
#define DLP_VERDICT_ALLOW    0
#define DLP_VERDICT_BLOCK    1
#define DLP_VERDICT_PENDING  3  /* classification queued; deny/retry, cache nothing */
#define DLP_VERDICT_NOVERDICT 2  /* agent could not classify (no bundle yet): the
                                  * caller fails safe AND seeds NOTHING (never clean) */
#define DLP_VERDICT_RESCAN 5         /* metadata result evicted; request bytes */
#define DLP_VERDICT_STABLE_UNKNOWN 4 /* UNKNOWN; native lease requires v2 invalidation */

/* Scan reason carried in DLP_SCAN_REQUEST.Reserved (repurposed as "Reason";
 * NO wire layout change -- offset 4 was already an unused reserved ULONG that
 * the Rust mirror declares and size-locks). Backward compatible: an old client
 * ignores Reserved (still scores + replies), and Reason==0 is the legacy value.
 *   WRITE = the original write/quarantine scan (the old zero value of Reserved)
 *   READ  = a read-deny classify scan (an exfil-channel PID is reading a file;
 *           a BLOCK reply makes the driver deny the read / the mapping).      */
#define DLP_REASON_WRITE     0
#define DLP_REASON_READ      1
#define DLP_REASON_BLUETOOTH 2
#define DLP_REASON_READ_CACHED 3 /* unchanged stream; whole hash, no payload */
#define DLP_REASON_REMOTE_READ 4
#define DLP_REASON_REMOTE_AUDIT 5
#define DLP_REASON_REMOTE_CACHED 6
#define DLP_REASON_REMOTE_AUDIT_CACHED 7
#define DLP_REASON_REMOTE_DENY_SENSITIVE 0x100u
#define DLP_REASON_REMOTE_DENY_UNKNOWN 0x101u
#define DLP_REASON_REMOTE_WOULD_SENSITIVE 0x102u
#define DLP_REASON_REMOTE_WOULD_UNKNOWN 0x103u
#define DLP_REASON_REMOTE_SCOPE_UNKNOWN 0x104u
#define DLP_REASON_REMOTE_IDENTITY_UNKNOWN 0x105u
#define DLP_INSPECTION_VERSION 0x49706c44u
typedef struct _DLP_INSPECTION_PROTOCOL { ULONG Version; ULONG Protocol; } DLP_INSPECTION_PROTOCOL;
#define DLP_READ_CHANGE_VERSION 0x4d706c44u
typedef struct _DLP_READ_CHANGE { ULONG Version; ULONG Phase; ULONG Policy; ULONG Reserved; } DLP_READ_CHANGE;

#define DLP_BLUETOOTH_VERSION 0x42706c44u
#define DLP_BLUETOOTH_PROTOCOL 1u
typedef struct _DLP_BLUETOOTH_POLICY {
    ULONG Version;
    ULONG Protocol;
    ULONG Mode; /* 0 off, 1 enforce, 2 monitor */
} DLP_BLUETOOTH_POLICY, *PDLP_BLUETOOTH_POLICY;

/* Max path length (in WCHARs) carried inline in a scan request. Paths longer
 * than this are truncated by the driver; the truncation is flagged so the
 * service can fail-safe. 512 WCHARs comfortably covers a \Device\... name. */
#define DLP_MAX_PATH_CHARS   512

/* Max bytes of file content carried inline after the request header (v2).
 * The driver reads the stream IN-KERNEL (it is already inside the FS stack, so
 * there is no sharing conflict against a process that holds the file locked)
 * and appends up to this many bytes to the scan request. Files larger than the
 * cap are truncated to the first DLP_MAX_CONTENT bytes and flagged Truncated;
 * the service fingerprints exactly the bytes it receives. 4 MiB. */
#define DLP_MAX_CONTENT      (4 * 1024 * 1024)

/* ------------------------------------------------------------------------- *
 *  Shared scan-scope config contract (user -> kernel, Tier-1 extension)     *
 *                                                                           *
 *  Sent user->kernel via FilterSendMessage and received by the driver's     *
 *  message-notify callback (comms.c). It widens the driver from             *
 *  removable-only to also inspecting fixed-volume WATCH PATHS and network    *
 *  (SMB) volumes. It is CONFIG, not file content: watch prefixes describe    *
 *  WHERE to look, never WHAT was found -- the "no content over the port"     *
 *  invariant (path + metadata only for verdicts) is unchanged.              *
 *                                                                           *
 *  This message has its OWN version (DLP_CONFIG_VERSION), independent of     *
 *  DLP_MSG_VERSION which governs the kernel->user scan request/reply. The    *
 *  scan request/reply layout is frozen (mirrored in the Rust kguard and     *
 *  size-locked there); do NOT bump DLP_MSG_VERSION for this addition.        *
 * ------------------------------------------------------------------------- */

/* Config-message version. Bump on any DLP_CONFIG layout change. */
#define DLP_CONFIG_VERSION   1

/* Maximum number of watch prefixes carried in one config message. */
#define DLP_MAX_WATCH        16

/* Maximum length (in WCHARs) of one watch prefix, e.g. \Users\alice\OneDrive. */
#define DLP_WATCH_PATH_CHARS 260

#pragma pack(push, 8)

#include "remote_control.h"
#include "read_policy.h"

/* Kernel -> user: "please score this file". Fixed header FOLLOWED IN THE SAME
 * message buffer by ContentLength bytes of file content (v2).
 *
 * The driver reads the stream in-kernel (from inside the FS stack, offset 0,
 * up to DLP_MAX_CONTENT bytes) and ships those bytes so the service can
 * fingerprint them WITHOUT re-opening the file -- a re-open races the copier's
 * exclusive CLEANUP lock and hits a sharing violation. Path is retained for
 * logging / incident correlation only; it is NOT how the content is obtained.
 *
 * Message layout in the sender buffer:
 *   [DLP_SCAN_REQUEST header][ContentLength bytes of file content]
 * Total sender size = sizeof(DLP_SCAN_REQUEST) + ContentLength. */
typedef struct _DLP_SCAN_REQUEST {
    ULONG     Version;                    /* = DLP_MSG_VERSION (= 3)          */
    ULONG     Reserved;                   /* alignment / future flags         */
    ULONGLONG FileId;                     /* correlation id (per request)     */
    ULONG     ProcessId;                  /* requestor PID (for the reviewer) */
    USHORT    PathLength;                 /* valid bytes in Path (<= sizeof)  */
    USHORT    Pad;                        /* explicit padding (keep 8-align)  */
    WCHAR     Path[DLP_MAX_PATH_CHARS];   /* NT device path, NOT NUL-required */
    ULONG     ContentLength;              /* bytes of content that FOLLOW this
                                           * header (<= DLP_MAX_CONTENT; may 0)*/
    ULONG     Truncated;                  /* 1 if the file exceeded the cap
                                           * (content is the first cap bytes) */
    UCHAR     ContentHash[32];             /* whole stream when HashComplete */
    ULONGLONG FileSize;
    ULONG     HashComplete;
    ULONG     HashPad;
} DLP_SCAN_REQUEST, *PDLP_SCAN_REQUEST;

/* User -> kernel: the verdict for a given FileId. */
typedef struct _DLP_SCAN_REPLY {
    ULONGLONG FileId;                     /* echoes the request FileId        */
    ULONG     Verdict;                    /* DLP_VERDICT_ALLOW | _BLOCK       */
} DLP_SCAN_REPLY, *PDLP_SCAN_REPLY;

/* User -> kernel: scan-scope configuration (Tier-1 extension). Pinned layout,
 * mirrored on the Rust side with #[repr(C)] and size-locked. Field order +
 * natural alignment give a stable 8368-byte struct:
 *   Version(4) ScanFixed(4) ScanNetwork(4) WatchCount(4)          @  0..16
 *   WatchLen[16] (USHORT*16 = 32)                                 @ 16..48
 *   Watch[16][260] (WCHAR = 16*260*2 = 8320)                      @ 48..8368
 * All members are <= 4-byte aligned, so #pragma pack(8) adds no padding.
 *
 * Empty config (WatchCount == 0, ScanFixed == 0) == today's removable-only
 * behavior (backward compatible): fixed volumes are not attached, network
 * volumes are attached only if ScanNetwork is set. */
typedef struct _DLP_CONFIG {
    ULONG  Version;                              /* = DLP_CONFIG_VERSION       */
    ULONG  ScanFixed;                            /* bool: inspect fixed watch  */
    ULONG  ScanNetwork;                          /* bool: inspect SMB volumes  */
    ULONG  WatchCount;                           /* active prefixes (<= 16)    */
    USHORT WatchLen[DLP_MAX_WATCH];              /* wchar length of each prefix*/
    WCHAR  Watch[DLP_MAX_WATCH][DLP_WATCH_PATH_CHARS]; /* case-insensitive      */
} DLP_CONFIG, *PDLP_CONFIG;

/* ------------------------------------------------------------------------- *
 *  Exfil-channel PID set (user -> kernel; read-deny feature, read-deny-LLD)  *
 *                                                                           *
 *  The AGENT owns the definition of "exfil channel" (a remote-access tool by *
 *  signature, OR a process holding a live non-local TCP connection) because  *
 *  signature + connection-table correlation is trivial in user mode. It      *
 *  pushes the resulting PID set here on a short interval; the driver's        *
 *  DlpPreRead consults it to decide whether to content-inspect + deny a read. *
 *  Full-replace each message. Its OWN version, independent of DLP_MSG_VERSION *
 *  and DLP_CONFIG_VERSION.                                                    *
 * ------------------------------------------------------------------------- */

/* Exfil-set message version. This doubles as a MAGIC that discriminates the
 * message from DLP_CONFIG (whose first ULONG is DLP_CONFIG_VERSION == 1) on the
 * shared port: the message-notify callback branches on the first ULONG, so this
 * MUST NOT collide with any DLP_CONFIG_VERSION. ("DlpX" bytes). */
#define DLP_EXFIL_VERSION    0x58706C44u   /* 'D''l''p''X' */
/* Max PIDs carried in one full-replace update. */
#define DLP_EXFIL_MSG_MAX    1024

#define DLP_READER_VERSION   0x52706C44u
typedef struct _DLP_READER_GRANT {
    ULONG Pid;
    ULONG Reserved;
    ULONGLONG Created; /* GetProcessTimes / PsGetProcessCreateTimeQuadPart */
} DLP_READER_GRANT, *PDLP_READER_GRANT;
typedef struct _DLP_READER_UPDATE {
    ULONG Version;
    ULONG Allowlist;
    ULONG Count;
    ULONG Reserved;
    DLP_READER_GRANT Grants[DLP_EXFIL_MSG_MAX];
} DLP_READER_UPDATE, *PDLP_READER_UPDATE;

/* User -> kernel: the current set of exfil-channel PIDs. */
typedef struct _DLP_EXFIL_UPDATE {
    ULONG Version;                        /* = DLP_EXFIL_VERSION                 */
    ULONG Count;                          /* valid entries (<= DLP_EXFIL_MSG_MAX)*/
    ULONG Pids[DLP_EXFIL_MSG_MAX];        /* the exfil-channel PIDs              */
} DLP_EXFIL_UPDATE, *PDLP_EXFIL_UPDATE;

/* Remote-session (RDP) read-deny. The agent pushes the set of REMOTE (RDP) session
 * IDs rather than the PIDs inside them. A session is remote for its whole lifetime,
 * so a brand-new process in an already-flagged RDP session is denied IMMEDIATELY --
 * this closes the launch-to-flag race the per-PID push leaves open (a fast reader
 * like a browser's PDF renderer reads before the ~2 s PID push can flag its PID).
 * First ULONG is DLP_SESSION_VERSION; MUST NOT collide with DLP_CONFIG_VERSION (1),
 * DLP_EXFIL_VERSION, or DLP_DRAIN_VERSION. ("DlpS" bytes). */
#define DLP_SESSION_VERSION  0x53706C44u   /* 'D''l''p''S' */
#define DLP_MAX_SESSIONS     64

/* User -> kernel: the current set of remote (RDP) session IDs. */
typedef struct _DLP_SESSION_UPDATE {
    ULONG Version;                        /* = DLP_SESSION_VERSION               */
    ULONG Count;                          /* valid entries (<= DLP_MAX_SESSIONS) */
    ULONG Sessions[DLP_MAX_SESSIONS];     /* remote (RDP) session IDs            */
} DLP_SESSION_UPDATE, *PDLP_SESSION_UPDATE;

/* Read-deny AUDIT drain. The guard sends a request whose first ULONG is
 * DLP_DRAIN_VERSION; the driver replies (output buffer) with buffered cache-hit
 * deny events. Distinct from DLP_CONFIG_VERSION (1) and DLP_EXFIL_VERSION. */
#define DLP_DRAIN_VERSION    0x796E6544u   /* 'D''e''n''y' */
#define DLP_DENYRING_MAX     256

/* One denied (process, file) event captured on the hot path; drained by the guard. */
typedef struct _DLP_DENY_EVENT {
    ULONG     Pid;
    ULONG     Reason;                       /* DLP_REASON_*                        */
    ULONGLONG FileId;
} DLP_DENY_EVENT, *PDLP_DENY_EVENT;

/* Drain reply written into the guard's output buffer:
 * [ULONG Count][ULONG Dropped][DLP_DENY_EVENT Events[Count]]. */
typedef struct _DLP_DENY_DRAIN_REPLY {
    ULONG          Count;
    ULONG          Dropped;
    DLP_DENY_EVENT Events[DLP_DENYRING_MAX];
} DLP_DENY_DRAIN_REPLY, *PDLP_DENY_DRAIN_REPLY;

#pragma pack(pop)


/* ------------------------------------------------------------------------- *
 *  Internal driver declarations (kernel only)                               *
 * ------------------------------------------------------------------------- */
#ifdef _KERNEL_MODE

/* Communication port name (SPEC 2.3). Secured to Admin/SYSTEM, max 1 conn. */
#define DLP_PORT_NAME        L"\\DlpFltPort"

/* Fail mode (SPEC 2.3): what to do when the service is absent / times out.
 *   0 = allow + audit (machine stays usable; recommended for general use)
 *   1 = block         (fail-secure; recommended for classified sites)     */
#define DLP_FAILMODE_ALLOW   0
#define DLP_FAILMODE_BLOCK   1

/* How long the kernel waits for a user-mode verdict before applying FailMode
 * (relative 100ns units; 10 seconds). Bounded so a wedged/hung service can
 * never hang a file close indefinitely. Retained for back-compat; the runtime
 * path now derives its timeout from DLP_REPLY_TIMEOUT_MS via DlpMakeTimeoutMs
 * (item 6: clamp the ms input before the LONGLONG multiply). */
#define DLP_REPLY_TIMEOUT_100NS  (-10LL * 1000LL * 1000LL * 10LL)

/* IPC reply timeout, in milliseconds (item 6). Default 500 ms; DlpMakeTimeoutMs
 * clamps to DLP_REPLY_TIMEOUT_MS_CEILING so the 100ns multiply cannot overflow
 * and a wedged agent can never pin a file close for longer than the ceiling. */
#define DLP_REPLY_TIMEOUT_MS          500u
#define DLP_REPLY_TIMEOUT_MS_CEILING  60000u   /* 60 s hard ceiling */

/* Wait for the agent to hold a sensitive reader before its read is released.
 * The first hold in a process starts a helper, loads the capture module into it
 * and verifies the result: about 2-3 s measured on a development host, longer
 * in a VM. A 2 s wait made every first open of a sensitive file in a new
 * application fail closed. The agent bounds its own work below this
 * (capture/windows.rs), so a reply normally beats the timeout; a missing reply
 * still denies the read. Later reads in a held process do not wait. */
#define DLP_CAPTURE_OBSERVE_TIMEOUT_MS 20000u

/* After repeated IPC timeouts, apply failure policy between bounded recovery
 * probes. Never latch the scanner out permanently: a healthy idle receive
 * cannot produce the live reply needed to recover until we send a new request. */
#define DLP_BREAKER_THRESHOLD    8
#define DLP_BREAKER_RETRY_100NS   (2ULL * 1000 * 10000)
#include "breaker.h"
#include "native_unknown.h"
#include "section_sync.h"
#include "preview_guard.h"
#include "inspection_cache.h"

/* Known-bad content-hash fast path (item 10). Bounded ring of SHA-256 digests
 * of content that the agent BLOCKED; a later copy of the same bytes blocks in
 * kernel with no user-mode round-trip. Cleared implicitly by the epoch stamp. */
#define DLP_BADHASH_MAX          256
#define DLP_SHA256_LEN           32

/* Stream-context pool tag ('DlpS' -> 'SplD' on a little-endian dump). */
#define DLP_STREAM_CONTEXT_TAG   'SplD'
#define DLP_INSTANCE_CONTEXT_TAG 'IplD'
#define DLP_HANDLE_CONTEXT_TAG   'HplD'
#define DLP_GENERAL_TAG          'GplD'

/* Per-stream state (SPEC 2.2). Allocated from NonPagedPoolNx. A stream becomes
 * a scan candidate when opened for write; WRITE marks it Dirty; CLEANUP
 * inspects a dirty candidate exactly once. */
typedef struct _DLP_STREAM_CONTEXT {
    KSPIN_LOCK InspectionLock;
    DLP_INSPECTION_CACHE Inspection;
    volatile LONG ContentVersion;
    volatile LONG VerdictVersion;
    volatile LONG WritesInFlight;
    volatile LONG WritableMapped;
    volatile LONG WriteCandidate;   /* opened with write access             */
    volatile LONG Dirty;            /* data written, or renamed-in          */
    volatile LONG Inspected;        /* CLEANUP already handled this stream  */
    volatile LONG Epoch;            /* gDlpData.Epoch snapshot (item 4)     */
    /* Read-deny per-open verdict cache (DlpPreRead). A file transfer issues many
     * reads on ONE open; we classify the content ONCE and cache the verdict here
     * so every subsequent read of the same open is an O(1) branch (no re-read, no
     * re-up-call). Interlocked. */
    volatile LONG ExfilVerdict;     /* DLP_EXFIL_UNKNOWN | _DENY | _ALLOW */
    /* Remote authorization has its own verdict slots. A remote-only protected
     * root must never turn a later local/out-of-legacy-scope read into a deny. */
    volatile LONG RemoteVerdict;
    volatile LONG RemotePositive;
    volatile LONG RemoteEpoch;
    volatile LONG RemoteClassifiedClean;
    volatile LONG CaptureVerdict;
    volatile LONG CapturePositive;
    volatile LONG CaptureEpoch;
    volatile LONG CaptureVersion;
    volatile LONG CaptureClassifiedClean;
    /* Exact ML-result publication generation used by this classification. */
    LONG64 CaptureGeneration;
    volatile LONG CaptureImmutable; /* 0 none, 1 pending, 2 committed share-deny lease */
    /* Read-deny cache-coherence gate. Set once when a write to this stream evicts
     * the file's cached read-deny verdict; re-armed (0) by the classifier after it
     * re-scores the new content. Ensures a file cached CLEAN then overwritten with
     * sensitive content is re-classified, not served the stale verdict. */
    volatile LONG WriteEvicted;
    /* Did the cached DENY come from a POSITIVE (sensitive-content) match, as opposed
     * to a fail-safe deny (OOM / unreadable / up-call failure)? The OPEN-deny
     * (DlpPostCreate -> FltCancelFileOpen) may cancel a create ONLY on a positive
     * match (never on empty/new/unparseable files, #4 scoping), so it must know the
     * positiveness of a verdict served from cache (step B) too -- otherwise every
     * repeat open of an already-classified sensitive file slips past the open-deny
     * (positive defaults FALSE) and re-opens the delegate-read window. Set alongside
     * ExfilVerdict=_DENY; cleared to 0 when the verdict is evicted to _UNKNOWN. */
    volatile LONG BluetoothVerdict;
    volatile LONG BluetoothPositive;
    volatile LONG BluetoothEpoch;
    volatile LONG ExfilPositive;
    /* Native binaries remain UNKNOWN when extraction cannot inspect them.
     * Memoize that result for this stream/version/epoch/extension, rather than
     * rescanning the same DLL at every runtime read. Apply failure policy on
     * every hit; never convert UNKNOWN into a clean or positive verdict. */
    volatile LONG NativeUnknownKind;
    volatile LONG NativeUnknownVersion;
    volatile LONG NativeUnknownEpoch;
    /* Windows-file safety (read_policy.h): DLP_OS_FILE_* for this stream, valid
     * while OsFileVersion == ContentVersion + 1 (0 = not yet determined). Set by
     * the classifier; read by the cache-only section path, which must not query
     * names or security. */
    volatile LONG OsFileClass;
    volatile LONG OsFileVersion;
    /* NOTE: repeat-deny audit dedup is NOT here — a stream context is shared across
     * every open of a file, so it cannot count distinct opens/processes. That lives
     * in the per-open DLP_HANDLE_CONTEXT (DenyReported) instead. */
} DLP_STREAM_CONTEXT, *PDLP_STREAM_CONTEXT;

/* DLP_STREAM_CONTEXT.ExfilVerdict states. */
#define DLP_EXFIL_UNKNOWN   0       /* not yet classified for this open          */
#define DLP_EXFIL_DENY      1       /* sensitive -> deny reads by an exfil PID    */
#define DLP_EXFIL_ALLOW     2       /* clean -> allow                             */

/* Known-bad content-hash entry (item 10). One SHA-256 of content the agent
 * blocked, stamped with the epoch it was recorded under; a stale-epoch entry is
 * treated as absent (implicit clear on agent reconnect). */
typedef struct _DLP_BADHASH_ENTRY {
    UCHAR Sha[DLP_SHA256_LEN];      /* raw SHA-256 of the shipped bytes      */
    LONG  Epoch;                    /* epoch this entry was inserted under   */
    BOOLEAN Valid;                  /* slot occupied                         */
} DLP_BADHASH_ENTRY, *PDLP_BADHASH_ENTRY;

/* Volume classification recorded at InstanceSetup so CLEANUP can branch
 * cheaply without re-querying the volume (Tier-1 extension). */
#define DLP_VOL_REMOVABLE   1   /* inspect every dirty candidate            */
#define DLP_VOL_NETWORK     2   /* inspect every dirty candidate            */
#define DLP_VOL_FIXED       3   /* inspect only files under a watch prefix  */

/* Per-instance context (Tier-1 extension). One per attached volume; lets the
 * hot CLEANUP path know the volume class without a fresh volume query. */
typedef struct _DLP_INSTANCE_CONTEXT {
    ULONG VolumeClass;              /* DLP_VOL_REMOVABLE | _NETWORK | _FIXED */
    ULONG SectorSize;               /* zero means noncached buffer sizing is unverified */
    ULONG CaptureImmutableSupported; /* fixed local NTFS only in the bounded backend */
} DLP_INSTANCE_CONTEXT, *PDLP_INSTANCE_CONTEXT;

/* Per-OPEN context: one per FILE_OBJECT (stream handle). Unlike DLP_STREAM_CONTEXT
 * (shared across every open of a file), this is unique to a single open — so a
 * cache-served read-deny is audited exactly once per open, and thus once per
 * distinct requesting process/attempt. Solves the repeat-deny undercount where
 * the shared stream-context verdict (step B) served later untrusted opens
 * silently, never reaching the audit ring. */
typedef struct _DLP_HANDLE_CONTEXT {
    volatile LONG DenyReported;     /* 0 -> this open's deny not yet audited */
    volatile LONG CaptureAdmitted;
    ULONG CaptureReaderPid;
    ULONG CaptureReaderSession;
    LONG CaptureOpenEpoch;
    ULONGLONG CaptureReaderCreated;
} DLP_HANDLE_CONTEXT, *PDLP_HANDLE_CONTEXT;

/* ========================================================================= *
 *  Read-deny file-id caches (read-deny-LLD)                                 *
 *                                                                           *
 *  Bounds. Both caches mirror the BadHash ring exactly (bounded, spinlock,  *
 *  epoch-stamped).                                                          *
 * ------------------------------------------------------------------------- */
#define DLP_SENSFILE_MAX         512
/* Known-clean file-id cache (read-deny). Larger than SensFile: an exfil PID
 * (e.g. a browser holding a public connection) opens many innocent files under
 * the watch scope; caching "clean" cross-open bounds the classify up-call load to
 * one call per distinct file instead of one per open. */
#define DLP_CLEANFILE_MAX        4096

/* ---- Read-deny (content-aware exfil-tool read blocking, read-deny-LLD) ---- *
 * Master switch + fail-mode: registry at DriverEntry, then live via            *
 * DLP_READ_POLICY (read_policy.h). Default OFF. */
#define DLP_EXFILREAD_DISABLED   0
#define DLP_EXFILREAD_ENABLED    1
#define DLP_EXFILREAD_MONITOR    2   /* classify + report would-block, but ALLOW  *
                                      * (safe-rollout dry run: measure coverage    *
                                      * before enforcing). Enforce path unchanged. */

/* Kernel exfil-PID table size (holds the agent-pushed set). Bounded, spinlock,
 * epoch — mirrors the BadHash ring. */
#define DLP_EXFIL_MAX            1024
#define DLP_EXFIL_TAG            'XplD'   /* 'DlpX' */

/* One exfil-channel PID (agent-pushed). Epoch-stamped like the BadHash ring so a
 * full-replace bumps the epoch and the old set reads as absent with no walk. */
typedef struct _DLP_EXFIL_ENTRY {
    volatile LONG Pid;          /* exfil-channel PID (0 = empty slot)            */
    LONG          Epoch;        /* gDlpData.ExfilEpoch snapshot at insert        */
    BOOLEAN       Valid;
    ULONGLONG     Created;      /* process incarnation for allowlist grants */
} DLP_EXFIL_ENTRY, *PDLP_EXFIL_ENTRY;

/* One known-sensitive file id (cheapest repeat-read path -- no read, no
 * up-call). Stamped with the CONTENT-policy Epoch (so a policy reload via
 * agent reconnect DOES invalidate cached sensitivity, which is correct for a
 * content verdict). */
typedef struct _DLP_SENSFILE_ENTRY {
    ULONGLONG FileId;           /* FILE_INTERNAL_INFORMATION.IndexNumber         */
    ULONGLONG VolumeId;         /* per-instance discriminator (0 = unknown)      */
    LONG      Epoch;            /* gDlpData.Epoch snapshot (content policy epoch) */
    BOOLEAN   Valid;
} DLP_SENSFILE_ENTRY, *PDLP_SENSFILE_ENTRY;

/* Global driver state. Defined in dlpflt.c; the port fields are managed in
 * comms.c. */
typedef struct _DLP_FLT_DATA {
    PDRIVER_OBJECT DriverObject;
    PFLT_FILTER    Filter;
    EX_PUSH_LOCK CaptureLock;
    DLP_CAPTURE_CONFIG CaptureConfig;
    WCHAR CaptureRegistryPath[512];
    volatile LONG CaptureMode;
    /* Mirrors CaptureConfig.Scope (DLP_CAPTURE_SCOPE_*) so the hot path can
     * test it without CaptureLock, exactly as CaptureMode is read. Published
     * with Mode at every apply site, so the pair is never torn. */
    volatile LONG CaptureScope;
    /* Mirrors CaptureConfig.UnknownAction (DLP_CAPTURE_UNKNOWN_*), published
     * with Mode and Scope for the same reason. */
    volatile LONG CaptureUnknownAction;
    volatile LONG CaptureMaintenance; /* serialized policy/Off transition; no new admission */

    /* Communication port (comms.c). */
    PFLT_PORT      ServerPort;      /* listening port                        */
    PFLT_PORT      ClientPort;      /* the one connected client (max 1)      */

    /* Self-skip (SPEC 2.4): PID of the connected service. Any I/O from this
     * PID is passed through untouched so the service's own file reads never
     * recurse back into us. 0 = no client connected. This IS the AgentPid the
     * tamper-protection ObCallback (item 11) protects. */
    volatile LONG  ServicePid;

    /* Fail mode, read from the service registry key at DriverEntry. */
    ULONG          FailMode;

    /* ---- Hardening state (adapted from the old dlp_mflt driver) ---------- */

    /* Rundown protection around the FltSendMessage up-call (item 2, A4). The
     * send passes &gDlpData.ClientPort (the GLOBAL) so FltCloseClientPort's
     * NULL-on-close unblocks an in-flight send; Unload waits this rundown ONCE,
     * before closing ports / unregistering, so no send outlives the filter. */
    EX_RUNDOWN_REF SendRundown;
    BOOLEAN        SendRundownInit; /* ExInitializeRundownProtection done      */

    /* Policy epoch (item 4, H2). Bumped on every agent (re)connect. A cached
     * verdict / known-bad hash carrying a stale epoch is treated as a miss.
     * Starts at 1; 0 is reserved for "never decided". */
    volatile LONG  Epoch;

    /* IPC failure streak and monotonic deadline for the next recovery probe.
     * RetryAt is 8-aligned by the x64 structure layout for interlocked access. */
    volatile LONG  ConsecutiveTimeouts;
    volatile LONG64 BreakerRetryAt;

    /* Known-bad content-hash table (item 10). Bounded ring, spinlock-guarded.
     * BadHashNext is the next insert slot (ring/LRU eviction). */
    KSPIN_LOCK        BadHashLock;
    DLP_BADHASH_ENTRY BadHash[DLP_BADHASH_MAX];
    LONG              BadHashNext;

    /* Tamper-protection ObRegisterCallbacks handle (item 11). NULL until
     * registered in DriverEntry; ObUnRegisterCallbacks'd first in Unload. */
    PVOID          ObCallbackHandle;

    /* Scan-scope config (comms.c), delivered user->kernel via a DLP_CONFIG
     * message. ConfigValid gates readers; ConfigLock (an ERESOURCE, so
     * acquisition stays at PASSIVE_LEVEL) guards Config for one writer / many
     * readers. Empty/absent => removable-only behavior (back-compat). */
    ERESOURCE      ConfigLock;      /* guards Config; PASSIVE-level primitive */
    BOOLEAN        ConfigLockInit;  /* ConfigLock was ExInitializeResourceLite'd */
    volatile LONG  ConfigValid;     /* a valid DLP_CONFIG has been stored     */
    DLP_CONFIG     Config;          /* watch prefixes + ScanFixed/ScanNetwork */

    /* ---- Read-deny file-id caches ---------------------------------------- */

    /* Known-sensitive file-id cache. */
    KSPIN_LOCK         SensFileLock;
    DLP_SENSFILE_ENTRY SensFile[DLP_SENSFILE_MAX];
    LONG               SensFileNext;      /* ring cursor                          */

    /* Known-clean file-id cache (read-deny). Mirrors SensFile (same content Epoch
     * stamp, ring, spinlock). Lets DlpExfilClassifyAndCache short-circuit a file
     * already judged clean, so an exfil PID's repeated opens do not re-read + re-
     * up-call. Only read-deny consults it. */
    KSPIN_LOCK         CleanFileLock;
    DLP_SENSFILE_ENTRY CleanFile[DLP_CLEANFILE_MAX];
    LONG               CleanFileNext;     /* ring cursor                          */

    /* Preview guard (preview_guard.h): process role memo keyed by PID + create
     * time, so the image name is resolved once per process, not once per open. */
    KSPIN_LOCK         PreviewRoleLock;
    DLP_PREVIEW_ROLE_ENTRY PreviewRoles[DLP_PREVIEW_ROLE_MAX];
    LONG               PreviewRoleNext;   /* ring cursor                          */

    /* Process-notify registration (PsSetCreateProcessNotifyRoutineEx). */
    BOOLEAN         ProcNotifyRegistered;

    /* ---- Read-deny AUDIT ring (cache-hit deny notifications) ------------- *
     * A cache-served deny (a sensitive file re-denied from the stream-context or
     * SensFile cache, e.g. by a SECOND untrusted process) never up-calls, so it
     * would otherwise be unaudited. The classifier records one event per distinct
     * OPEN here; the guard DRAINS the ring each cycle (DLP_DRAIN request) and raises
     * an incident, so every distinct denied (process, file) is auditable without
     * re-up-calling on the hot path. Coalesced per open by DLP_HANDLE_CONTEXT
     * (DenyReported) — NOT the shared stream context, which cannot count opens. */
    KSPIN_LOCK      DenyRingLock;
    DLP_DENY_EVENT  DenyRing[DLP_DENYRING_MAX];
    volatile LONG   DenyRingCount;          /* valid entries [0..DLP_DENYRING_MAX]  */
    volatile LONG   DenyRingDropped;        /* events lost to a full ring (surfaced) */

    /* ---- Read-deny (content-aware exfil-tool read blocking) -------------- *
     * Gated by ExfilReadBlockEnabled. The exfil-PID set is agent-pushed
     * (DLP_EXFIL_UPDATE); DlpPreRead consults it, then content-classifies +
     * denies a sensitive read. Reuses SensFile/BadHash/DlpQueryVerdict + the
     * DLP_CONFIG watch scope. */
    volatile LONG   BluetoothMode;
    volatile LONG   BluetoothReady; /* scanner negotiated this protocol */
    volatile LONG   InspectionReady; /* metadata protocol negotiated by scanner */
    volatile LONG64 InspectionGeneration;
    volatile LONG   InspectionBusy;
    volatile LONG   InspectionPolicyBusy;
    /* Seeded from the registry at DriverEntry, then replaced live by the
     * DLP_READ_POLICY message (read_policy.h); volatile for lock-free reads. */
    volatile ULONG  ExfilReadBlockEnabled;  /* DLP_EXFILREAD_* (default 0)            */
    volatile ULONG  ExfilReadFailBlock;     /* deny on unverifiable content (default 1) */
    KSPIN_LOCK      ExfilLock;
    DLP_EXFIL_ENTRY Exfil[DLP_EXFIL_MAX];
    volatile LONG   ExfilEpoch;             /* bumped on each full-replace push       */
    volatile LONG   ExfilCount;             /* live entries (diagnostics)             */
    volatile LONG   ExfilAllowlist;         /* absence is restricted in this posture */
    volatile LONG   ExfilGrantsReady;       /* 1 after the agent's first allowlist grant set this boot; never cleared */

    /* Remote-session (RDP) read-deny set (agent-pushed, DLP_SESSION_UPDATE). A read
     * whose requestor lives in one of these sessions is gated exactly like an exfil
     * PID. SessionCount==0 (no RDP flagged) short-circuits the per-read check. */
    KSPIN_LOCK      SessionLock;
    ULONG           RemoteSessions[DLP_MAX_SESSIONS];
    volatile LONG   RemoteSessionCount;     /* valid entries [0..DLP_MAX_SESSIONS]    */
    /* Independent remote controls. Not cleared by scanner disconnect or legacy
     * policy refresh; only an authenticated increasing-generation replacement. */
    EX_PUSH_LOCK RemoteControlLock;
    DLP_REMOTE_UPDATE RemoteControl;
    volatile LONG RemoteControlMode;
} DLP_FLT_DATA, *PDLP_FLT_DATA;

extern DLP_FLT_DATA gDlpData;

/* ---- comms.c ---------------------------------------------------------- */

/* Create / tear down the communication port. */
NTSTATUS DlpCreateCommunicationPort(_In_ PFLT_FILTER Filter);
VOID     DlpCloseCommunicationPort(VOID);
NTSTATUS DlpRemoteControlReplace(_In_ const DLP_REMOTE_UPDATE *Update, _In_ ULONG WireProtocol);
VOID DlpRemoteControlQuery(_Out_ DLP_REMOTE_ACK *Ack);

/* Ask the connected service for a verdict on one file. Ships Path (for logging)
 * plus ContentLength bytes of file content (read in-kernel by the caller) so
 * the service never re-opens the file. Content may be NULL/0 (empty file or a
 * failed read -> the service scores what it gets). On any failure (no client,
 * timeout, send error) *Block is set from FailMode and a non-success status is
 * returned; callers must still honor *Block. Never crashes. */
NTSTATUS DlpQueryVerdict(_In_ PUNICODE_STRING Path,
                         _In_ ULONGLONG FileId,
                         _In_ ULONG ProcessId,
                         _In_reads_bytes_opt_(ContentLength) PVOID Content,
                         _In_ ULONG ContentLength,
                         _In_ BOOLEAN Truncated,
                         _In_ ULONG Reason,
                        _In_reads_(32) const UCHAR *ContentHash,
                        _In_ ULONGLONG FileSize, _In_ BOOLEAN HashComplete,        /* DLP_REASON_WRITE | _READ */
                         _Out_ PBOOLEAN Block);

/* Call under CaptureLock exclusive before changing classification/scope policy.
 * Live immutable mappings require controlled Off/session teardown first. */
BOOLEAN DlpCaptureImmutableLeasesPresent(VOID);
/* PASSIVE, no locks held. Caller owns policy serialization, publishes mode Off
 * and CaptureMaintenance=1 under CaptureLock, and keeps maintenance set until
 * durable Off publication finishes. Never called merely on viewer cleanup. */
NTSTATUS DlpCaptureImmutableMaintenanceOff(VOID);

/* Read FailMode from the driver's service registry path (DriverEntry). */
VOID     DlpReadFailMode(_In_ PUNICODE_STRING RegistryPath);

/* Read the read-deny knobs (ExfilReadBlockEnabled, ExfilReadFailBlock) from the
 * service registry path (DriverEntry). Defaults: disabled + fail-block. */
VOID     DlpReadExfilPolicy(_In_ PUNICODE_STRING RegistryPath);

/* Seed the fixed-volume scan scope (ScanFixed + watch prefixes) from the service
 * registry path at DriverEntry, BEFORE volumes mount — so DlpInstanceSetup attaches
 * fixed volumes (C:) from the first moment of boot rather than only after the agent
 * later sends a DLP_CONFIG message. Registry values (agent-written on each policy
 * apply): ExfilScanFixed (REG_DWORD) + ExfilWatchPaths (REG_MULTI_SZ). Absent
 * watch paths => the removable-only default stands. The runtime message still
 * full-replaces this seed. */
VOID     DlpReadScanScope(_In_ PUNICODE_STRING RegistryPath);
NTSTATUS DlpCapturePolicyLoad(_In_ PUNICODE_STRING RegistryPath);
NTSTATUS DlpCapturePolicyStore(_In_ const DLP_CAPTURE_CONFIG *Config);

/* ---- comms.c: scan-scope config accessors (Tier-1 extension) ---------- *
 * All read the config stored by the DLP_CONFIG message-notify callback.
 * Safe to call at PASSIVE_LEVEL (they take ConfigLock shared). Before any
 * config is received they report the removable-only defaults. */

/* Attach to network (SMB) volumes? TRUE only if a valid config set ScanNetwork. */
BOOLEAN  DlpConfigScanNetwork(VOID);

/* Attach to fixed volumes? TRUE only if a valid config set ScanFixed AND
 * supplied a non-empty watch-set (WatchCount > 0) -- the back-compat gate. */
BOOLEAN  DlpConfigScanFixed(VOID);

/* Is Path (a normalized NT name) under any configured watch prefix?
 * Case-insensitive. FALSE when no config / empty watch-set. */
BOOLEAN  DlpConfigPathIsWatched(_In_ PCUNICODE_STRING Path);


/* ---- Read-deny: known-sensitive file-id cache (dlpflt.c) -------------- *
 * Mirrors the BadHash ring (KSPIN_LOCK, epoch stamp, ring cursor, dedup).
 * PASSIVE-level callers only. */
BOOLEAN  DlpSensFileLookup(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);
VOID     DlpSensFileInsert(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);
/* Evict a file id from the cache (content changed): drops ALL entries for the id,
 * any epoch, so an overwritten file is re-classified on the next read. */
VOID     DlpSensFileRemove(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);

/* Known-clean file-id cache (read-deny). Same ring/epoch discipline as SensFile;
 * bounds content-classify up-calls (a clean file is classified once, cross-open). */
BOOLEAN  DlpCleanFileLookup(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);
VOID     DlpCleanFileInsert(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);
VOID     DlpCleanFileRemove(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId);

/* Record a cache-served deny (a sensitive file re-denied without an up-call) into
 * the audit ring for the guard to drain. Callers coalesce per open via
 * DlpAuditSilentDeny (handle-context DenyReported). Takes DenyRingLock; PASSIVE. */
VOID     DlpDenyReport(_In_ ULONG Pid, _In_ ULONGLONG FileId, _In_ ULONG Reason);

/* ---- Read-deny: exfil-PID set (dlpflt.c) ----------------------------- *
 * DlpExfilLookup is called on the read hot path (DlpPreRead, PASSIVE) under the
 * spinlock; DlpExfilReplace is the full-replace applied from the DLP_EXFIL_UPDATE
 * message-notify callback (comms.c). DlpExfilRemove drops an exited PID. */
BOOLEAN  DlpExfilLookup(_In_ ULONG Pid);
VOID     DlpReaderReplace(_In_ const DLP_READER_UPDATE *Update);
VOID     DlpExfilReplace(_In_reads_(Count) const ULONG *Pids, _In_ ULONG Count);
VOID     DlpExfilRemove(_In_ ULONG Pid);

/* Remote-session (RDP) read-deny. DlpSessionReplace full-replaces the flagged
 * session-ID set (DLP_SESSION_UPDATE). DlpSessionIsRemote returns TRUE when the
 * I/O requestor's session is flagged -- cheap: FltGetRequestorProcess (no lookup) +
 * a field read, short-circuited when no sessions are flagged. */
VOID     DlpSessionReplace(_In_reads_(Count) const ULONG *Sessions, _In_ ULONG Count);
BOOLEAN  DlpSessionIsRemote(_In_ PFLT_CALLBACK_DATA Data);

/* Process-create/-exit notify: drop an exited PID from the exfil set (closes
 * the PID-reuse window between agent pushes). Registered with
 * PsSetCreateProcessNotifyRoutineEx (needs /INTEGRITYCHECK, already present). */
VOID     DlpCreateProcessNotify(_In_ PEPROCESS Process,
                                _In_ HANDLE ProcessId,
                                _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);

#endif /* _KERNEL_MODE */

#endif /* DLPFLT_H */
