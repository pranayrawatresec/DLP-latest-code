/*++

dlpflt.c  --  DLP filesystem minifilter driver core.

Modeled on Microsoft's canonical `scanner`/`avscan` minifilter sample
(scan-on-access, hand the file to a user-mode scanner over a communication
port, block on a bad verdict), adapted for DLP on removable media.

Responsibilities (SPEC section 2):
  * Register the filter and attach ONLY to removable volumes (InstanceSetup).
  * Track write-candidate streams via a stream context.
  * IRP_MJ_CREATE (post): flag a write-capable open as a candidate.
  * IRP_MJ_WRITE  (pre) : mark the stream dirty (do NOT scan; file incomplete).
  * IRP_MJ_CLEANUP(pre) : the inspection point -- last handle close, file fully
                          present. Send path+metadata to user-mode, await the
                          verdict, delete-if-sensitive (detect-and-quarantine).
  * IRP_MJ_SET_INFORMATION (pre): catch rename INTO the volume (a move is not a
                          write) and mark the destination stream a candidate.
  * Self-skip the service's own I/O by PID (SPEC 2.4) -- omission = deadlock.
  * Unload: close the port, unregister; instance teardown detaches cleanly.

Verification boundary: this file is BUILT and statically analyzed here. It is
NOT loaded or run in this environment (kernel; would need test-signing + reboot;
a bug = BSOD). Runtime correctness is the operator's manual test (SPEC section 8).

--*/

#include "dlpflt.h"
#include "capture_process.h"
#include <ntddstor.h>   /* IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_* for bus type */

/* Exported by ntoskrnl but not surfaced by the km headers for this SDK/NTDDI combo;
 * used by DlpSessionIsRemote for session-aware (RDP) read-deny. */
NTKERNELAPI ULONG PsGetProcessSessionId(_In_ PEPROCESS Process);

/* ------------------------------------------------------------------------- *
 *  Global state                                                             *
 * ------------------------------------------------------------------------- */
DLP_FLT_DATA gDlpData = { 0 };

/* Monotonic correlation id for scan requests. */
static volatile LONG64 gDlpFileId = 0;

/* ------------------------------------------------------------------------- *
 *  Forward declarations                                                     *
 * ------------------------------------------------------------------------- */
DRIVER_INITIALIZE DriverEntry;

NTSTATUS FLTAPI DlpUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

NTSTATUS FLTAPI DlpInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);

NTSTATUS FLTAPI DlpInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);

VOID FLTAPI DlpInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags);

VOID FLTAPI DlpInstanceTeardownComplete(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags);

VOID FLTAPI DlpContextCleanup(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType);

FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
static FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostCreatePolicy(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);
static VOID DlpCaptureImmutableInitialize(VOID);
static VOID DlpCaptureImmutableReleaseAll(VOID);
static VOID DlpCaptureImmutableReleaseInstance(PFLT_INSTANCE Instance);

FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags);

FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostWrite(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);
FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

/* Read-deny pre-op (content-aware exfil-tool read blocking, read-deny-LLD). */
FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostRead(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);

/* Section-sync pre-op: denies an exfil PID from memory-MAPPING a sensitive file.
 * Mapped/paging reads never reach DlpPreRead (SKIP_PAGING_IO on IRP_MJ_READ), so
 * this is the chokepoint that blocks mmap-based exfil -- the path real RustDesk /
 * AnyDesk / VNC file transfer actually uses. Cache-only (stream ctx / SensFile /
 * CleanFile, seeded by the DlpPreRead classifier); it never reads a file, and an
 * UNKNOWN mapping by an exfil PID fails secure per ExfilReadFailBlock. */
FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreAcquireForSection(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

/* Shared read-deny classifier (DlpPreRead buffered path + DlpPostCreate seeding).
 * Reads content + up-calls ONCE, caches the verdict in the stream context and the
 * cross-open SensFile/CleanFile rings. Returns DLP_EXFIL_DENY or DLP_EXFIL_ALLOW
 * (fail-safe resolves any unreadable/timeout). PASSIVE; caller has confirmed
 * read-deny enabled, !DlpShouldSkip, and an exfil-channel requestor PID. */
static LONG DlpExfilClassifyAndCache(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Pid,
    _Out_opt_ PBOOLEAN Positive, _In_ ULONG Reason, _Out_opt_ PBOOLEAN Reported);

/* Record a SILENT (cache-served, no up-call) read-deny into the audit ring, at
 * most once per OPEN. Uses a per-FILE_OBJECT stream-handle context so distinct
 * untrusted processes reading the same already-flagged file each produce exactly
 * one audit event — the shared stream context cannot distinguish opens. Best-
 * effort: any context or file-id failure just skips the audit (never the deny). */
static VOID DlpAuditSilentDeny(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ ULONG Pid, _In_ ULONG Reason);
static VOID DlpAuditRead(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ ULONG Pid, _In_ ULONG Reason, _In_ BOOLEAN Reported);

/* Per-thread re-entrancy guard. Our own cached FltReadFile (in the classifier)
 * lazily creates the file's data section, re-entering DlpPreAcquireForSection on
 * the SAME thread; the guard lets that internal section through so we never deny
 * our own classification read. */
static VOID    DlpClassifyGuardInit(VOID);
static BOOLEAN DlpClassifyEnter(VOID);
static VOID    DlpClassifyExit(VOID);
static BOOLEAN DlpClassifyActive(VOID);

/* Shared stream-read helper (used by DlpInspectStream and the read-deny
 * classifier). Reads offset 0..min(EOF,DLP_MAX_CONTENT) into a fresh
 * NonPagedPoolNx buffer the caller frees with DLP_GENERAL_TAG. */
static NTSTATUS DlpReadStreamContent(_In_ PFLT_INSTANCE Instance,
                                     _In_ PFILE_OBJECT FileObject,
                                     _Outptr_result_maybenull_ PVOID *Buffer,
                                     _Out_ PULONG Length,
                                     _Out_ PBOOLEAN Truncated,
                     _Out_writes_(32) UCHAR *FullHash,
                     _Out_ PULONGLONG FullSize, _Out_ PBOOLEAN HashComplete);

static BOOLEAN DlpVolumeIsRemovable(_In_ PFLT_VOLUME Volume);
static BOOLEAN DlpShouldSkip(_In_ PFLT_CALLBACK_DATA Data,
                             _In_ PCFLT_RELATED_OBJECTS FltObjects);
static ULONG DlpRemoteScopeMode(_In_ PFLT_CALLBACK_DATA Data, _In_ BOOLEAN CacheOnly,
                                _Out_ PULONG UnknownAction);
static BOOLEAN DlpRemoteVolumeWatched(_In_ PFLT_VOLUME Volume);
static BOOLEAN DlpRemotePathWithin(_In_ const UNICODE_STRING *Root, _In_ const UNICODE_STRING *Path);
static NTSTATUS DlpQuarantineFile(_In_ PCFLT_RELATED_OBJECTS FltObjects);
static VOID DlpInspectStream(_Inout_ PFLT_CALLBACK_DATA Data,
                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                             _In_ PDLP_STREAM_CONTEXT Ctx,
                             _In_ ULONG VolumeClass);

/* Known-bad content-hash fast path (item 10). */
static VOID    DlpComputeSha256(_In_reads_bytes_(Len) const UCHAR *Data,
                                _In_ ULONG Len, _Out_writes_(DLP_SHA256_LEN) UCHAR *Out);
static BOOLEAN DlpBadHashLookup(_In_reads_(DLP_SHA256_LEN) const UCHAR *Sha);
static VOID    DlpBadHashInsert(_In_reads_(DLP_SHA256_LEN) const UCHAR *Sha);
static VOID    DlpInvalidateStream(_Inout_ PDLP_STREAM_CONTEXT Ctx);

/* Kernel tamper protection via ObRegisterCallbacks (item 11). */
static NTSTATUS DlpRegisterObCallbacks(VOID);
static VOID     DlpUnregisterObCallbacks(VOID);

/* Bind the pageable routines to the PAGE section; DriverEntry to INIT. */
#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, DlpUnload)
#pragma alloc_text(PAGE, DlpInstanceSetup)
#pragma alloc_text(PAGE, DlpInstanceQueryTeardown)
#pragma alloc_text(PAGE, DlpInstanceTeardownStart)
#pragma alloc_text(PAGE, DlpInstanceTeardownComplete)
#pragma alloc_text(PAGE, DlpVolumeIsRemovable)
#endif

/* ------------------------------------------------------------------------- *
 *  Filter registration                                                      *
 * ------------------------------------------------------------------------- */
CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,          0, DlpPreCreate,             DlpPostCreate },
    /* SKIP_PAGING_IO on the write/cleanup ops that up-call (item 7): keeps us
     * off the modified/lazy-writer path, where an up-call must never wait. */
    { IRP_MJ_WRITE,           0,
                                 DlpPreWrite,             DlpPostWrite          },
    { IRP_MJ_CLEANUP,         FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
                                 DlpPreCleanup,           NULL          },
    { IRP_MJ_SET_INFORMATION, 0, DlpPreSetInformation,    DlpPostWrite  },
    /* READ. Pre-op = read-deny (content-aware exfil-tool block, no-op unless
     * ExfilReadBlockEnabled). SKIP_PAGING_IO like WRITE/CLEANUP so we never sit
     * on the modified/lazy-writer path. Default-off, so the shipped default adds
     * nothing to the read path. */
    { IRP_MJ_READ,            FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
                                 DlpPreRead,              DlpPostRead   },
    /* ACQUIRE_FOR_SECTION_SYNCHRONIZATION (pre). The MAPPED-read half of read-
     * deny: an exfil PID creating a data section over a sensitive file is denied
     * HERE, because the subsequent page-fault (paging) reads bypass IRP_MJ_READ
     * entirely. No-op unless ExfilReadBlockEnabled; the verdict is pre-seeded at
     * create so this callback is cache-only (never reads, never up-calls). */
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
                              0, DlpPreAcquireForSection, NULL          },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_CONTEXT_REGISTRATION Contexts[] = {
    { FLT_STREAM_CONTEXT,
      0,
      DlpContextCleanup,
      sizeof(DLP_STREAM_CONTEXT),
      DLP_STREAM_CONTEXT_TAG,
      NULL, NULL, NULL },
    { FLT_INSTANCE_CONTEXT,
      0,
      DlpContextCleanup,
      sizeof(DLP_INSTANCE_CONTEXT),
      DLP_INSTANCE_CONTEXT_TAG,
      NULL, NULL, NULL },
    { FLT_STREAMHANDLE_CONTEXT,
      0,
      NULL,                             /* no cleanup: holds no references */
      sizeof(DLP_HANDLE_CONTEXT),
      DLP_HANDLE_CONTEXT_TAG,
      NULL, NULL, NULL },
    { FLT_CONTEXT_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),           /* Size                        */
    FLT_REGISTRATION_VERSION,           /* Version                     */
    0,                                  /* Flags                       */
    Contexts,                           /* ContextRegistration         */
    Callbacks,                          /* OperationRegistration       */
    DlpUnload,                          /* FilterUnloadCallback        */
    DlpInstanceSetup,                   /* InstanceSetupCallback       */
    DlpInstanceQueryTeardown,           /* InstanceQueryTeardownCallback */
    DlpInstanceTeardownStart,           /* InstanceTeardownStartCallback */
    DlpInstanceTeardownComplete,        /* InstanceTeardownCompleteCallback */
    NULL,                               /* GenerateFileNameCallback    */
    NULL,                               /* NormalizeNameComponentCallback */
    NULL,                               /* NormalizeContextCleanupCallback */
    NULL,                               /* TransactionNotificationCallback */
    NULL,                               /* NormalizeNameComponentExCallback */
    NULL                                /* SectionNotificationCallback */
};


/* The wizard must be able to load Windows' own code/resources. Resolve the
 * actual OS directory once, never trust a user-supplied "Windows" directory. */
static WCHAR gBluetoothSystemRootBuffer[512];
static UNICODE_STRING gBluetoothSystemRoot;

static VOID DlpBluetoothResolveSystemRoot(VOID)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\SystemRoot");
    OBJECT_ATTRIBUTES oa;
    HANDLE link;
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    gBluetoothSystemRoot.Buffer = gBluetoothSystemRootBuffer;
    gBluetoothSystemRoot.MaximumLength = sizeof(gBluetoothSystemRootBuffer);
    gBluetoothSystemRoot.Length = 0;
    if (NT_SUCCESS(ZwOpenSymbolicLinkObject(&link, GENERIC_READ, &oa))) {
        if (!NT_SUCCESS(ZwQuerySymbolicLinkObject(link, &gBluetoothSystemRoot, NULL))) {
            gBluetoothSystemRoot.Length = 0;
        }
        ZwClose(link);
    }
}

static BOOLEAN DlpBluetoothRuntimeResource(_In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    UNICODE_STRING tail;
    UNICODE_STRING dirs[] = { RTL_CONSTANT_STRING(L"\\System32\\"),
        RTL_CONSTANT_STRING(L"\\SysWOW64\\"), RTL_CONSTANT_STRING(L"\\WinSxS\\") };
    UNICODE_STRING extensions[] = { RTL_CONSTANT_STRING(L"dll"), RTL_CONSTANT_STRING(L"exe"),
        RTL_CONSTANT_STRING(L"mui"), RTL_CONSTANT_STRING(L"nls") };
    ULONG i;
    BOOLEAN directory = FALSE, extension = FALSE;
    if (gBluetoothSystemRoot.Length == 0 || !NT_SUCCESS(FltGetFileNameInformation(Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)) || info == NULL) {
        return FALSE;
    }
    if (NT_SUCCESS(FltParseFileNameInformation(info)) && info->Stream.Length == 0 &&
        RtlPrefixUnicodeString(&gBluetoothSystemRoot, &info->Name, TRUE)) {
        tail.Buffer = info->Name.Buffer + gBluetoothSystemRoot.Length / sizeof(WCHAR);
        tail.Length = (USHORT)(info->Name.Length - gBluetoothSystemRoot.Length);
        tail.MaximumLength = tail.Length;
        for (i = 0; i < RTL_NUMBER_OF(dirs); ++i) {
            if (RtlPrefixUnicodeString(&dirs[i], &tail, TRUE)) directory = TRUE;
        }
        for (i = 0; i < RTL_NUMBER_OF(extensions); ++i) {
            if (RtlEqualUnicodeString(&extensions[i], &info->Extension, TRUE)) extension = TRUE;
        }
    }
    FltReleaseFileNameInformation(info);
    return directory && extension;
}

/* ------------------------------------------------------------------------- *
 *  DriverEntry                                                              *
 * ------------------------------------------------------------------------- */
NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    gDlpData.DriverObject = DriverObject;
    gDlpData.FailMode = DLP_FAILMODE_ALLOW;   /* safe default; overridden below */
    DlpCaptureImmutableInitialize();

    /* Hardening state (items 2/3/4/10). Initialize BEFORE any callback can run
     * (before FltStartFiltering). Epoch starts at 1 (0 reserved for "never
     * decided"); the breaker starts closed; the known-bad ring starts empty. */
    ExInitializeRundownProtection(&gDlpData.SendRundown);   /* item 2, A4 */
    gDlpData.SendRundownInit = TRUE;
    gDlpData.Epoch = 1;                                     /* item 4, H2 */
    gDlpData.ConsecutiveTimeouts = 0;                       /* item 3, H5 */
    gDlpData.BreakerRetryAt = 0;
    KeInitializeSpinLock(&gDlpData.BadHashLock);            /* item 10     */
    RtlZeroMemory(gDlpData.BadHash, sizeof(gDlpData.BadHash));
    gDlpData.BadHashNext = 0;
    gDlpData.ObCallbackHandle = NULL;

    /* Read-deny file-id caches. Initialize BEFORE FltStartFiltering so any early
     * read callback finds valid spinlocks. Both mirror the BadHash ring
     * (epoch-stamped). */
    KeInitializeSpinLock(&gDlpData.SensFileLock);
    RtlZeroMemory(gDlpData.SensFile, sizeof(gDlpData.SensFile));
    gDlpData.SensFileNext = 0;
    KeInitializeSpinLock(&gDlpData.CleanFileLock);
    RtlZeroMemory(gDlpData.CleanFile, sizeof(gDlpData.CleanFile));
    gDlpData.CleanFileNext = 0;
    KeInitializeSpinLock(&gDlpData.PreviewRoleLock);
    RtlZeroMemory(gDlpData.PreviewRoles, sizeof(gDlpData.PreviewRoles));
    gDlpData.PreviewRoleNext = 0;
    DlpClassifyGuardInit();     /* per-thread re-entrancy guard (section re-entry) */
    /* Read-deny (content-aware exfil-tool read blocking). Defaults OFF + fail-block;
     * DlpReadExfilPolicy overrides from the registry. The exfil-PID set starts empty
     * and is filled by DLP_EXFIL_UPDATE messages once the agent connects. */
    gDlpData.ExfilReadBlockEnabled = DLP_EXFILREAD_DISABLED;
    gDlpData.ExfilReadFailBlock = 1;
    KeInitializeSpinLock(&gDlpData.ExfilLock);
    RtlZeroMemory(gDlpData.Exfil, sizeof(gDlpData.Exfil));
    gDlpData.ExfilEpoch = 1;                                /* 0 reserved       */
    gDlpData.ExfilCount = 0;
    /* Remote-session (RDP) read-deny set. Empty until the agent pushes sessions. */
    KeInitializeSpinLock(&gDlpData.SessionLock);
    RtlZeroMemory(gDlpData.RemoteSessions, sizeof(gDlpData.RemoteSessions));
    gDlpData.RemoteSessionCount = 0;
    ExInitializePushLock(&gDlpData.RemoteControlLock);
    ExInitializePushLock(&gDlpData.CaptureLock);
    RtlZeroMemory(&gDlpData.RemoteControl, sizeof(gDlpData.RemoteControl));
    gDlpData.RemoteControlMode = DLP_REMOTE_OFF;
    KeInitializeSpinLock(&gDlpData.DenyRingLock);          /* read-deny audit ring */
    gDlpData.DenyRingCount = 0;
    gDlpData.DenyRingDropped = 0;
    gDlpData.ProcNotifyRegistered = FALSE;

    /* Scan-scope config lock. Initialize BEFORE FltStartFiltering so any early
     * InstanceSetup/CLEANUP that reads the config finds a valid lock. Until a
     * DLP_CONFIG message arrives, ConfigValid is 0 => removable-only. */
    status = ExInitializeResourceLite(&gDlpData.ConfigLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    gDlpData.ConfigLockInit = TRUE;

    /* Read the deployment's FailMode from the service registry key. */
    DlpReadFailMode(RegistryPath);

    /* Read the read-deny knobs (ExfilReadBlockEnabled, ExfilReadFailBlock) from the
     * same key BEFORE FltStartFiltering, so DlpPreRead's kill-switch is correct from
     * the first read. Absent key => stays OFF (today's behavior). */
    DlpReadExfilPolicy(RegistryPath);
    DlpBluetoothResolveSystemRoot();

    /* Seed the fixed-volume scan scope from the registry BEFORE FltStartFiltering,
     * so InstanceSetup attaches C: at mount time on boot — closing the window where
     * a reboot left fixed volumes unwatched until the agent reconnected (item #8). */
    DlpReadScanScope(RegistryPath);

    status = DlpCapturePolicyLoad(RegistryPath);
    if (!NT_SUCCESS(status)) {
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &gDlpData.Filter);
    if (!NT_SUCCESS(status)) {
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    status = DlpCreateCommunicationPort(gDlpData.Filter);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gDlpData.Filter);
        gDlpData.Filter = NULL;
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    /* Kernel tamper protection (item 11). Register the process-handle
     * ObCallback BEFORE filtering starts so the agent is protected the moment
     * it connects. Requires the image be linked /INTEGRITYCHECK and signed; a
     * registration failure is fatal (fail-secure toward the tamper guarantee)
     * and unwinds the port + filter. */
    status = DlpRegisterObCallbacks();
    if (!NT_SUCCESS(status)) {
        DlpCloseCommunicationPort();
        FltUnregisterFilter(gDlpData.Filter);
        gDlpData.Filter = NULL;
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    status = FltStartFiltering(gDlpData.Filter);
    if (!NT_SUCCESS(status)) {
        DlpUnregisterObCallbacks();
        DlpCloseCommunicationPort();
        FltUnregisterFilter(gDlpData.Filter);
        gDlpData.Filter = NULL;
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    /* Last fallible initialization: until it completes, capture control rejects
     * requests. No DriverEntry failure path may leave a registered callback
     * behind, and control is published only immediately before success. */
    status = DlpCaptureProcessInitialize();
    if (!NT_SUCCESS(status)) {
        DlpUnregisterObCallbacks();
        DlpCloseCommunicationPort();
        FltUnregisterFilter(gDlpData.Filter);
        gDlpData.Filter = NULL;
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
        return status;
    }

    /* Process-exit notify serves read-deny: drop an exited exfil PID (closes the
     * PID-reuse window between agent pushes). Registered AFTER FltStartFiltering,
     * always: read-deny can be switched on live (DLP_READ_POLICY) after boot, and
     * the exit-time table lookup is cheap. Non-fatal: the agent's next
     * full-replace still bounds the exfil table without it. */
    if (NT_SUCCESS(PsSetCreateProcessNotifyRoutineEx(DlpCreateProcessNotify,
                                                     FALSE))) {
        gDlpData.ProcNotifyRegistered = TRUE;
    }

    DlpCaptureProcessEnableControl();
    return STATUS_SUCCESS;
}


/* ------------------------------------------------------------------------- *
 *  Unload + instance teardown                                              *
 * ------------------------------------------------------------------------- */
NTSTATUS FLTAPI
DlpUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    NTSTATUS status;
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();

    /* A clean immutable mapping can outlive its handle with the capture gate
     * OPEN. Its write exclusion must not disappear through filter unload.
     * Explicit durable Off drains leases first. Publish the maintenance barrier
     * under the same lock used by policy/admission so Enforce cannot race us. */
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
    if (gDlpData.CaptureMode == 2 || gDlpData.CaptureMaintenance ||
        DlpCaptureImmutableLeasesPresent()) {
        status = STATUS_DEVICE_BUSY;
    } else {
        status = DlpCaptureProcessBeginShutdown();
        if (NT_SUCCESS(status)) InterlockedExchange(&gDlpData.CaptureMaintenance, 1);
    }
    ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
    if (!NT_SUCCESS(status)) return status;
    status = DlpCaptureProcessShutdown();
    if (!NT_SUCCESS(status)) {
        InterlockedExchange(&gDlpData.CaptureMaintenance, 0);
        return status;
    }
    /* The legacy exit callback also owns code in this image. Never continue
     * unloading if the kernel has not confirmed its removal. */
    if (gDlpData.ProcNotifyRegistered) {
        status = PsSetCreateProcessNotifyRoutineEx(DlpCreateProcessNotify, TRUE);
        if (!NT_SUCCESS(status)) {
            InterlockedExchange(&gDlpData.CaptureMaintenance, 0);
            return status;
        }
        gDlpData.ProcNotifyRegistered = FALSE;
    }

    /* Teardown order -- STRICT REVERSE of bring-up. Every step is idempotent /
     * guarded by its own flag, so a partially-brought-up driver tears down
     * cleanly. */

    /* 1) Drop tamper protection FIRST (item 11): stop intercepting process-handle
     *    opens before anything else tears down. */
    DlpUnregisterObCallbacks();

    /* 2) Close the server port (and defensively NULL the client port) so no new
     *    agent can connect and no new up-call can begin. */
    DlpCloseCommunicationPort();

    /* 3) Drain in-flight FltSendMessage up-calls (item 2, A4). Waited EXACTLY
     *    ONCE, only here, and only AFTER the ports are closed so any send past
     *    the rundown-acquire runs to completion and none can newly start. This
     *    is what guarantees FltUnregisterFilter cannot hang on an outstanding
     *    send. Step 2 already NULLed &gDlpData.ClientPort, unblocking any send
     *    currently waiting inside FltSendMessage. */
    if (gDlpData.SendRundownInit) {
        ExWaitForRundownProtectionRelease(&gDlpData.SendRundown);
        gDlpData.SendRundownInit = FALSE;
    }

    /* No communication or new admissions remain. Close retained immutable
     * handles outside every driver lock, before unregistering the filter. */
    DlpCaptureImmutableReleaseAll();

    /* 4) Unregister the filter; delete the config lock. */
    if (gDlpData.Filter != NULL) {
        FltUnregisterFilter(gDlpData.Filter);
        gDlpData.Filter = NULL;
    }

    if (gDlpData.ConfigLockInit) {
        ExDeleteResourceLite(&gDlpData.ConfigLock);
        gDlpData.ConfigLockInit = FALSE;
    }
    return STATUS_SUCCESS;
}

NTSTATUS FLTAPI
DlpInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                         _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    /* Detaching the access gate from a live enforced scope is not a safe
     * maintenance action. Mandatory volume teardown cannot be vetoed here. */
    return gDlpData.CaptureMode == 2 || DlpCaptureImmutableLeasesPresent()
        ? STATUS_FLT_DO_NOT_DETACH : STATUS_SUCCESS;
}

VOID FLTAPI
DlpInstanceTeardownStart(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                         _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    /* A fresh-domain proof is no longer valid after a filesystem coverage
     * boundary disappears. Keep CLOSED/exposure sticky, but reject both old
     * registrations and new admission until the coordinator establishes a
     * new activation boundary. Do not wait on outstanding read I/O here. */
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
    if (gDlpData.CaptureMode != 0 || DlpCaptureImmutableLeasesPresent()) {
        InterlockedIncrement(&gDlpData.Epoch);
        DlpCaptureInvalidateProofs();
    }
    ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
}

VOID FLTAPI
DlpInstanceTeardownComplete(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                            _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    /* Filter Manager has completed/drained this instance's outstanding I/O.
     * Its documented teardown contract permits retained files/references to
     * be closed here; do not wait for read rundown in TeardownStart. */
    DlpCaptureImmutableReleaseInstance(FltObjects->Instance);
}


/* ------------------------------------------------------------------------- *
 *  InstanceSetup -- attach to REMOVABLE volumes only (SPEC 2.1 / 6)         *
 * ------------------------------------------------------------------------- */
NTSTATUS FLTAPI
DlpInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                 _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                 _In_ DEVICE_TYPE VolumeDeviceType,
                 _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    NTSTATUS status;
    ULONG volumeClass;
    PDLP_INSTANCE_CONTEXT instCtx = NULL;

    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();

    /* Do not attach to raw/unrecognized/unknown filesystem volumes (applies to
     * every class). */
    if (VolumeFilesystemType == FLT_FSTYPE_RAW ||
        VolumeFilesystemType == FLT_FSTYPE_UNKNOWN) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    /* Classify the volume and apply the attach policy (Tier-1 extension).
     * Empty/absent config keeps today's behavior: network attaches only if
     * ScanNetwork is set, fixed never attaches (removable-only back-compat). */
    if (VolumeDeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM) {
        /* Network (SMB) redirector: a copy to a share is an egress target, but
         * only inspect it when the deployment opted in. */
        if (!DlpConfigScanNetwork() && gDlpData.BluetoothMode == 0 &&
            !DlpRemoteVolumeWatched(FltObjects->Volume)) {
            return STATUS_FLT_DO_NOT_ATTACH;
        }
        volumeClass = DLP_VOL_NETWORK;
    } else if (DlpVolumeIsRemovable(FltObjects->Volume)) {
        /* Removable media -- attach as always. */
        volumeClass = DLP_VOL_REMOVABLE;
    } else {
        /* Fixed / OS volume: attach ONLY when a non-empty watch-set is
         * configured (DlpConfigScanFixed enforces ScanFixed AND WatchCount>0).
         * With no config we return DO_NOT_ATTACH -- never sit on the system
         * disk by default. This is the back-compat safety invariant. */
        if (!DlpConfigScanFixed() && gDlpData.BluetoothMode == 0 && gDlpData.CaptureMode == 0 &&
            !DlpRemoteVolumeWatched(FltObjects->Volume)) {
            return STATUS_FLT_DO_NOT_ATTACH;
        }
        volumeClass = DLP_VOL_FIXED;
    }

    /* Stash the class in an instance context so the hot CLEANUP path can branch
     * (inspect-all vs watch-prefix-only) without re-querying the volume. If the
     * context cannot be set (rare OOM), CLEANUP falls back to inspect-all
     * (fail-secure toward inspection). */
    status = FltAllocateContext(gDlpData.Filter, FLT_INSTANCE_CONTEXT,
                                sizeof(DLP_INSTANCE_CONTEXT), NonPagedPoolNx,
                                (PFLT_CONTEXT *)&instCtx);
    if (NT_SUCCESS(status)) {
        UCHAR propertiesBuffer[sizeof(FLT_VOLUME_PROPERTIES) + 1024];
        PFLT_VOLUME_PROPERTIES properties = (PFLT_VOLUME_PROPERTIES)propertiesBuffer;
        ULONG returned = 0;
        instCtx->VolumeClass = volumeClass;
        instCtx->SectorSize = 0;
        instCtx->CaptureImmutableSupported = volumeClass == DLP_VOL_FIXED && VolumeFilesystemType == FLT_FSTYPE_NTFS;
        RtlZeroMemory(propertiesBuffer, sizeof(propertiesBuffer));
        if (NT_SUCCESS(FltGetVolumeProperties(FltObjects->Volume, properties,
                sizeof(propertiesBuffer), &returned)) &&
            properties->SectorSize >= 512 && properties->SectorSize <= 65536 &&
            (properties->SectorSize & (properties->SectorSize - 1)) == 0) {
            instCtx->SectorSize = properties->SectorSize;
        }
        (VOID)FltSetInstanceContext(FltObjects->Instance,
                                    FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                    (PFLT_CONTEXT)instCtx, NULL);
        FltReleaseContext((PFLT_CONTEXT)instCtx);
    }

    return STATUS_SUCCESS;
}


/*++
DlpVolumeIsRemovable -- classify a volume as removable.

Two signals, mirroring the user-mode agent's device classifier:
  1. FLT_VOLUME_PROPERTIES.DeviceCharacteristics & FILE_REMOVABLE_MEDIA
     (covers USB sticks, SD cards, floppies).
  2. The backing disk's STORAGE_BUS_TYPE == USB/SD/MMC (covers external USB
     SSDs/HDDs that report FIXED media but are physically removable).
Any failure falls back to signal (1); a total failure returns FALSE (do not
attach -- fail safe toward NOT touching an unknown volume).
--*/
static BOOLEAN
DlpVolumeIsRemovable(_In_ PFLT_VOLUME Volume)
{
    NTSTATUS status;
    UCHAR propBuffer[sizeof(FLT_VOLUME_PROPERTIES) + 512] = { 0 };
    PFLT_VOLUME_PROPERTIES props = (PFLT_VOLUME_PROPERTIES)propBuffer;
    ULONG returned = 0;
    PDEVICE_OBJECT diskDevice = NULL;
    BOOLEAN removable = FALSE;

    PAGED_CODE();

    /* Signal 1: device characteristics. */
    status = FltGetVolumeProperties(Volume, props, sizeof(propBuffer), &returned);
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
        if ((props->DeviceCharacteristics & FILE_REMOVABLE_MEDIA) != 0 ||
            (props->DeviceCharacteristics & FILE_FLOPPY_DISKETTE) != 0) {
            removable = TRUE;
        }
    }

    /* Signal 2: bus type of the backing disk device (catches USB SSDs whose
     * removable flag is FALSE). Best-effort; failure leaves signal 1 intact. */
    status = FltGetDiskDeviceObject(Volume, &diskDevice);
    if (NT_SUCCESS(status) && diskDevice != NULL) {
        KEVENT event;
        IO_STATUS_BLOCK iosb = { 0 };
        STORAGE_PROPERTY_QUERY query;
        UCHAR descBuffer[sizeof(STORAGE_DEVICE_DESCRIPTOR) + 256] = { 0 };
        PIRP irp;

        RtlZeroMemory(&query, sizeof(query));
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        KeInitializeEvent(&event, NotificationEvent, FALSE);

        irp = IoBuildDeviceIoControlRequest(
            IOCTL_STORAGE_QUERY_PROPERTY,
            diskDevice,
            &query, sizeof(query),
            descBuffer, sizeof(descBuffer),
            FALSE,
            &event,
            &iosb);

        if (irp != NULL) {
            NTSTATUS ioStatus = IoCallDriver(diskDevice, irp);
            if (ioStatus == STATUS_PENDING) {
                KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
                ioStatus = iosb.Status;
            }
            if (NT_SUCCESS(ioStatus)) {
                PSTORAGE_DEVICE_DESCRIPTOR desc =
                    (PSTORAGE_DEVICE_DESCRIPTOR)descBuffer;
                if (desc->BusType == BusTypeUsb ||
                    desc->BusType == BusTypeSd ||
                    desc->BusType == BusTypeMmc) {
                    removable = TRUE;
                }
            }
        }

        ObDereferenceObject(diskDevice);
    }

    return removable;
}


/* ------------------------------------------------------------------------- *
 *  Stream-context cleanup                                                  *
 * ------------------------------------------------------------------------- */
VOID FLTAPI
DlpContextCleanup(_In_ PFLT_CONTEXT Context, _In_ FLT_CONTEXT_TYPE ContextType)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(ContextType);
    /* DLP_STREAM_CONTEXT holds no pointers to free; FltMgr reclaims the
     * allocation. Present so context ref-counting / cleanup is registered. */
}


/* ------------------------------------------------------------------------- *
 *  DlpShouldSkip (item 1) -- the single top-of-callback bypass gate          *
 *                                                                            *
 *  Called FIRST in every pre/post callback that may lead to an up-call.      *
 *  Consolidates the piecemeal paging / FileObject / self-skip checks and     *
 *  ADDS the two guards the old driver proved mandatory (HARDENING-PLAN A3 +  *
 *  re-entrancy): we only ever up-call at PASSIVE_LEVEL and only when NOT      *
 *  nested inside another top-level FS operation. FltSendMessage / FltReadFile *
 *  both wait and both require PASSIVE_LEVEL; up-calling from a raised IRQL or *
 *  from inside nested FS I/O is the classic minifilter deadlock.             *
 * ------------------------------------------------------------------------- */
#define DLP_SYSTEM_PID  ((LONG)4)

static BOOLEAN
DlpShouldSkip(_In_ PFLT_CALLBACK_DATA Data,
              _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    LONG pid;
    LONG servicePid;

    /* Paging / system-issued I/O: stay out of the page-fault path entirely. */
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) {
        return TRUE;
    }
    /* Volume-open / no stream to score. */
    if (FltObjects->FileObject == NULL) {
        return TRUE;
    }
    /* A3: the up-call waits -> PASSIVE_LEVEL only. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return TRUE;
    }
    /* Re-entrancy: never up-call while nested inside another top-level FS
     * operation (the up-call and its FltReadFile would recurse the stack we are
     * already unwinding). Critical -- absent from the pre-hardening code. */
    if (IoGetTopLevelIrp() != NULL) {
        return TRUE;
    }
    /* Self-skip: never act on the agent's own I/O (it reads files to fingerprint
     * them, which would recurse back into us and deadlock the 1-connection
     * port), nor on the System process. The ServicePid==0 sentinel guards
     * thread-less I/O, for which FltGetRequestorProcessId also returns 0, from
     * being mistaken for the agent. */
    pid = (LONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    servicePid = InterlockedCompareExchange(&gDlpData.ServicePid, 0, 0);
    if ((servicePid != 0 && pid == servicePid) || pid == DLP_SYSTEM_PID) {
        return TRUE;
    }
    return FALSE;
}


/* Synchronous process identity: no polling window, stale PID, or trust-list
 * exemption. This recognizes the built-in wizard, not arbitrary OBEX clients.
 * SeLocateProcessImageName is PASSIVE-only; callers pass DlpShouldSkip first. */
static ULONG
DlpReadReason(_In_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS process;
    PUNICODE_STRING image = NULL;
    UNICODE_STRING leaf, expected = RTL_CONSTANT_STRING(L"fsquirt.exe");
    USHORT n, start;
    BOOLEAN match = FALSE;
    if (gDlpData.BluetoothMode == 0) return DLP_REASON_READ;
    process = FltGetRequestorProcess(Data);
    if (process == NULL) return DLP_REASON_READ;
    if (NT_SUCCESS(SeLocateProcessImageName(process, &image)) && image != NULL) {
        n = image->Length / sizeof(WCHAR);
        start = n;
        while (start > 0 && image->Buffer[start - 1] != L'\\') --start;
        leaf.Buffer = image->Buffer + start;
        leaf.Length = (USHORT)((n - start) * sizeof(WCHAR));
        leaf.MaximumLength = leaf.Length;
        match = RtlEqualUnicodeString(&leaf, &expected, TRUE);
        ExFreePool(image);
    }
    if (match && DlpBluetoothRuntimeResource(Data)) return DLP_REASON_READ;
    /* Monitor must never exempt a reader already subject to general enforcement. */
    if (match && gDlpData.BluetoothMode == DLP_EXFILREAD_MONITOR &&
        gDlpData.ExfilReadBlockEnabled == DLP_EXFILREAD_ENABLED &&
        (DlpExfilLookup((ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data)) ||
         DlpSessionIsRemote(Data))) {
        return DLP_REASON_READ;
    }
    return match ? DLP_REASON_BLUETOOTH : DLP_REASON_READ;
}

static ULONG DlpReadMode(_In_ ULONG Reason)
{
    return Reason == DLP_REASON_BLUETOOTH ? (ULONG)gDlpData.BluetoothMode
                                        : gDlpData.ExfilReadBlockEnabled;
}

/* Preview guard (preview_guard.h). The requestor's role, memoized by PID and
 * process create time so PID reuse cannot carry a role over. PASSIVE (the
 * image lookup); callers have passed DlpShouldSkip. */
static ULONG
DlpPreviewRole(_In_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS process = FltGetRequestorProcess(Data);
    PUNICODE_STRING image = NULL;
    ULONG pid, i, role = DLP_PREVIEW_ROLE_NONE;
    LONGLONG created;
    KIRQL irql;
    LONG slot;
    if (process == NULL) return DLP_PREVIEW_ROLE_NONE;
    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    created = PsGetProcessCreateTimeQuadPart(process);
    if (created == 0) return DLP_PREVIEW_ROLE_NONE;
    KeAcquireSpinLock(&gDlpData.PreviewRoleLock, &irql);
    for (i = 0; i < DLP_PREVIEW_ROLE_MAX; ++i) {
        if (gDlpData.PreviewRoles[i].Created == created && gDlpData.PreviewRoles[i].Pid == pid) {
            role = gDlpData.PreviewRoles[i].Role;
            KeReleaseSpinLock(&gDlpData.PreviewRoleLock, irql);
            return role;
        }
    }
    KeReleaseSpinLock(&gDlpData.PreviewRoleLock, irql);
    /* An unresolvable image is not remembered: the next open tries again. */
    if (!NT_SUCCESS(SeLocateProcessImageName(process, &image)) || image == NULL)
        return DLP_PREVIEW_ROLE_NONE;
    role = DlpPreviewRoleOfImage(image->Buffer, (USHORT)(image->Length / sizeof(WCHAR)));
    ExFreePool(image);
    KeAcquireSpinLock(&gDlpData.PreviewRoleLock, &irql);
    slot = gDlpData.PreviewRoleNext;
    gDlpData.PreviewRoleNext = (slot + 1) % DLP_PREVIEW_ROLE_MAX;
    gDlpData.PreviewRoles[slot].Pid = pid;
    gDlpData.PreviewRoles[slot].Role = role;
    gDlpData.PreviewRoles[slot].Created = created;
    KeReleaseSpinLock(&gDlpData.PreviewRoleLock, irql);
    return role;
}

/* IoCheckFileObjectOpenedAsCopySource exists from Windows 10 2004; resolved at
 * run time so the driver still loads on older builds, where *Known stays FALSE
 * and the shell is left alone (preview_guard.h). */
typedef BOOLEAN (NTAPI *PFN_DLP_COPY_SOURCE)(_In_ PFILE_OBJECT FileObject);
static PFN_DLP_COPY_SOURCE gDlpCopySourceRoutine;
static volatile LONG gDlpCopySourceResolved;

static BOOLEAN
DlpOpenedAsCopySource(_In_ PFILE_OBJECT FileObject, _Out_ PBOOLEAN Known)
{
    PFN_DLP_COPY_SOURCE routine;
    *Known = FALSE;
    if (InterlockedCompareExchange(&gDlpCopySourceResolved, 0, 0) == 0) {
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"IoCheckFileObjectOpenedAsCopySource");
        PVOID found = MmGetSystemRoutineAddress(&name);
        InterlockedExchangePointer((PVOID volatile *)&gDlpCopySourceRoutine, found);
        InterlockedExchange(&gDlpCopySourceResolved, found != NULL ? 1 : 2);
    }
    routine = (PFN_DLP_COPY_SOURCE)InterlockedCompareExchangePointer(
        (PVOID volatile *)&gDlpCopySourceRoutine, NULL, NULL);
    if (routine == NULL) return FALSE;
    *Known = TRUE;
    return routine(FileObject);
}

/* ------------------------------------------------------------------------- *
 *  IRP_MJ_CREATE (post) -- flag a write-capable open as a candidate         *
 * ------------------------------------------------------------------------- */
/* File classification and capture admission are separate decisions. Neither a
 * publication acknowledgement nor an injected DLL authorizes sensitive bytes. */
#define DLP_CAPTURE_IMMUTABLE_LIMIT 64u
typedef struct _DLP_CAPTURE_IMMUTABLE_LEASE {
    LONG State; /* 0 free, 1 acquiring, 2 committed, 3 closing */
    PDLP_STREAM_CONTEXT Stream;
    PFLT_INSTANCE Instance;
    PFILE_OBJECT FileObject;
    HANDLE Handle;
} DLP_CAPTURE_IMMUTABLE_LEASE, *PDLP_CAPTURE_IMMUTABLE_LEASE;
static EX_PUSH_LOCK DlpCaptureImmutableLock;
static EX_PUSH_LOCK DlpCaptureImmutableLifecycleLock;
static EX_RUNDOWN_REF DlpCaptureImmutableRundown;
static volatile LONG DlpCaptureImmutableCount;
static LONG DlpCaptureImmutableStopping;
static DLP_CAPTURE_IMMUTABLE_LEASE DlpCaptureImmutableTable[DLP_CAPTURE_IMMUTABLE_LIMIT];

static VOID DlpCaptureImmutableInitialize(VOID)
{
    ExInitializePushLock(&DlpCaptureImmutableLock);
    ExInitializePushLock(&DlpCaptureImmutableLifecycleLock);
    ExInitializeRundownProtection(&DlpCaptureImmutableRundown);
    DlpCaptureImmutableCount = 0;
    DlpCaptureImmutableStopping = 0;
    RtlZeroMemory(DlpCaptureImmutableTable, sizeof(DlpCaptureImmutableTable));
}
/* Policy publishers must hold CaptureLock exclusively when using this check.
 * Reserve/commit takes CaptureLock shared, preventing a new lease racing a
 * policy mutation. Mapped clean bytes cannot be reclassified retroactively. */
BOOLEAN DlpCaptureImmutableLeasesPresent(VOID)
{
    return InterlockedCompareExchange(&DlpCaptureImmutableCount, 0, 0) != 0;
}
static BOOLEAN DlpCaptureImmutableOwnFile(PFILE_OBJECT FileObject)
{
    ULONG i;
    BOOLEAN own = FALSE;
    if (FileObject == NULL || !DlpCaptureImmutableLeasesPresent() || KeGetCurrentIrql() > APC_LEVEL) return FALSE;
    KeEnterCriticalRegion(); ExAcquirePushLockShared(&DlpCaptureImmutableLock);
    for (i = 0; i < DLP_CAPTURE_IMMUTABLE_LIMIT; ++i) {
        if (DlpCaptureImmutableTable[i].State != 0 &&
            DlpCaptureImmutableTable[i].FileObject == FileObject) { own = TRUE; break; }
    }
    ExReleasePushLockShared(&DlpCaptureImmutableLock); KeLeaveCriticalRegion();
    return own;
}
static VOID DlpCaptureImmutableClose(PDLP_CAPTURE_IMMUTABLE_LEASE Lease)
{
    /* No CaptureLock/table/stream lock is held across cleanup or close. Keep
     * the table identity visible until FltClose completes so our cleanup path
     * recognizes this kernel-owned file object and never re-enters the scanner. */
    if (Lease->Handle != NULL) FltClose(Lease->Handle);
    if (Lease->FileObject != NULL) ObDereferenceObject(Lease->FileObject);
    if (Lease->Stream != NULL) {
        InterlockedExchange(&Lease->Stream->CaptureImmutable, 0);
        FltReleaseContext((PFLT_CONTEXT)Lease->Stream);
    }
    if (Lease->Instance != NULL) FltObjectDereference(Lease->Instance);
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&DlpCaptureImmutableLock);
    RtlZeroMemory(Lease, sizeof(*Lease));
    InterlockedDecrement(&DlpCaptureImmutableCount);
    ExReleasePushLockExclusive(&DlpCaptureImmutableLock); KeLeaveCriticalRegion();
}
static VOID DlpCaptureImmutableReleaseAll(VOID)
{
    ULONG i;
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&DlpCaptureImmutableLifecycleLock);
    DlpCaptureImmutableStopping = 1;
    ExWaitForRundownProtectionRelease(&DlpCaptureImmutableRundown);
    for (i = 0; i < DLP_CAPTURE_IMMUTABLE_LIMIT; ++i) {
        if (DlpCaptureImmutableTable[i].State != 0) {
            DlpCaptureImmutableTable[i].State = 3;
            DlpCaptureImmutableClose(&DlpCaptureImmutableTable[i]);
        }
    }
    ExReleasePushLockExclusive(&DlpCaptureImmutableLifecycleLock); KeLeaveCriticalRegion();
}
NTSTATUS DlpCaptureImmutableMaintenanceOff(VOID)
{
    ULONG i;
    NTSTATUS status = STATUS_DEVICE_BUSY;
    PAGED_CODE();
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&DlpCaptureImmutableLifecycleLock);
    if (DlpCaptureImmutableStopping || gDlpData.CaptureMode != 0 ||
        gDlpData.CaptureMaintenance == 0) goto done;
    /* No CaptureLock is held across the wait or filesystem cleanup. The
     * serialized maintenance flag refuses new admissions until our caller
     * finishes durable publication. Existing requests release their rundown
     * without acquiring this lifecycle lock. */
    ExWaitForRundownProtectionRelease(&DlpCaptureImmutableRundown);
    for (i = 0; i < DLP_CAPTURE_IMMUTABLE_LIMIT; ++i) {
        if (DlpCaptureImmutableTable[i].State != 0) {
            DlpCaptureImmutableTable[i].State = 3;
            DlpCaptureImmutableClose(&DlpCaptureImmutableTable[i]);
        }
    }
    ExReInitializeRundownProtection(&DlpCaptureImmutableRundown);
    status = STATUS_SUCCESS;
done:
    ExReleasePushLockExclusive(&DlpCaptureImmutableLifecycleLock); KeLeaveCriticalRegion();
    return status;
}
static VOID DlpCaptureImmutableReleaseInstance(PFLT_INSTANCE Instance)
{
    ULONG i;
    PDLP_CAPTURE_IMMUTABLE_LEASE lease;
    /* Coordinate with driver unload, which drains this rundown before it
     * closes the remaining leases. Instance references do not prevent Filter
     * Manager from calling InstanceTeardownComplete. */
    if (!ExAcquireRundownProtection(&DlpCaptureImmutableRundown)) return;
    for (i = 0; i < DLP_CAPTURE_IMMUTABLE_LIMIT; ++i) {
        lease = NULL;
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&DlpCaptureImmutableLock);
        if (DlpCaptureImmutableTable[i].State == 2 &&
            DlpCaptureImmutableTable[i].Instance == Instance) {
            lease = &DlpCaptureImmutableTable[i];
            lease->State = 3;
        }
        ExReleasePushLockExclusive(&DlpCaptureImmutableLock); KeLeaveCriticalRegion();
        if (lease != NULL) DlpCaptureImmutableClose(lease);
    }
    ExReleaseRundownProtection(&DlpCaptureImmutableRundown);
}
static BOOLEAN DlpCaptureTrustedIo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects)
{
    LONG pid = (LONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    LONG service = InterlockedCompareExchange(&gDlpData.ServicePid, 0, 0);
    /* No agent, no gate (see DlpCaptureAgentAbsent): a persisted Enforce policy
     * must not be able to deny the files Windows needs to start. */
    BOOLEAN agentAbsent = DlpCaptureAgentAbsent(
        (ULONG)InterlockedCompareExchange(&gDlpData.CaptureScope, 0, 0), service);
    return Objects->FileObject == NULL ||
        FlagOn(Objects->FileObject->Flags, FO_VOLUME_OPEN) || agentAbsent ||
        pid == DLP_SYSTEM_PID || (service != 0 && pid == service) || DlpClassifyActive();
}
/* Create-time containment -- share exclusion, the immutable lease table and the
 * reader grant book -- belongs to the directory scope alone.
 *
 * It has to classify before it knows whether a file matters, so it takes a
 * lease on every eligible open and denies every open that is not a plain
 * read-only FILE_OPEN. Bounded by a configured folder that is the point. Under
 * the sensitivity scope "every eligible open" is every open on the machine:
 * the fixed lease table would be exhausted by ordinary work and every
 * write-intent open on the box would be denied at PreCreate. The sensitivity
 * scope therefore enforces on the read path, where the classification is
 * already known and the reader's windows are excluded before any byte is
 * released -- the same place, and the same evidence, as every other channel. */
static BOOLEAN DlpCaptureCreateContainment(VOID)
{
    return (ULONG)InterlockedCompareExchange(&gDlpData.CaptureScope, 0, 0) ==
        DLP_CAPTURE_SCOPE_DIRECTORIES;
}
static ULONG DlpCaptureScope(PFLT_CALLBACK_DATA Data, BOOLEAN CacheOnly)
{
    PFLT_FILE_NAME_INFORMATION name = NULL;
    ULONG i, mode = (ULONG)InterlockedCompareExchange(&gDlpData.CaptureMode, 0, 0);
    BOOLEAN watched = FALSE;
    NTSTATUS status;
    if (mode == 0) return 0;
    /* Sensitivity scope: every file is in scope and the classification decides,
     * as on the USB, clipboard and network channels. No name resolution, so a
     * file whose name cannot be resolved is covered rather than guessed at. */
    if ((ULONG)InterlockedCompareExchange(&gDlpData.CaptureScope, 0, 0) ==
            DLP_CAPTURE_SCOPE_SENSITIVITY)
        return mode;
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED |
        (CacheOnly ? FLT_FILE_NAME_QUERY_CACHE_ONLY : FLT_FILE_NAME_QUERY_DEFAULT), &name);
    /* An unresolved scope is not permission to release bytes in Enforce. */
    if (!NT_SUCCESS(status) || name == NULL) return mode;
    KeEnterCriticalRegion(); ExAcquirePushLockShared(&gDlpData.CaptureLock);
    mode = gDlpData.CaptureConfig.Mode;
    for (i = 0; i < gDlpData.CaptureConfig.RootCount; ++i) {
        UNICODE_STRING root;
        RtlInitUnicodeString(&root, gDlpData.CaptureConfig.Roots[i]);
        if (RtlPrefixUnicodeString(&root, &name->Name, TRUE) &&
            (name->Name.Length == root.Length || name->Name.Buffer[root.Length / sizeof(WCHAR)] == L'\\')) {
            watched = TRUE; break;
        }
    }
    ExReleasePushLockShared(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
    FltReleaseFileNameInformation(name);
    return watched ? mode : 0;
}
/* Catch writable views that predate capture activation/context creation. The
 * MM query is a conservative rejection, NOT an atomic mapping lease. A clean
 * activation boundary must still discard old section handles and views. */
static BOOLEAN DlpCaptureMappedStateSafe(PFILE_OBJECT FileObject, PDLP_STREAM_CONTEXT ctx)
{
    KIRQL irql;
    if (KeGetCurrentIrql() > APC_LEVEL || FileObject == NULL ||
        FileObject->SectionObjectPointer == NULL) return FALSE;
    if (MmDoesFileHaveUserWritableReferences(FileObject->SectionObjectPointer) == 0) return TRUE;
    /* A mapped writer can change cache pages without a write IRP. Once seen,
     * no verdict on this context can prove an immutable content interval. */
    KeAcquireSpinLock(&ctx->InspectionLock, &irql);
    InterlockedExchange(&ctx->WritableMapped, 1);
    ctx->CaptureClassifiedClean = 0;
    ctx->CaptureVerdict = DLP_EXFIL_UNKNOWN;
    KeReleaseSpinLock(&ctx->InspectionLock, irql);
    return FALSE;
}
static BOOLEAN DlpCaptureObjectImmutable(PCFLT_RELATED_OBJECTS Objects)
{
    PDLP_STREAM_CONTEXT stream = NULL;
    BOOLEAN immutable = FALSE;
    if (Objects->FileObject != NULL && KeGetCurrentIrql() <= APC_LEVEL &&
        NT_SUCCESS(FltGetStreamContext(Objects->Instance, Objects->FileObject,
            (PFLT_CONTEXT *)&stream)) && stream != NULL) {
        immutable = InterlockedCompareExchange(&stream->CaptureImmutable, 0, 0) != 0;
        FltReleaseContext((PFLT_CONTEXT)stream);
    }
    return immutable;
}
/* No classifier/IPC on section acquisition or unsafe nested I/O. Only a
 * complete CLEAN result for the unchanged stream/current policy can pass.
 * A positive classification is never a transferable capture-admission lease. */
static LONG DlpCaptureStreamVerdict(PDLP_STREAM_CONTEXT ctx, PBOOLEAN Positive)
{
    KIRQL irql;
    LONG result = DLP_EXFIL_UNKNOWN;
    LONG64 generation = InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0);
    KeAcquireSpinLock(&ctx->InspectionLock, &irql);
    if (ctx->CaptureImmutable == 2) {
        if (DlpCaptureSnapshotReusable(ctx->CaptureImmutable, ctx->CaptureVerdict,
                ctx->CaptureClassifiedClean, ctx->CapturePositive,
                ctx->CaptureVersion, ctx->ContentVersion, ctx->CaptureEpoch,
                InterlockedCompareExchange(&gDlpData.Epoch, 0, 0),
                ctx->WritesInFlight, ctx->WritableMapped,
                InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0),
                ctx->CaptureGeneration, generation,
                InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0))) {
            result = ctx->CaptureVerdict;
        }
        if (Positive != NULL) *Positive = result == DLP_EXFIL_DENY;
        KeReleaseSpinLock(&ctx->InspectionLock, irql);
        return result;
    }
    if (ctx->CaptureVersion == ctx->ContentVersion &&
        ctx->CaptureEpoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
        ctx->WritesInFlight == 0 && ctx->WritableMapped == 0 &&
        ctx->CaptureGeneration == generation &&
        InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) == 0 &&
        InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0) == 0) {
        if (ctx->CaptureVerdict == DLP_EXFIL_DENY && ctx->CapturePositive != 0) {
            result = DLP_EXFIL_DENY;
            if (Positive != NULL) *Positive = TRUE;
        } else if (DlpCaptureCleanReusable(ctx->CaptureVerdict, ctx->CaptureClassifiedClean,
                ctx->CaptureVersion, ctx->ContentVersion, ctx->CaptureEpoch,
                InterlockedCompareExchange(&gDlpData.Epoch, 0, 0),
                ctx->WritesInFlight, ctx->WritableMapped,
                InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0),
                ctx->CaptureGeneration, generation,
                InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0))) {
            result = DLP_EXFIL_ALLOW;
        }
    }
    if (generation != InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0) ||
        ctx->CaptureEpoch != InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) ||
        InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0) != 0) {
        result = DLP_EXFIL_UNKNOWN;
        if (Positive != NULL) *Positive = FALSE;
    }
    KeReleaseSpinLock(&ctx->InspectionLock, irql);
    return result;
}
static BOOLEAN DlpCaptureCachedAllow(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects)
{
    PDLP_STREAM_CONTEXT ctx = NULL;
    BOOLEAN allow = FALSE;
    LONG epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    if (gDlpData.CaptureMode == 0 || DlpCaptureTrustedIo(Data, Objects)) return TRUE;
    if (gDlpData.CaptureMode == 1)
        return epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    if (KeGetCurrentIrql() > APC_LEVEL) return FALSE;
    /* No lease is taken outside the directory scope, so there is no committed
     * immutable stream to require here. The read path holds the decision. */
    if (!DlpCaptureCreateContainment() || DlpCaptureScope(Data, TRUE) != 2)
        return epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    if (NT_SUCCESS(FltGetStreamContext(Objects->Instance, Objects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        allow = DlpCaptureMappedStateSafe(Objects->FileObject, ctx) &&
            DlpCaptureStreamVerdict(ctx, NULL) == DLP_EXFIL_ALLOW;
        FltReleaseContext((PFLT_CONTEXT)ctx);
    }
    return allow && epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
}
static BOOLEAN DlpCaptureObserve(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS Objects)
{
    PFLT_FILE_NAME_INFORMATION name = NULL;
    BOOLEAN positive = FALSE, block = FALSE;
    ULONG mode, pid;
    LONG epoch;
    NTSTATUS status;
    const UCHAR metadataHash[32] = {0};
    if (gDlpData.CaptureMode == 0 || DlpCaptureTrustedIo(Data, Objects)) return TRUE;
    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    mode = DlpCaptureScope(Data, FALSE);
    if (mode == 0) return epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (DlpExfilClassifyAndCache(Objects, Data, pid, &positive, DLP_REASON_CAPTURE_READ, NULL) == DLP_EXFIL_ALLOW) {
        return epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
            (mode != 2 || DlpCaptureCachedAllow(Data, Objects));
    }
    /* Not classified. The admin's selection decides, because under a
     * machine-wide scope this covers every unclassifiable read on the box. A
     * file that IS classified sensitive never reaches here. */
    if (!positive)
        return !DlpCaptureShouldDenyUnknown(mode,
                   (ULONG)InterlockedCompareExchange(&gDlpData.CaptureUnknownAction, 0, 0)) &&
            epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &name);
    if (!NT_SUCCESS(status) || name == NULL)
        return mode != 2 && epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    status = DlpQueryVerdict(&name->Name, 0, pid, NULL, 0, FALSE,
        DLP_REASON_CAPTURE_OBSERVE, metadataHash, 0, FALSE, &block);
    FltReleaseFileNameInformation(name);
    return epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
        (mode != 2 || (status == STATUS_SUCCESS && !block));
}

FLT_PREOP_CALLBACK_STATUS FLTAPI
DlpPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG access, options;
    *CompletionContext = NULL;
    if (gDlpData.CaptureMode != 2 || !DlpCaptureCreateContainment() ||
            DlpCaptureTrustedIo(Data, FltObjects))
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || IoGetTopLevelIrp() != NULL) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED; Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    if (DlpCaptureScope(Data, FALSE) != 2) return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    options = Data->Iopb->Parameters.Create.Options;
    if (FlagOn(options, FILE_DIRECTORY_FILE)) return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) goto deny;
    access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if ((access & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_EXECUTE |
            GENERIC_READ | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED | DELETE |
            FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER)) == 0 &&
        (options >> 24) == FILE_OPEN && !FlagOn(options, FILE_DELETE_ON_CLOSE))
        return FLT_PREOP_SUCCESS_WITH_CALLBACK; /* metadata only: no bytes or mappings */
    if (!DlpCaptureReadOnlyOpenValid(access, options, Data->Iopb->Parameters.Create.ShareAccess)) goto deny;
    *CompletionContext = (PVOID)(ULONG_PTR)1; /* eligible, still unadmitted */
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
deny:
    Data->IoStatus.Status = STATUS_ACCESS_DENIED; Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static NTSTATUS DlpCaptureImmutableBegin(PCFLT_RELATED_OBJECTS Objects,
    PFLT_CALLBACK_DATA Data, LONG Epoch, PDLP_STREAM_CONTEXT *Stream,
    PDLP_CAPTURE_IMMUTABLE_LEASE *Lease, PBOOLEAN NewLease)
{
    NTSTATUS status;
    PDLP_STREAM_CONTEXT ctx = NULL, prior = NULL, same = NULL;
    PDLP_INSTANCE_CONTEXT instance = NULL;
    PFLT_FILE_NAME_INFORMATION name = NULL;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK io;
    FILE_STANDARD_INFORMATION info;
    ULONG i, freeIndex = DLP_CAPTURE_IMMUTABLE_LIMIT;
    KIRQL irql;
    *Stream = NULL; *Lease = NULL; *NewLease = FALSE;
    if (FlagOn(Objects->FileObject->Flags, FO_NO_INTERMEDIATE_BUFFERING)) return STATUS_NOT_SUPPORTED;
    status = FltGetInstanceContext(Objects->Instance, (PFLT_CONTEXT *)&instance);
    if (!NT_SUCCESS(status) || instance == NULL) return STATUS_NOT_SUPPORTED;
    i = instance->CaptureImmutableSupported;
    FltReleaseContext((PFLT_CONTEXT)instance);
    if (i == 0) return STATUS_NOT_SUPPORTED;
    status = FltGetStreamContext(Objects->Instance, Objects->FileObject, (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status)) {
        status = FltAllocateContext(gDlpData.Filter, FLT_STREAM_CONTEXT, sizeof(*ctx),
            NonPagedPoolNx, (PFLT_CONTEXT *)&ctx);
        if (!NT_SUCCESS(status)) return status;
        RtlZeroMemory(ctx, sizeof(*ctx));
        KeInitializeSpinLock(&ctx->InspectionLock);
        status = FltSetStreamContext(Objects->Instance, Objects->FileObject,
            FLT_SET_CONTEXT_KEEP_IF_EXISTS, (PFLT_CONTEXT)ctx, (PFLT_CONTEXT *)&prior);
        if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED && prior != NULL) {
            FltReleaseContext((PFLT_CONTEXT)ctx); ctx = prior;
        } else if (!NT_SUCCESS(status)) {
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return status;
        }
    }
    if (ctx == NULL) return STATUS_NOT_SUPPORTED;
    *Stream = ctx;
    KeEnterCriticalRegion(); ExAcquirePushLockShared(&gDlpData.CaptureLock);
    if (gDlpData.CaptureMode != 2 || gDlpData.CaptureMaintenance != 0 || Epoch != gDlpData.Epoch) {
        ExReleasePushLockShared(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        return STATUS_RETRY;
    }
    ExAcquirePushLockExclusive(&DlpCaptureImmutableLock);
    for (i = 0; i < DLP_CAPTURE_IMMUTABLE_LIMIT; ++i) {
        if (DlpCaptureImmutableTable[i].State == 0) { freeIndex = i; continue; }
        if (DlpCaptureImmutableTable[i].Stream == ctx) {
            status = DlpCaptureImmutableTable[i].State == 2 ? STATUS_SUCCESS : STATUS_RETRY;
            if (NT_SUCCESS(status)) *Lease = &DlpCaptureImmutableTable[i];
            goto reserved;
        }
    }
    status = STATUS_INSUFFICIENT_RESOURCES;
    if (freeIndex == DLP_CAPTURE_IMMUTABLE_LIMIT) goto reserved;
    KeAcquireSpinLock(&ctx->InspectionLock, &irql);
    if (ctx->WritesInFlight != 0 || ctx->WritableMapped != 0) {
        KeReleaseSpinLock(&ctx->InspectionLock, irql);
        status = STATUS_ACCESS_DENIED; goto reserved;
    }
    InterlockedExchange(&ctx->CaptureImmutable, 1);
    KeReleaseSpinLock(&ctx->InspectionLock, irql);
    *Lease = &DlpCaptureImmutableTable[freeIndex];
    (*Lease)->State = 1;
    (*Lease)->Stream = ctx;
    FltReferenceContext((PFLT_CONTEXT)ctx);
    InterlockedIncrement(&DlpCaptureImmutableCount);
    *NewLease = TRUE;
    status = STATUS_SUCCESS;
reserved:
    ExReleasePushLockExclusive(&DlpCaptureImmutableLock);
    ExReleasePushLockShared(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
    if (!NT_SUCCESS(status) || !*NewLease) return status;
    status = FltObjectReference(Objects->Instance);
    if (!NT_SUCCESS(status)) return status;
    (*Lease)->Instance = Objects->Instance;
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &name);
    if (!NT_SUCCESS(status) || name == NULL) return STATUS_OBJECT_NAME_NOT_FOUND;
    InitializeObjectAttributes(&attributes, &name->Name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL, NULL);
    /* A real kernel HANDLE, retained beyond user cleanup, owns share exclusion.
     * Never ignore sharing checks or reuse a path-only classification. */
    status = FltCreateFileEx2(gDlpData.Filter, Objects->Instance, &(*Lease)->Handle,
        &(*Lease)->FileObject, FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &attributes, &io, NULL, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0, 0, NULL);
    FltReleaseFileNameInformation(name);
    if (!NT_SUCCESS(status)) return status;
    status = FltGetStreamContext(Objects->Instance, (*Lease)->FileObject, (PFLT_CONTEXT *)&same);
    if (!NT_SUCCESS(status) || same == NULL) return STATUS_NOT_SUPPORTED;
    i = same == ctx;
    FltReleaseContext((PFLT_CONTEXT)same);
    if (i == 0) return STATUS_FILE_INVALID;
    RtlZeroMemory(&info, sizeof(info));
    status = FltQueryInformationFile(Objects->Instance, (*Lease)->FileObject,
        &info, sizeof(info), FileStandardInformation, NULL);
    if (!NT_SUCCESS(status) || info.Directory || info.DeletePending || info.NumberOfLinks != 1 ||
        !DlpCaptureMappedStateSafe((*Lease)->FileObject, ctx)) return STATUS_ACCESS_DENIED;
    /* Share exclusion has removed all user write sources. Persist older
     * dirty cache pages before classifying the immutable contents; ordinary
     * edits stay denied, but paging writeback must remain possible. */
    status = FltFlushBuffers(Objects->Instance, (*Lease)->FileObject);
    if (!NT_SUCCESS(status)) return status;
    return STATUS_SUCCESS;
}

FLT_POSTOP_CALLBACK_STATUS FLTAPI
DlpPostCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
              _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    NTSTATUS status = STATUS_ACCESS_DENIED;
    PDLP_STREAM_CONTEXT stream = NULL;
    PDLP_HANDLE_CONTEXT handle = NULL;
    PDLP_CAPTURE_IMMUTABLE_LEASE lease = NULL;
    DLP_CAPTURE_GRANT_TOKEN grant = {0};
    BOOLEAN newLease = FALSE, reserved = FALSE, admitted = FALSE, directory = FALSE;
    PEPROCESS reader;
    LONG epoch, verdict;
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        !NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE)
        return FLT_POSTOP_FINISHED_PROCESSING;
    /* DlpPostCreatePolicy carries the sensitivity scope: its DlpCaptureObserve
     * call is the round trip that has the agent exclude this reader's windows
     * before any byte is released, and it fails the open closed if that cannot
     * be verified. No lease, no grant and no managed-session proof. */
    if (gDlpData.CaptureMode != 2 || !DlpCaptureCreateContainment() ||
            DlpCaptureTrustedIo(Data, FltObjects))
        return DlpPostCreatePolicy(Data, FltObjects, CompletionContext, Flags);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || IoGetTopLevelIrp() != NULL) goto deny;
    if (DlpCaptureScope(Data, FALSE) != 2 && !DlpCaptureObjectImmutable(FltObjects))
        return DlpPostCreatePolicy(Data, FltObjects, CompletionContext, Flags);
    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &directory)) && directory)
        return DlpPostCreatePolicy(Data, FltObjects, CompletionContext, Flags);
    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) goto deny;
    if ((Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess &
            (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED)) == 0)
        return DlpPostCreatePolicy(Data, FltObjects, CompletionContext, Flags);
    if (CompletionContext != (PVOID)(ULONG_PTR)1 ||
        !DlpCaptureReadOnlyOpenValid(Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess,
            Data->Iopb->Parameters.Create.Options, Data->Iopb->Parameters.Create.ShareAccess)) goto deny;
    reader = FltGetRequestorProcess(Data);
    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    /* Explicit fresh-domain evidence is mandatory even for clean mappings.
     * Existing handles/views cannot silently become covered by a policy ACK. */
    if (reader == NULL || !DlpCaptureActivationReady(reader, (ULONG)epoch)) goto deny;
    if (!ExAcquireRundownProtection(&DlpCaptureImmutableRundown)) goto deny;
    status = DlpCaptureImmutableBegin(FltObjects, Data, epoch, &stream, &lease, &newLease);
    if (!NT_SUCCESS(status)) goto release;
    (VOID)DlpPostCreatePolicy(Data, FltObjects, CompletionContext, Flags);
    if (!NT_SUCCESS(Data->IoStatus.Status)) goto release;
    verdict = DlpCaptureStreamVerdict(stream, NULL);
    if (verdict != DLP_EXFIL_ALLOW && verdict != DLP_EXFIL_DENY) goto release;
    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT *)&handle);
    if (!NT_SUCCESS(status)) {
        status = FltAllocateContext(gDlpData.Filter, FLT_STREAMHANDLE_CONTEXT, sizeof(*handle),
            NonPagedPoolNx, (PFLT_CONTEXT *)&handle);
        if (!NT_SUCCESS(status)) goto release;
        RtlZeroMemory(handle, sizeof(*handle));
        status = FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
            FLT_SET_CONTEXT_KEEP_IF_EXISTS, (PFLT_CONTEXT)handle, NULL);
        if (!NT_SUCCESS(status)) goto release;
    }
    if (verdict == DLP_EXFIL_DENY) {
        status = DlpCaptureGrantAcquire(reader, (ULONG)epoch, &grant);
        if (!NT_SUCCESS(status)) goto release;
        reserved = TRUE;
    }
    KeEnterCriticalRegion(); ExAcquirePushLockShared(&gDlpData.CaptureLock);
    if (gDlpData.CaptureMode == 2 && gDlpData.CaptureMaintenance == 0 && epoch == gDlpData.Epoch &&
        DlpCaptureActivationReady(reader, (ULONG)epoch) &&
        DlpCaptureStreamVerdict(stream, NULL) == verdict && stream->CaptureImmutable != 0) {
        status = reserved ? DlpCaptureGrantCommit(&grant, reader, (ULONG)epoch) : STATUS_SUCCESS;
        if (NT_SUCCESS(status)) {
            reserved = FALSE;
            handle->CaptureReaderPid = (ULONG)(ULONG_PTR)PsGetProcessId(reader);
            handle->CaptureReaderCreated = (ULONGLONG)PsGetProcessCreateTimeQuadPart(reader);
            handle->CaptureReaderSession = PsGetProcessSessionId(reader);
            handle->CaptureOpenEpoch = epoch;
            ExAcquirePushLockExclusive(&DlpCaptureImmutableLock);
            lease->State = 2;
            InterlockedExchange(&stream->CaptureImmutable, 2);
            ExReleasePushLockExclusive(&DlpCaptureImmutableLock);
            InterlockedExchange(&handle->CaptureAdmitted, 1);
            admitted = TRUE;
        }
    }
    ExReleasePushLockShared(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
release:
    if (reserved) DlpCaptureGrantCancel(&grant);
    if (handle != NULL) FltReleaseContext((PFLT_CONTEXT)handle);
    if (!admitted && newLease && lease != NULL) {
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&DlpCaptureImmutableLock);
        lease->State = 3;
        ExReleasePushLockExclusive(&DlpCaptureImmutableLock); KeLeaveCriticalRegion();
        DlpCaptureImmutableClose(lease);
    }
    if (stream != NULL) FltReleaseContext((PFLT_CONTEXT)stream);
    ExReleaseRundownProtection(&DlpCaptureImmutableRundown);
    if (admitted || !NT_SUCCESS(Data->IoStatus.Status)) return FLT_POSTOP_FINISHED_PROCESSING;
deny:
    FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED; Data->IoStatus.Information = 0;
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI
DlpPostCreatePolicy(_Inout_ PFLT_CALLBACK_DATA Data,
              _In_ PCFLT_RELATED_OBJECTS FltObjects,
              _In_opt_ PVOID CompletionContext,
              _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    NTSTATUS status;
    PDLP_STREAM_CONTEXT ctx = NULL;
    ULONG desiredAccess;
    BOOLEAN wantsWrite;
    BOOLEAN isDirectory = FALSE;
    ULONG readReason;

    UNREFERENCED_PARAMETER(CompletionContext);

    /* Draining / failed creates: nothing to do. */
    if (Flags & FLTFL_POST_OPERATION_DRAINING) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status) ||
        Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* Supersede/overwrite can truncate without IRP_MJ_WRITE or SET_INFORMATION.
     * Invalidate before the service/system skip and before checking read grants. */
    if ((Data->IoStatus.Information == FILE_OVERWRITTEN || Data->IoStatus.Information == FILE_SUPERSEDED) &&
        KeGetCurrentIrql() <= APC_LEVEL && FltObjects->FileObject != NULL &&
        NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        DlpInvalidateStream(ctx);
        InterlockedExchange(&ctx->Dirty, 1);
        InterlockedExchange(&ctx->Inspected, 0);
        FltReleaseContext((PFLT_CONTEXT)ctx); ctx = NULL;
    }

    /* Item 1: single top-of-callback gate (self-skip / paging / FileObject /
     * IRQL / re-entrancy). Same discipline as the up-call sites so the bypass
     * logic cannot drift between callbacks. */
    if (DlpShouldSkip(Data, FltObjects)) {
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL &&
            (Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess &
                (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0 &&
            !DlpCaptureCachedAllow(Data, FltObjects)) {
            FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* Skip directory opens -- we only score files (SPEC 2.2). */
    status = FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDirectory);
    if (NT_SUCCESS(status) && isDirectory) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if((desiredAccess & (FILE_READ_DATA|FILE_EXECUTE|GENERIC_READ|GENERIC_ALL|MAXIMUM_ALLOWED))!=0 &&
        !DlpCaptureObserve(Data,FltObjects)){
        FltCancelFileOpen(FltObjects->Instance,FltObjects->FileObject);
        Data->IoStatus.Status=STATUS_ACCESS_DENIED;Data->IoStatus.Information=0;return FLT_POSTOP_FINISHED_PROCESSING;
    }
    readReason = DlpReadReason(Data);

    /* Separately enabled remote scope overrides even an approved local reader.
     * Do not mutate the legacy reader list or its unknown/failure settings. */
    if ((desiredAccess & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_ALL | MAXIMUM_ALLOWED)) != 0) {
        ULONG unknownAction;
        ULONG remoteMode = DlpRemoteScopeMode(Data, FALSE, &unknownAction);
        if (remoteMode != DLP_REMOTE_OFF) {
            ULONG remotePid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
            BOOLEAN positive = FALSE;
            BOOLEAN reported = FALSE;
            ULONG remoteReason = remoteMode == DLP_REMOTE_AUDIT ? DLP_REASON_REMOTE_AUDIT : DLP_REASON_REMOTE_READ;
            if (DlpExfilClassifyAndCache(FltObjects, Data, remotePid, &positive, remoteReason, &reported) == DLP_EXFIL_DENY) {
                BOOLEAN deny = DlpRemoteShouldDeny(remoteMode, unknownAction, positive);
                DlpAuditRead(FltObjects, remotePid, !deny ?
                    (positive ? DLP_REASON_REMOTE_WOULD_SENSITIVE : DLP_REASON_REMOTE_WOULD_UNKNOWN) :
                    (positive ? DLP_REASON_REMOTE_DENY_SENSITIVE : DLP_REASON_REMOTE_DENY_UNKNOWN), reported);
                if (deny) {
                    FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                    return FLT_POSTOP_FINISHED_PROCESSING;
                }
            }
        }
    }

    /* Open-time read-deny (exfil channel). An untrusted process opening an
     * in-scope SENSITIVE file for read is denied the OPEN itself
     * (FltCancelFileOpen) -- so no delegate, preview map, or transient worker of
     * that process can pull the bytes even when a DIFFERENT (unflagged) PID
     * issues the actual read. Closes the multi-process evasion where the flagged
     * tool opens the file but hands the read to Explorer's preview map or a
     * short-lived worker that races the agent's ~2 s PID push. Gated exactly like
     * DlpPreRead (read-deny enabled + exfil PID + a read-capable open); scope and
     * sensitivity come from the shared classifier, whose SensFile/CleanFile cache
     * makes repeat opens O(1). A non-read open falls through to the write path. */
    if (DlpReadMode(readReason) != DLP_EXFILREAD_DISABLED &&
        (desiredAccess & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ |
                          GENERIC_ALL | MAXIMUM_ALLOWED)) != 0) {
        ULONG exfilPid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
        BOOLEAN positive = FALSE;
        /* The classify runs in BOTH monitor and enforce (its up-call is what raises
         * the would-block / block incident); only ENFORCE cancels the open. */
        if ((readReason == DLP_REASON_BLUETOOTH || DlpExfilLookup(exfilPid) || DlpSessionIsRemote(Data)) &&
            DlpExfilClassifyAndCache(FltObjects, Data, exfilPid, &positive, readReason, NULL) == DLP_EXFIL_DENY &&
            positive &&
            DlpReadMode(readReason) == DLP_EXFILREAD_ENABLED) {
            /* Cancel the OPEN only on a POSITIVE sensitive match — never on the
             * fail-safe (empty/new/unreadable) path, which would otherwise break
             * the creation of ordinary files by untrusted apps. Fail-safe reads
             * are still denied on the READ path (DlpPreRead). MONITOR: allow. */
            FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_POSTOP_FINISHED_PROCESSING;
        }
    }

    /* Preview guard (preview_guard.h): Explorer and the preview hosts are trusted
     * readers, so the read-deny above never looks at them, yet the preview pane
     * they drive shows a document outside every viewer protection. Refuse them a
     * sensitive file except as the source of an Explorer copy. Enforce only; the
     * read-deny watch scope bounds the classification as for every read. */
    if (DlpReadMode(DLP_REASON_READ) == DLP_EXFILREAD_ENABLED &&
        (desiredAccess & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ |
                          GENERIC_ALL | MAXIMUM_ALLOWED)) != 0) {
        ULONG role = DlpPreviewRole(Data);
        BOOLEAN copyKnown = FALSE, copySource = FALSE;
        if (role != DLP_PREVIEW_ROLE_NONE)
            copySource = DlpOpenedAsCopySource(FltObjects->FileObject, &copyKnown);
        if (DlpPreviewGuardApplies(role, copyKnown, copySource)) {
            ULONG previewPid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
            BOOLEAN positive = FALSE, reported = FALSE;
            if (DlpExfilClassifyAndCache(FltObjects, Data, previewPid, &positive,
                    DLP_REASON_READ, &reported) == DLP_EXFIL_DENY &&
                DlpPreviewGuardDeny(role, copyKnown, copySource, positive)) {
                DlpAuditRead(FltObjects, previewPid, DLP_REASON_READ, reported);
                FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_POSTOP_FINISHED_PROCESSING;
            }
        }
    }

    /* Only track opens that could write: a read-only open cannot leak new
     * content onto the media. */
    wantsWrite = (desiredAccess &
                  (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | DELETE)) != 0;
    if (!wantsWrite) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* Allocate + attach a stream context (idempotent: reuse if present). */
    status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                 (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status)) {
        status = FltAllocateContext(gDlpData.Filter, FLT_STREAM_CONTEXT,
                                    sizeof(DLP_STREAM_CONTEXT), NonPagedPoolNx,
                                    (PFLT_CONTEXT *)&ctx);
        if (!NT_SUCCESS(status)) {
            return FLT_POSTOP_FINISHED_PROCESSING;   /* fail-safe: just don't track */
        }
        ctx->WriteCandidate = 1;
        ctx->Dirty = 0;
        ctx->Inspected = 0;
        ctx->Epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0); /* item 4 */
        ctx->BluetoothVerdict = DLP_EXFIL_UNKNOWN;
        ctx->BluetoothPositive = 0;
        ctx->BluetoothEpoch = 0;
        ctx->ExfilVerdict = DLP_EXFIL_UNKNOWN;   /* contexts are NOT zeroed by FltMgr */
        ctx->RemoteVerdict = DLP_EXFIL_UNKNOWN; ctx->RemotePositive = 0;
        ctx->RemoteEpoch = 0; ctx->RemoteClassifiedClean = 0;
        ctx->CaptureVerdict = DLP_EXFIL_UNKNOWN; ctx->CapturePositive = 0;
        ctx->CaptureEpoch = 0; ctx->CaptureVersion = 0; ctx->CaptureClassifiedClean = 0; ctx->CaptureGeneration = 0; ctx->CaptureImmutable = 0;
        ctx->WriteEvicted = 0;
                KeInitializeSpinLock(&ctx->InspectionLock); RtlZeroMemory(&ctx->Inspection, sizeof(ctx->Inspection));
                ctx->ContentVersion = 0; ctx->VerdictVersion = 0; ctx->WritesInFlight = 0; ctx->WritableMapped = 0; ctx->NativeUnknownKind = 0; ctx->NativeUnknownVersion = 0; ctx->NativeUnknownEpoch = 0; ctx->OsFileClass = 0; ctx->OsFileVersion = 0;
        ctx->ExfilPositive = 0;

        status = FltSetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                     FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                     (PFLT_CONTEXT)ctx, NULL);
        if (!NT_SUCCESS(status)) {
            /* Another thread attached first, or it cannot be set -- benign. */
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return FLT_POSTOP_FINISHED_PROCESSING;
        }
    } else {
        InterlockedExchange(&ctx->WriteCandidate, 1);
    }

    FltReleaseContext((PFLT_CONTEXT)ctx);
    return FLT_POSTOP_FINISHED_PROCESSING;
}


/* ------------------------------------------------------------------------- *
 *  IRP_MJ_WRITE (pre) -- mark the stream dirty; do NOT scan here            *
 * ------------------------------------------------------------------------- */
static VOID
DlpInvalidateStream(_Inout_ PDLP_STREAM_CONTEXT Ctx)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&Ctx->InspectionLock, &oldIrql);
    InterlockedIncrement(&Ctx->ContentVersion);
    Ctx->Inspection.Valid = 0;
    Ctx->CaptureVerdict = DLP_EXFIL_UNKNOWN;
    Ctx->CapturePositive = 0;
    Ctx->CaptureClassifiedClean = 0;
    KeReleaseSpinLock(&Ctx->InspectionLock, oldIrql);
    InterlockedExchange(&Ctx->NativeUnknownKind, 0);
    InterlockedExchange(&Ctx->ExfilVerdict, DLP_EXFIL_UNKNOWN);
    InterlockedExchange(&Ctx->RemoteVerdict, DLP_EXFIL_UNKNOWN);
    InterlockedExchange(&Ctx->RemotePositive, 0);
    InterlockedExchange(&Ctx->RemoteClassifiedClean, 0);
    InterlockedExchange(&Ctx->ExfilPositive, 0);
    InterlockedExchange(&Ctx->BluetoothVerdict, DLP_EXFIL_UNKNOWN);
    InterlockedExchange(&Ctx->BluetoothPositive, 0);
}

FLT_PREOP_CALLBACK_STATUS FLTAPI
DlpPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
            _In_ PCFLT_RELATED_OBJECTS FltObjects,
            _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PDLP_STREAM_CONTEXT ctx = NULL;
    *CompletionContext = NULL;
    // Paging writes and trusted/service writes mutate the same data. Invalidate
    // both before and after the actual operation; no FS calls or IPC in post-op.
    if (KeGetCurrentIrql() <= APC_LEVEL && FltObjects->FileObject != NULL &&
        NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        KIRQL immutableIrql;
        KeAcquireSpinLock(&ctx->InspectionLock, &immutableIrql);
        if (ctx->CaptureImmutable != 0) {
            KeReleaseSpinLock(&ctx->InspectionLock, immutableIrql);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            /* Cache Manager can still persist pages dirtied before the guard
             * was acquired. With no writable handles/views, this is writeback
             * of the same logical bytes, not a new edit. Denying it corrupts
             * ordinary cache flushing. Kernel components are trusted here. */
            if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO))
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
            Data->IoStatus.Status = STATUS_ACCESS_DENIED; Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        InterlockedIncrement(&ctx->WritesInFlight);
        KeReleaseSpinLock(&ctx->InspectionLock, immutableIrql);
        DlpInvalidateStream(ctx);
        InterlockedExchange(&ctx->Dirty, 1);
        InterlockedExchange(&ctx->Inspected, 0);
        *CompletionContext = ctx; // reference retained for post-op
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS FLTAPI
DlpPostWrite(_Inout_ PFLT_CALLBACK_DATA Data,
             _In_ PCFLT_RELATED_OBJECTS FltObjects,
             _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PDLP_STREAM_CONTEXT ctx = (PDLP_STREAM_CONTEXT)CompletionContext;
    UNREFERENCED_PARAMETER(Data); UNREFERENCED_PARAMETER(FltObjects); UNREFERENCED_PARAMETER(Flags);
    if (ctx != NULL) {
        DlpInvalidateStream(ctx);
        InterlockedDecrement(&ctx->WritesInFlight);
        FltReleaseContext((PFLT_CONTEXT)ctx);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ------------------------------------------------------------------------- *
 *  IRP_MJ_SET_INFORMATION (pre) -- catch rename INTO the removable volume   *
 * ------------------------------------------------------------------------- */
FLT_PREOP_CALLBACK_STATUS FLTAPI
DlpPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                     _In_ PCFLT_RELATED_OBJECTS FltObjects,
                     _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass;
    PDLP_STREAM_CONTEXT ctx = NULL;
    NTSTATUS status;

    *CompletionContext = NULL;

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    /* Position, access times and other ordinary metadata do not change bytes
     * or names. Invalidating on every seek defeats cross-open classification
     * and makes whole-drive runtime reads continually re-enter the scanner. */
    if (infoClass != FileAllocationInformation &&
        infoClass != FileEndOfFileInformation &&
        infoClass != FileValidDataLengthInformation &&
        infoClass != FileRenameInformation && infoClass != FileRenameInformationEx &&
        infoClass != FileRenameInformationBypassAccessCheck && infoClass != FileRenameInformationExBypassAccessCheck &&
        infoClass != FileLinkInformation && infoClass != FileLinkInformationEx &&
        infoClass != FileLinkInformationBypassAccessCheck && infoClass != FileLinkInformationExBypassAccessCheck &&
        infoClass != FileShortNameInformation &&
        infoClass != FileDispositionInformation && infoClass != FileDispositionInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (KeGetCurrentIrql() <= APC_LEVEL && FltObjects->FileObject != NULL &&
        NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        KIRQL immutableIrql;
        KeAcquireSpinLock(&ctx->InspectionLock, &immutableIrql);
        if (ctx->CaptureImmutable != 0) {
            KeReleaseSpinLock(&ctx->InspectionLock, immutableIrql);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED; Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        InterlockedIncrement(&ctx->WritesInFlight);
        KeReleaseSpinLock(&ctx->InspectionLock, immutableIrql);
        DlpInvalidateStream(ctx);
        InterlockedExchange(&ctx->BluetoothVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->BluetoothPositive, 0);
        InterlockedExchange(&ctx->ExfilVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->ExfilPositive, 0);
        *CompletionContext = ctx;
        ctx = NULL;
    }
    if (DlpShouldSkip(Data, FltObjects)) return *CompletionContext != NULL ?
        FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    /* A rename/move whose destination is on our (removable) instance means a
     * file arrived without any WRITE we would have seen -- treat it as a scan
     * candidate. Because we only attach to removable volumes, being on this
     * instance already implies the destination is removable media. */
    if (infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx) {

        status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                     (PFLT_CONTEXT *)&ctx);
        if (!NT_SUCCESS(status)) {
            status = FltAllocateContext(gDlpData.Filter, FLT_STREAM_CONTEXT,
                                        sizeof(DLP_STREAM_CONTEXT), NonPagedPoolNx,
                                        (PFLT_CONTEXT *)&ctx);
            if (NT_SUCCESS(status)) {
                ctx->WriteCandidate = 1;
                ctx->Dirty = 1;
                ctx->Inspected = 0;
                ctx->Epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0); /* item 4 */
                ctx->BluetoothVerdict = DLP_EXFIL_UNKNOWN;
                ctx->BluetoothPositive = 0;
                ctx->BluetoothEpoch = 0;
                ctx->ExfilVerdict = DLP_EXFIL_UNKNOWN;
                ctx->RemoteVerdict = DLP_EXFIL_UNKNOWN; ctx->RemotePositive = 0;
                ctx->RemoteEpoch = 0; ctx->RemoteClassifiedClean = 0;
        ctx->CaptureVerdict = DLP_EXFIL_UNKNOWN; ctx->CapturePositive = 0;
        ctx->CaptureEpoch = 0; ctx->CaptureVersion = 0; ctx->CaptureClassifiedClean = 0; ctx->CaptureGeneration = 0; ctx->CaptureImmutable = 0;
                ctx->WriteEvicted = 0;
                KeInitializeSpinLock(&ctx->InspectionLock); RtlZeroMemory(&ctx->Inspection, sizeof(ctx->Inspection));
                ctx->ContentVersion = 0; ctx->VerdictVersion = 0; ctx->WritesInFlight = 0; ctx->WritableMapped = 0; ctx->NativeUnknownKind = 0; ctx->NativeUnknownVersion = 0; ctx->NativeUnknownEpoch = 0; ctx->OsFileClass = 0; ctx->OsFileVersion = 0;
                ctx->ExfilPositive = 0;
                if (!NT_SUCCESS(FltSetStreamContext(
                        FltObjects->Instance, FltObjects->FileObject,
                        FLT_SET_CONTEXT_KEEP_IF_EXISTS, (PFLT_CONTEXT)ctx, NULL))) {
                    FltReleaseContext((PFLT_CONTEXT)ctx);
                    ctx = NULL;
                }
            } else {
                ctx = NULL;
            }
        } else {
            InterlockedExchange(&ctx->WriteCandidate, 1);
            InterlockedExchange(&ctx->BluetoothVerdict, DLP_EXFIL_UNKNOWN);
            InterlockedExchange(&ctx->BluetoothPositive, 0);
            InterlockedExchange(&ctx->Dirty, 1);
        }

        if (ctx != NULL) {
            FltReleaseContext((PFLT_CONTEXT)ctx);
        }
    }

    return *CompletionContext != NULL ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
}


/* ------------------------------------------------------------------------- *
 *  IRP_MJ_CLEANUP (pre) -- the inspection point (SPEC 2.2)                  *
 * ------------------------------------------------------------------------- */
FLT_PREOP_CALLBACK_STATUS FLTAPI
DlpPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
              _In_ PCFLT_RELATED_OBJECTS FltObjects,
              _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PDLP_STREAM_CONTEXT ctx = NULL;
    PDLP_INSTANCE_CONTEXT instCtx = NULL;
    ULONG volumeClass = DLP_VOL_REMOVABLE;   /* fallback: inspect-all */
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);

    if (DlpCaptureImmutableOwnFile(FltObjects->FileObject)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    /* Item 1: the single top-of-callback gate. Supersedes the old piecemeal
     * self-skip / paging / FileObject checks and ADDS the mandatory PASSIVE_LEVEL
     * + re-entrancy (IoGetTopLevelIrp) guards -- this is the CLEANUP inspection
     * point that up-calls (FltReadFile + FltSendMessage), so it must never run
     * at raised IRQL or nested inside another top-level FS operation. */
    if (DlpShouldSkip(Data, FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                 (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status) || ctx == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;   /* not a tracked write candidate */
    }

    /* Volume class recorded at InstanceSetup. Absent context => inspect-all
     * (fail-secure toward inspection; never silently skips a removable write). */
    status = FltGetInstanceContext(FltObjects->Instance, (PFLT_CONTEXT *)&instCtx);
    if (NT_SUCCESS(status) && instCtx != NULL) {
        volumeClass = instCtx->VolumeClass;
        FltReleaseContext((PFLT_CONTEXT)instCtx);
    }

    if (volumeClass == DLP_VOL_FIXED ||
        (volumeClass == DLP_VOL_NETWORK && !DlpConfigScanNetwork())) {
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Only dirty write-candidates, and only once per stream. */
    if (InterlockedCompareExchange(&ctx->Dirty, 0, 0) != 0 &&
        InterlockedCompareExchange(&ctx->WriteCandidate, 0, 0) != 0 &&
        InterlockedCompareExchange(&ctx->Inspected, 1, 0) == 0) {

        DlpInspectStream(Data, FltObjects, ctx, volumeClass);
    }

    FltReleaseContext((PFLT_CONTEXT)ctx);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


/*++
DlpInspectStream -- resolve the name, ask user-mode for a verdict, and on BLOCK
delete the file from the media (detect-and-quarantine, SPEC 2.5). PASSIVE_LEVEL
(cleanup pre-op), so FltGetFileNameInformation / FltSendMessage / file ops are
all legal here.

VolumeClass (Tier-1 extension) selects the scope:
  * REMOVABLE / NETWORK -> inspect every dirty candidate (as always).
  * FIXED               -> the name query is done lazily here (only for a dirty
                           candidate), then quick-rejected unless the path is
                           under a configured watch prefix -- keeping the C:
                           hot path cheap.
--*/
static VOID
DlpInspectStream(_Inout_ PFLT_CALLBACK_DATA Data,
                 _In_ PCFLT_RELATED_OBJECTS FltObjects,
                 _In_ PDLP_STREAM_CONTEXT Ctx,
                 _In_ ULONG VolumeClass)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN block = FALSE;
    ULONGLONG fileId;
    ULONG pid;
    PVOID content = NULL;
    ULONG contentBytes = 0;      /* bytes actually shipped to the service   */
    BOOLEAN truncated = FALSE;
    UCHAR fullHash[32] = {0};
    ULONGLONG fullSize = 0;
    BOOLEAN hashComplete = FALSE;   /* file was larger than the cap            */

    UNREFERENCED_PARAMETER(Ctx);

    fileId = (ULONGLONG)InterlockedIncrement64(&gDlpFileId);
    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);

    /* Resolve the file name. A failed name query must fail-safe per FailMode,
     * never crash (SPEC 2.4). */
    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        block = (gDlpData.FailMode == DLP_FAILMODE_BLOCK);
        if (block) {
            (VOID)DlpQuarantineFile(FltObjects);
        }
        return;
    }

    (VOID)FltParseFileNameInformation(nameInfo);

    /* The write/quarantine path targets EXFIL destinations only -- removable +
     * network. A fixed-volume watch scopes READ-DENY (DlpPreRead), NOT local file
     * deletion: copying a sensitive file C:->C: is not exfiltration and must never
     * be quarantined. So the write path never inspects a fixed volume; read-deny
     * (a separate callback) still covers reads there. (Blocking writes into a
     * specific cloud-sync folder is a separate, narrower future feature.) */
    if (VolumeClass == DLP_VOL_FIXED) {
        FltReleaseFileNameInformation(nameInfo);
        return;
    }

    /* Read the stream IN-KERNEL and ship the bytes to the service (SPEC v2).
     * We are inside the FS stack at PASSIVE_LEVEL (cleanup pre-op), so this read
     * does not race the copier's exclusive handle the way a user-mode re-open
     * would -- FltReadFile issues a fresh IRP below our instance, immune to the
     * share modes on the caller's handle. Any query/alloc/read failure just
     * ships no content and fails-safe; it must NEVER crash. Factored into
     * DlpReadStreamContent (shared byte-for-byte with the read-deny classifier). */
    (VOID)DlpReadStreamContent(FltObjects->Instance, FltObjects->FileObject,
                               &content, &contentBytes, &truncated, fullHash, &fullSize, &hashComplete);

    /* Destination-aware write decision (bulletproof design, Phase 1).
     *
     * The block-vs-SEAL choice for a removable/network (exfil) destination depends
     * on WHICH device is being written to -- a whitelisted "encrypt" stick seals the
     * file to a .dlpenc envelope; any other device blocks it -- a fact the raw
     * content hash does NOT capture. So the write decision must ALWAYS come from the
     * destination-aware guard and must NEVER be short-circuited by the content-hash
     * ring. (Deciding a write from the content ring is exactly the bug that made a
     * file blocked once keep being quarantined after its destination was later
     * whitelisted -- silently discarding it instead of sealing it, with no up-call,
     * no seal, no incident.)
     *
     * The known-bad ring is still SEEDED on a genuine block, because it accelerates
     * the READ-deny path (DlpPreRead), whose decision IS content-only and
     * destination-independent -- but it is never CONSULTED to decide a write.
     *
     * Fail-secure invariant: if the guard cannot return a genuine verdict (down,
     * timeout, or no connected client), a write to an exfil destination is BLOCKED
     * unconditionally -- NOT governed by FailMode. Sensitive data must never leave
     * on doubt; trust for a removable write is only ever an explicit guard verdict. */
    {
        NTSTATUS verdictStatus =
            DlpQueryVerdict(&nameInfo->Name, fileId, pid,
                            content, contentBytes, truncated,
                            DLP_REASON_WRITE, fullHash, fullSize, hashComplete, &block);
        /* ONLY an exact STATUS_SUCCESS is a genuine verdict. STATUS_TIMEOUT and
         * other IPC failures are NT_SUCCESS-*severity* but mean "no verdict" -- so
         * NT_SUCCESS() would wrongly accept them. Match the read-deny discipline. */
        if (verdictStatus != STATUS_SUCCESS) {
            block = TRUE;   /* no genuine verdict (incl. timeout) -> fail-secure block */
        } else if (block && !truncated && contentBytes > 0 && content != NULL) {
            UCHAR sha[DLP_SHA256_LEN];
            DlpComputeSha256((const UCHAR *)content, contentBytes, sha);
            DlpBadHashInsert(sha);   /* seed the READ-deny fast path only */
        }
    }

    if (content != NULL) {
        ExFreePoolWithTag(content, DLP_GENERAL_TAG);
    }

    if (block) {
        status = DlpQuarantineFile(FltObjects);
        /* The successful FltSendMessage was itself the incident signal; the
         * user-mode client raises the incident from the verdict it computed. */
        UNREFERENCED_PARAMETER(status);
    }

    FltReleaseFileNameInformation(nameInfo);
}


/*++
DlpQuarantineFile -- mark the file for deletion (detect-and-quarantine, v1).
Sets FileDispositionInformation on the current stream so the file is removed
from the media when the handle closes. This is the honest v1 model (SPEC 2.5):
the file briefly existed before deletion; true buffer-and-hold-before-commit is
a documented v2.
--*/
static NTSTATUS
DlpQuarantineFile(_In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    FILE_DISPOSITION_INFORMATION dispInfo;
    dispInfo.DeleteFile = TRUE;

    return FltSetInformationFile(
        FltObjects->Instance,
        FltObjects->FileObject,
        &dispInfo,
        sizeof(dispInfo),
        FileDispositionInformation);
}


/* ========================================================================= *
 *  Item 10 -- known-bad content-hash fast path                              *
 * ========================================================================= */

/*++
Self-contained SHA-256. Kept dependency-free ON PURPOSE: the proven build recipe
links only ntoskrnl / fltMgr / hal / wdmsec, and this driver ships to air-gapped
defence sites where every added link dependency (ksecdd/CNG) is supply-chain and
lifetime surface. This is NOT the service's detection fingerprint -- that math is
untouched. It is a plain SHA-256 over the EXACT bytes we shipped to user-mode,
used only to recognise an identical repeat copy and block it without a second
up-call. Runs at PASSIVE_LEVEL (from DlpInspectStream); no pool, no I/O.
--*/
typedef struct _DLP_SHA256_CTX {
    ULONG     h[8];
    ULONGLONG len;          /* total bytes hashed                            */
    UCHAR     buf[64];      /* partial block                                 */
    ULONG     bufLen;       /* bytes currently in buf                        */
} DLP_SHA256_CTX;

static const ULONG DlpSha256K[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL,
    0x3956c25bUL, 0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL,
    0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL,
    0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL,
    0xc6e00bf3UL, 0xd5a79147UL, 0x06ca6351UL, 0x14292967UL,
    0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL,
    0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL,
    0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL, 0x682e6ff3UL,
    0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

#define DLP_ROR32(x, n)  (((x) >> (n)) | ((x) << (32 - (n))))

static VOID
DlpSha256Block(_Inout_ DLP_SHA256_CTX *c, _In_reads_bytes_(64) const UCHAR *p)
{
    ULONG w[64];
    ULONG a, b, cc, d, e, f, g, hh;
    ULONG i;

    for (i = 0; i < 16; i++) {
        w[i] = ((ULONG)p[i * 4] << 24) | ((ULONG)p[i * 4 + 1] << 16) |
               ((ULONG)p[i * 4 + 2] << 8) | ((ULONG)p[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        ULONG s0 = DLP_ROR32(w[i - 15], 7) ^ DLP_ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        ULONG s1 = DLP_ROR32(w[i - 2], 17) ^ DLP_ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; hh = c->h[7];

    for (i = 0; i < 64; i++) {
        ULONG S1 = DLP_ROR32(e, 6) ^ DLP_ROR32(e, 11) ^ DLP_ROR32(e, 25);
        ULONG ch = (e & f) ^ ((~e) & g);
        ULONG t1 = hh + S1 + ch + DlpSha256K[i] + w[i];
        ULONG S0 = DLP_ROR32(a, 2) ^ DLP_ROR32(a, 13) ^ DLP_ROR32(a, 22);
        ULONG maj = (a & b) ^ (a & cc) ^ (b & cc);
        ULONG t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }

    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += hh;
}

static VOID
DlpSha256Init(_Out_ DLP_SHA256_CTX *c)
{
    c->h[0] = 0x6a09e667UL; c->h[1] = 0xbb67ae85UL;
    c->h[2] = 0x3c6ef372UL; c->h[3] = 0xa54ff53aUL;
    c->h[4] = 0x510e527fUL; c->h[5] = 0x9b05688cUL;
    c->h[6] = 0x1f83d9abUL; c->h[7] = 0x5be0cd19UL;
    c->len = 0;
    c->bufLen = 0;
}

static VOID
DlpSha256Update(_Inout_ DLP_SHA256_CTX *c,
                _In_reads_bytes_(len) const UCHAR *data, _In_ ULONG len)
{
    ULONG off = 0;

    c->len += len;

    if (c->bufLen > 0) {
        while (c->bufLen < 64 && off < len) {
            c->buf[c->bufLen++] = data[off++];
        }
        if (c->bufLen == 64) {
            DlpSha256Block(c, c->buf);
            c->bufLen = 0;
        }
    }
    while (off + 64 <= len) {
        DlpSha256Block(c, data + off);
        off += 64;
    }
    /* Buffer the tail (< 64 bytes). bufLen is 0 here (or off==len), so the
     * explicit `bufLen < 64` guard is always satisfied; it is present so the
     * analyzer can prove the buf[] write stays in bounds. */
    while (off < len && c->bufLen < 64) {
        c->buf[c->bufLen++] = data[off++];
    }
}

static VOID
DlpSha256Final(_Inout_ DLP_SHA256_CTX *c, _Out_writes_(DLP_SHA256_LEN) UCHAR *out)
{
    ULONGLONG bitLen = c->len * 8ULL;
    ULONG i;
    ULONG n = c->bufLen;

    /* Update always leaves bufLen in [0,63]; clamp explicitly so the analyzer
     * (and defence-in-depth) can see every buf[] index below stays < 64. */
    if (n >= 64) {
        n = 63;
    }

    /* Append 0x80 then zero-pad to 56 mod 64. */
    c->buf[n++] = 0x80;
    if (n > 56) {
        while (n < 64) {
            c->buf[n++] = 0;
        }
        DlpSha256Block(c, c->buf);
        n = 0;
    }
    while (n < 56) {
        c->buf[n++] = 0;
    }
    /* 64-bit big-endian message length in bits. */
    for (i = 0; i < 8; i++) {
        c->buf[56 + i] = (UCHAR)((bitLen >> (56 - i * 8)) & 0xFF);
    }
    DlpSha256Block(c, c->buf);

    for (i = 0; i < 8; i++) {
        out[i * 4]     = (UCHAR)((c->h[i] >> 24) & 0xFF);
        out[i * 4 + 1] = (UCHAR)((c->h[i] >> 16) & 0xFF);
        out[i * 4 + 2] = (UCHAR)((c->h[i] >> 8) & 0xFF);
        out[i * 4 + 3] = (UCHAR)(c->h[i] & 0xFF);
    }
}

static VOID
DlpComputeSha256(_In_reads_bytes_(Len) const UCHAR *Data, _In_ ULONG Len,
                 _Out_writes_(DLP_SHA256_LEN) UCHAR *Out)
{
    DLP_SHA256_CTX c;
    DlpSha256Init(&c);
    DlpSha256Update(&c, Data, Len);
    DlpSha256Final(&c, Out);
}

/*++
DlpBadHashLookup / DlpBadHashInsert -- the bounded known-bad ring (item 10).

Spinlock-guarded (KSPIN_LOCK: valid at <= DISPATCH_LEVEL; callers are at
PASSIVE). Every entry is stamped with the Epoch it was inserted under; an entry
whose Epoch != the current gDlpData.Epoch is treated as absent, so an agent
reconnect (which bumps the epoch, item 4) implicitly clears the whole table
without walking it. Insert dedups within the current epoch and evicts oldest via
the BadHashNext ring cursor (bounded at DLP_BADHASH_MAX).
--*/
static BOOLEAN
DlpBadHashLookup(_In_reads_(DLP_SHA256_LEN) const UCHAR *Sha)
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    LONG epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    ULONG i;

    KeAcquireSpinLock(&gDlpData.BadHashLock, &oldIrql);
    for (i = 0; i < DLP_BADHASH_MAX; i++) {
        if (gDlpData.BadHash[i].Valid &&
            gDlpData.BadHash[i].Epoch == epoch &&
            RtlCompareMemory(gDlpData.BadHash[i].Sha, Sha, DLP_SHA256_LEN) ==
                DLP_SHA256_LEN) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gDlpData.BadHashLock, oldIrql);
    return found;
}

static VOID
DlpBadHashInsert(_In_reads_(DLP_SHA256_LEN) const UCHAR *Sha)
{
    KIRQL oldIrql;
    LONG epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    LONG slot;
    ULONG i;

    KeAcquireSpinLock(&gDlpData.BadHashLock, &oldIrql);

    /* Dedup within the current epoch. */
    for (i = 0; i < DLP_BADHASH_MAX; i++) {
        if (gDlpData.BadHash[i].Valid &&
            gDlpData.BadHash[i].Epoch == epoch &&
            RtlCompareMemory(gDlpData.BadHash[i].Sha, Sha, DLP_SHA256_LEN) ==
                DLP_SHA256_LEN) {
            KeReleaseSpinLock(&gDlpData.BadHashLock, oldIrql);
            return;
        }
    }

    slot = gDlpData.BadHashNext;
    if (slot < 0 || slot >= DLP_BADHASH_MAX) {
        slot = 0;
    }
    RtlCopyMemory(gDlpData.BadHash[slot].Sha, Sha, DLP_SHA256_LEN);
    gDlpData.BadHash[slot].Epoch = epoch;
    gDlpData.BadHash[slot].Valid = TRUE;
    gDlpData.BadHashNext = (slot + 1) % DLP_BADHASH_MAX;

    KeReleaseSpinLock(&gDlpData.BadHashLock, oldIrql);
}


/* ========================================================================= *
 *  Item 11 -- kernel tamper protection via ObRegisterCallbacks              *
 * ========================================================================= */

/* Rights stripped from any NON-agent, non-System handle opened to the agent
 * process. Without PROCESS_TERMINATE a caller cannot kill usb-guard; without
 * PROCESS_VM_WRITE / PROCESS_VM_OPERATION it cannot inject or patch it. */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE     0x0001
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION  0x0008
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE      0x0020
#endif
#define DLP_TAMPER_STRIP_MASK \
    (PROCESS_TERMINATE | PROCESS_VM_OPERATION | PROCESS_VM_WRITE)

/*++
Pre-operation callback on PsProcessType handle opens/duplicates. When a
requestor that is NOT the agent itself, System, or a kernel-mode opener tries to
open a handle to the connected agent PID, strip the terminate/inject rights.
This is the "cannot be switched off from user-mode" guarantee -- strictly
stronger than the old driver's user-mode tamper_monitor.py, because a user-mode
attacker (even an administrator) can no longer obtain a killable handle to the
agent. AgentPid==0 (no agent connected) short-circuits: no protection, no cost.

Runs at IRQL <= APC_LEVEL in the opener's context; does no pool/I/O and takes no
locks -- just a couple of interlocked reads and an in-place mask edit.
--*/
static OB_PREOP_CALLBACK_STATUS
DlpObPreCallback(_In_ PVOID RegistrationContext,
                 _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    LONG agentPid;
    LONG targetPid;
    LONG requestorPid;
    PACCESS_MASK desired;

    UNREFERENCED_PARAMETER(RegistrationContext);

    /* Only process-object opens are registered; guard defensively. */
    if (Info->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }
    /* Never touch kernel-mode handle opens (drivers, the system itself). */
    if (Info->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    agentPid = InterlockedCompareExchange(&gDlpData.ServicePid, 0, 0);
    if (agentPid == 0) {
        return OB_PREOP_SUCCESS;   /* no agent connected -> no protection */
    }

    targetPid = (LONG)(ULONG_PTR)PsGetProcessId((PEPROCESS)Info->Object);
    if (targetPid != agentPid) {
        return OB_PREOP_SUCCESS;   /* not a handle to the agent -> leave alone */
    }

    /* The agent operating on itself, or System, keeps full access. */
    requestorPid = (LONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (requestorPid == agentPid || requestorPid == DLP_SYSTEM_PID) {
        return OB_PREOP_SUCCESS;
    }

    /* Any other requestor: strip the kill/inject rights in place. */
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        desired = &Info->Parameters->CreateHandleInformation.DesiredAccess;
    } else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        desired = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    } else {
        return OB_PREOP_SUCCESS;
    }
    *desired &= ~((ACCESS_MASK)DLP_TAMPER_STRIP_MASK);

    return OB_PREOP_SUCCESS;
}

static NTSTATUS
DlpRegisterObCallbacks(VOID)
{
    OB_OPERATION_REGISTRATION opReg;
    OB_CALLBACK_REGISTRATION cbReg;
    UNICODE_STRING altitude;

    RtlZeroMemory(&opReg, sizeof(opReg));
    opReg.ObjectType = PsProcessType;
    opReg.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg.PreOperation = DlpObPreCallback;
    opReg.PostOperation = NULL;

    /* Activity-monitor altitude range (matches the filter's family). */
    RtlInitUnicodeString(&altitude, L"320700");

    RtlZeroMemory(&cbReg, sizeof(cbReg));
    cbReg.Version = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 1;
    cbReg.Altitude = altitude;
    cbReg.RegistrationContext = NULL;
    cbReg.OperationRegistration = &opReg;

    /* Requires the image be linked /INTEGRITYCHECK and signed; otherwise this
     * returns STATUS_ACCESS_DENIED at runtime (a fail-secure DriverEntry
     * abort). Compiles + analyzes here; the load-time check is the operator's
     * test-signed VM. */
    return ObRegisterCallbacks(&cbReg, &gDlpData.ObCallbackHandle);
}

static VOID
DlpUnregisterObCallbacks(VOID)
{
    if (gDlpData.ObCallbackHandle != NULL) {
        ObUnRegisterCallbacks(gDlpData.ObCallbackHandle);
        gDlpData.ObCallbackHandle = NULL;
    }
}


/* ========================================================================= *
 *  Shared in-kernel stream read                                             *
 *                                                                           *
 *  Factored out of the write path so DlpInspectStream (CLEANUP) and the     *
 *  read-deny classifier read the stream IDENTICALLY: offset 0 .. min(EOF,   *
 *  DLP_MAX_CONTENT) into a fresh NonPagedPoolNx buffer the caller frees with *
 *  DLP_GENERAL_TAG. PASSIVE_LEVEL only (FltReadFile waits). On any failure   *
 *  the caller fails-safe (ships no content / classifies fail-secure).       *
 * ------------------------------------------------------------------------- */
static NTSTATUS
DlpReadStreamContent(_In_ PFLT_INSTANCE Instance,
                     _In_ PFILE_OBJECT FileObject,
                     _Outptr_result_maybenull_ PVOID *Buffer,
                     _Out_ PULONG Length,
                     _Out_ PBOOLEAN Truncated,
                     _Out_writes_(32) UCHAR *FullHash,
                     _Out_ PULONGLONG FullSize, _Out_ PBOOLEAN HashComplete)
{
    NTSTATUS status;
    FILE_STANDARD_INFORMATION stdInfo;
    ULONGLONG fileSize;
    ULONG readLen;
    PVOID buf = NULL;
    ULONG bytesRead = 0;
    LARGE_INTEGER offset;

    *Buffer = NULL;
    *Length = 0;
    *Truncated = FALSE;
    *FullSize = 0; *HashComplete = FALSE;
    RtlZeroMemory(FullHash, 32);

    /* Stream size. A failed query fails-safe (no content). */
    RtlZeroMemory(&stdInfo, sizeof(stdInfo));
    status = FltQueryInformationFile(Instance, FileObject, &stdInfo,
                                     sizeof(stdInfo), FileStandardInformation,
                                     NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Empty file: no content, but NOT an error (the service scores what it gets;
     * the read-deny classifier resolves "no content" fail-safe). */
    if (stdInfo.EndOfFile.QuadPart <= 0) {
        return STATUS_SUCCESS;
    }
    fileSize = (ULONGLONG)stdInfo.EndOfFile.QuadPart;
    *FullSize = fileSize;

    if (fileSize > DLP_MAX_CONTENT) {
        readLen = DLP_MAX_CONTENT;
        *Truncated = TRUE;                 /* flagged so the service fail-safes */
    } else {
        readLen = (ULONG)fileSize;
    }

    /* ExAllocatePool2 is unavailable at this NTDDI baseline (the proven build
     * pins the Win10 base); ExAllocatePoolWithTag(NonPagedPoolNx) is the correct
     * tagged non-paged alloc. Suppress only the C4996 nudge (matches comms.c). */
#pragma warning(suppress: 4996)
    buf = ExAllocatePoolWithTag(NonPagedPoolNx, readLen, DLP_GENERAL_TAG);
    if (buf == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Cached read from inside the FS stack (offset 0). Do not disturb the file
     * object's byte offset. Cached (not NON_CACHED) so there is no sector-align
     * constraint on an arbitrary file length. */
    offset.QuadPart = 0;
    status = FltReadFile(Instance, FileObject, &offset, readLen, buf,
                         FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                         &bytesRead, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buf, DLP_GENERAL_TAG);
        return status;                     /* no leak on the error path */
    }

    /* A whole-file hash lets the read consumer find exactly the prediction
     * computed by the at-rest walker, including containers larger than 4 MiB.
     * Bound I/O to 64 MiB and reuse a 64 KiB scratch buffer, not a file-sized
     * allocation. A missing tail/hash remains unknown. */
    if (fileSize <= 64ULL * 1024 * 1024 && bytesRead == readLen) {
        DLP_SHA256_CTX hash;
        PVOID scratch = NULL;
        ULONGLONG position = bytesRead;
        DlpSha256Init(&hash);
        DlpSha256Update(&hash, (const UCHAR *)buf, bytesRead);
        if (position < fileSize) {
#pragma warning(suppress: 4996)
            scratch = ExAllocatePoolWithTag(NonPagedPoolNx, 64 * 1024, DLP_GENERAL_TAG);
        }
        while (scratch != NULL && position < fileSize) {
            ULONG got = 0;
            ULONG wanted = (ULONG)min(64 * 1024ULL, fileSize - position);
            offset.QuadPart = (LONGLONG)position;
            status = FltReadFile(Instance, FileObject, &offset, wanted, scratch,
                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET, &got, NULL, NULL);
            if (!NT_SUCCESS(status) || got != wanted) break;
            DlpSha256Update(&hash, (const UCHAR *)scratch, got);
            position += got;
        }
        if (scratch != NULL) ExFreePoolWithTag(scratch, DLP_GENERAL_TAG);
        if (position == fileSize) { DlpSha256Final(&hash, FullHash); *HashComplete = TRUE; }
    }
    *Buffer = buf;
    *Length = bytesRead;
    return STATUS_SUCCESS;
}


/* ========================================================================= *
 *  Read-deny -- exfil-PID set (read-deny-LLD §2). Mirrors the BadHash ring:  *
 *  KSPIN_LOCK, epoch stamp, full-replace bumps the epoch. DlpExfilLookup runs *
 *  on the read hot path (DlpPreRead, PASSIVE) under the lock; DlpExfilReplace *
 *  applies the agent-pushed full set; DlpExfilRemove drops an exited PID.    *
 * ------------------------------------------------------------------------- */

BOOLEAN
DlpExfilLookup(_In_ ULONG Pid)
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    LONG epoch;
    ULONG i;
    ULONGLONG created = 0;
    PEPROCESS process = NULL;
    BOOLEAN allowlist;

    if (Pid == 0) {
        return FALSE;                      /* PID 0 is never an exfil channel   */
    }

    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, &process))) {
        created = (ULONGLONG)PsGetProcessCreateTimeQuadPart(process);
        ObDereferenceObject(process);
    }

    KeAcquireSpinLock(&gDlpData.ExfilLock, &oldIrql);
    epoch = gDlpData.ExfilEpoch;
    allowlist = gDlpData.ExfilAllowlist != 0;
    for (i = 0; i < DLP_EXFIL_MAX; i++) {
        if (gDlpData.Exfil[i].Valid &&
            gDlpData.Exfil[i].Epoch == epoch &&
            (ULONG)gDlpData.Exfil[i].Pid == Pid) {
            found = !allowlist || (created != 0 && gDlpData.Exfil[i].Created == created);
            break;
        }
    }
    KeReleaseSpinLock(&gDlpData.ExfilLock, oldIrql);
    /* Allowlist posture restricts nobody until the agent's first grant set: an
     * empty table at boot would otherwise deny every Windows process its files. */
    return DlpExfilRestricted(allowlist,
        InterlockedCompareExchange(&gDlpData.ExfilGrantsReady, 0, 0) != 0, found);
}

VOID
DlpReaderReplace(_In_ const DLP_READER_UPDATE *Update)
{
    KIRQL oldIrql;
    ULONG i;
    ULONG granted;
    LONG epoch;
    KeAcquireSpinLock(&gDlpData.ExfilLock, &oldIrql);
    epoch = InterlockedIncrement(&gDlpData.ExfilEpoch);
    gDlpData.ExfilAllowlist = Update->Allowlist != 0;
    granted = 0;
    for (i = 0; i < DLP_EXFIL_MAX; i++) {
        gDlpData.Exfil[i].Valid = FALSE;
        if (i < Update->Count && Update->Grants[i].Pid != 0 &&
            Update->Grants[i].Created != 0 && Update->Grants[i].Reserved == 0) {
            gDlpData.Exfil[i].Pid = (LONG)Update->Grants[i].Pid;
            gDlpData.Exfil[i].Created = Update->Grants[i].Created;
            gDlpData.Exfil[i].Epoch = epoch;
            gDlpData.Exfil[i].Valid = TRUE;
            ++granted;
        }
    }
    gDlpData.ExfilCount = (LONG)Update->Count;
    /* The agent's empty "pending" push (revoke before re-scan) is not a grant
     * set; only a push that actually grants readers arms allowlist posture. */
    if (Update->Allowlist != 0 && granted != 0) InterlockedExchange(&gDlpData.ExfilGrantsReady, 1);
    KeReleaseSpinLock(&gDlpData.ExfilLock, oldIrql);
}

VOID
DlpExfilReplace(_In_reads_(Count) const ULONG *Pids, _In_ ULONG Count)
{
    KIRQL oldIrql;
    LONG epoch;
    ULONG i;
    ULONG n = Count;

    if (n > DLP_EXFIL_MAX) {
        n = DLP_EXFIL_MAX;                 /* bounded; excess dropped (agent caps too) */
    }

    KeAcquireSpinLock(&gDlpData.ExfilLock, &oldIrql);
    /* New generation: bump the epoch so any residual old entry reads as absent,
     * then overwrite the table with the new full set. */
    epoch = InterlockedIncrement(&gDlpData.ExfilEpoch);
    gDlpData.ExfilAllowlist = 0; /* legacy blocklist snapshots contain restrictions */
    for (i = 0; i < DLP_EXFIL_MAX; i++) {
        if (i < n && Pids != NULL && Pids[i] != 0) {
            gDlpData.Exfil[i].Pid = (LONG)Pids[i];
            gDlpData.Exfil[i].Epoch = epoch;
            gDlpData.Exfil[i].Valid = TRUE;
        } else {
            gDlpData.Exfil[i].Pid = 0;
            gDlpData.Exfil[i].Valid = FALSE;
        }
    }
    gDlpData.ExfilCount = (LONG)n;
    KeReleaseSpinLock(&gDlpData.ExfilLock, oldIrql);
}

VOID
DlpExfilRemove(_In_ ULONG Pid)
{
    KIRQL oldIrql;
    ULONG i;

    if (Pid == 0) {
        return;
    }

    KeAcquireSpinLock(&gDlpData.ExfilLock, &oldIrql);
    for (i = 0; i < DLP_EXFIL_MAX; i++) {
        if (gDlpData.Exfil[i].Valid && (ULONG)gDlpData.Exfil[i].Pid == Pid) {
            gDlpData.Exfil[i].Pid = 0;
            gDlpData.Exfil[i].Valid = FALSE;
        }
    }
    KeReleaseSpinLock(&gDlpData.ExfilLock, oldIrql);
}

/* Full-replace the flagged remote (RDP) session-ID set (DLP_SESSION_UPDATE). */
VOID
DlpSessionReplace(_In_reads_(Count) const ULONG *Sessions, _In_ ULONG Count)
{
    KIRQL oldIrql;
    ULONG i;
    ULONG n = Count;

    if (n > DLP_MAX_SESSIONS) {
        n = DLP_MAX_SESSIONS;              /* bounded; excess dropped (agent caps too) */
    }

    KeAcquireSpinLock(&gDlpData.SessionLock, &oldIrql);
    for (i = 0; i < DLP_MAX_SESSIONS; i++) {
        gDlpData.RemoteSessions[i] = (i < n && Sessions != NULL) ? Sessions[i] : 0;
    }
    gDlpData.RemoteSessionCount = (LONG)n;
    KeReleaseSpinLock(&gDlpData.SessionLock, oldIrql);
}

/* TRUE when the I/O requestor lives in a flagged remote (RDP) session. Cheap:
 * short-circuits when nothing is flagged; FltGetRequestorProcess returns the
 * initiating EPROCESS with no added reference (a field read, not a PsLookup). */
BOOLEAN
DlpSessionIsRemote(_In_ PFLT_CALLBACK_DATA Data)
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    PEPROCESS proc;
    ULONG sid;
    LONG count, i;

    if (InterlockedCompareExchange(&gDlpData.RemoteSessionCount, 0, 0) == 0) {
        return FALSE;                      /* no RDP session flagged -> zero cost */
    }
    proc = FltGetRequestorProcess(Data);
    if (proc == NULL) {
        return FALSE;                      /* thread-less / system I/O */
    }
    sid = PsGetProcessSessionId(proc);
    if (sid == 0) {
        return FALSE;                      /* session 0 = services, never remote */
    }

    KeAcquireSpinLock(&gDlpData.SessionLock, &oldIrql);
    count = gDlpData.RemoteSessionCount;
    if (count > DLP_MAX_SESSIONS) {
        count = DLP_MAX_SESSIONS;
    }
    for (i = 0; i < count; i++) {
        if (gDlpData.RemoteSessions[i] == sid) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gDlpData.SessionLock, oldIrql);
    return found;
}


/* ========================================================================= *
 *  Read-deny policy and private capture delivery (IRP_MJ_READ)              *
 *                                                                           *
 *  DlpPreReadPolicy preserves the existing exfil, remote and Bluetooth       *
 *  policies and evaluates capture sensitivity. Its allowed reads return     *
 *  SUCCESS_NO_CALLBACK; DlpPreRead adds a private buffer/post-op for scoped  *
 *  untrusted Enforce reads before any bytes reach the original destination. *
 *  Other policy paths retain their original completion behavior.            *
 * ------------------------------------------------------------------------- */

/* Complete the read as denied (the tool's ReadFile fails -> its transfer aborts). */
static FLT_PREOP_CALLBACK_STATUS
DlpDenyRead(_Inout_ PFLT_CALLBACK_DATA Data)
{
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

/* Audit a cache-served deny once per OPEN (see the forward-decl comment). Runs at
 * PASSIVE from the classifier. Grabs/creates the per-FILE_OBJECT handle context,
 * flips DenyReported 0->1 exactly once, then resolves the file id and rings it. */
static VOID
DlpAuditRead(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ ULONG Pid, _In_ ULONG Reason, _In_ BOOLEAN Reported)
{
    PDLP_HANDLE_CONTEXT hctx = NULL;
    NTSTATUS status;

    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                       (PFLT_CONTEXT *)&hctx);
    if (!NT_SUCCESS(status)) {
        status = FltAllocateContext(gDlpData.Filter, FLT_STREAMHANDLE_CONTEXT,
                                    sizeof(DLP_HANDLE_CONTEXT), NonPagedPoolNx,
                                    (PFLT_CONTEXT *)&hctx);
        if (!NT_SUCCESS(status) || hctx == NULL) {
            return;                         /* best-effort: skip audit, never deny */
        }
        RtlZeroMemory(hctx, sizeof(*hctx));
        status = FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                           FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                           (PFLT_CONTEXT)hctx, NULL);
        if (!NT_SUCCESS(status)) {
            /* Another thread set it first (or the FO rejects handle contexts). */
            FltReleaseContext((PFLT_CONTEXT)hctx);
            hctx = NULL;
            if (!NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance,
                    FltObjects->FileObject, (PFLT_CONTEXT *)&hctx)) || hctx == NULL) {
                return;
            }
        }
    }

    if (DlpRemoteAuditEmit(InterlockedOr(&hctx->DenyReported, Reason >= DLP_REASON_REMOTE_DENY_SENSITIVE ? 2 : 1),
            Reason >= DLP_REASON_REMOTE_DENY_SENSITIVE ? 2 : 1, Reported)) {
        ULONGLONG fileId = 0;
        FILE_INTERNAL_INFORMATION intInfo;
        RtlZeroMemory(&intInfo, sizeof(intInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject,
                &intInfo, sizeof(intInfo), FileInternalInformation, NULL))) {
            fileId = (ULONGLONG)intInfo.IndexNumber.QuadPart;
        }
        DlpDenyReport(Pid, fileId, Reason);
    }
    FltReleaseContext((PFLT_CONTEXT)hctx);
}

static VOID DlpAuditSilentDeny(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ ULONG Pid, _In_ ULONG Reason)
{
    DlpAuditRead(FltObjects, Pid, Reason, FALSE);
}

/* Shared read-deny classifier. Returns DLP_EXFIL_DENY or DLP_EXFIL_ALLOW and
 * caches the verdict in the stream context + the cross-open SensFile/CleanFile
 * rings so neither the buffered pre-op nor the section-sync pre-op re-reads. The
 * only content read here (DlpReadStreamContent) is a cached FltReadFile that
 * lazily creates the file's data section -- guarded by DlpClassifyEnter so the
 * re-entrant DlpPreAcquireForSection on THIS thread waves that section through.
 * PASSIVE. Caller has confirmed: read-deny enabled, !DlpShouldSkip, exfil PID. */
static LONG
DlpNativeBinaryKind(_In_ PFLT_FILE_NAME_INFORMATION Name)
{
    UNICODE_STRING exe = RTL_CONSTANT_STRING(L"exe");
    UNICODE_STRING dll = RTL_CONSTANT_STRING(L"dll");
    UNICODE_STRING sys = RTL_CONSTANT_STRING(L"sys");
    if (RtlEqualUnicodeString(&Name->Extension, &exe, TRUE)) return 1;
    if (RtlEqualUnicodeString(&Name->Extension, &dll, TRUE)) return 2;
    if (RtlEqualUnicodeString(&Name->Extension, &sys, TRUE)) return 3;
    return 0;
}

/* Windows-file safety, rule 2 (read_policy.h): a read by a Windows service. The
 * process is in session zero and its primary token is LocalSystem, LocalService
 * or NetworkService, and the thread is not impersonating (a service acting for a
 * user is judged as that user). No user can start such a process without
 * administrator rights. PASSIVE; no file-system I/O. */
static BOOLEAN
DlpRequestorIsWindowsService(_In_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS process = FltGetRequestorProcess(Data);
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    BOOLEAN service = FALSE;
    if (process == NULL || PsGetProcessSessionId(process) != 0) return FALSE;
    if (Data->Thread != NULL) {
        BOOLEAN copyOnOpen, effectiveOnly;
        SECURITY_IMPERSONATION_LEVEL level;
        PACCESS_TOKEN impersonation = PsReferenceImpersonationToken(Data->Thread,
            &copyOnOpen, &effectiveOnly, &level);
        if (impersonation != NULL) {
            PsDereferenceImpersonationToken(impersonation);
            return FALSE;
        }
    }
    token = PsReferencePrimaryToken(process);
    if (token == NULL) return FALSE;
    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID *)&user)) && user != NULL) {
        service = (BOOLEAN)(RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid) ||
                            RtlEqualSid(user->User.Sid, SeExports->SeLocalServiceSid) ||
                            RtlEqualSid(user->User.Sid, SeExports->SeNetworkServiceSid));
        ExFreePool(user);
    }
    PsDereferencePrimaryToken(token);
    return service;
}

/* Windows-file safety, rules 1 and 2 (read_policy.h): classify an open file by
 * its OWNER (one IRP_MJ_QUERY_SECURITY sent below us) and its volume-relative
 * path. Fixed volumes only; PASSIVE, outside every lock. Any failure answers
 * DLP_OS_FILE_NONE, which keeps today's behaviour. */
static LONG
DlpOsFileClass(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ PFLT_FILE_NAME_INFORMATION NameInfo)
{
    ULONG sd[64] = {0};                          /* owner-only self-relative SD */
    ULONG needed = 0;
    PSID owner = NULL;
    BOOLEAN defaulted = FALSE;
    UCHAR tiBuffer[SECURITY_MAX_SID_SIZE];
    PSID trustedInstaller = (PSID)tiBuffer;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    /* NT SERVICE\TrustedInstaller */
    static const ULONG sub[] = {80, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u};
    ULONG i;
    USHORT relChars;
    if (FltObjects->FileObject == NULL ||
        NameInfo->Volume.Length > NameInfo->Name.Length) return DLP_OS_FILE_NONE;
    if (!NT_SUCCESS(FltQuerySecurityObject(FltObjects->Instance, FltObjects->FileObject,
            OWNER_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)sd, sizeof(sd), &needed)))
        return DLP_OS_FILE_NONE;
    if (!NT_SUCCESS(RtlGetOwnerSecurityDescriptor((PSECURITY_DESCRIPTOR)sd, &owner, &defaulted)) ||
        owner == NULL || !RtlValidSid(owner))
        return DLP_OS_FILE_NONE;
    if (!NT_SUCCESS(RtlInitializeSid(trustedInstaller, &nt, RTL_NUMBER_OF(sub)))) return DLP_OS_FILE_NONE;
    for (i = 0; i < RTL_NUMBER_OF(sub); ++i) *RtlSubAuthoritySid(trustedInstaller, i) = sub[i];
    if (RtlEqualSid(owner, trustedInstaller)) return DLP_OS_FILE_WINDOWS;
    if (!RtlEqualSid(owner, SeExports->SeLocalSystemSid) &&
        !RtlEqualSid(owner, SeExports->SeAliasAdminsSid)) return DLP_OS_FILE_NONE;
    relChars = (USHORT)((NameInfo->Name.Length - NameInfo->Volume.Length) / sizeof(WCHAR));
    return DlpOsProtectedPath(NameInfo->Name.Buffer + NameInfo->Volume.Length / sizeof(WCHAR), relChars)
        ? DLP_OS_FILE_LENIENT : DLP_OS_FILE_NONE;
}

static LONG
DlpExfilClassifyAndCache(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                         _Inout_ PFLT_CALLBACK_DATA Data,
                         _In_ ULONG Pid,
                         _Out_opt_ PBOOLEAN Positive, _In_ ULONG Reason, _Out_opt_ PBOOLEAN Reported)
{
    NTSTATUS status;
    PDLP_STREAM_CONTEXT ctx = NULL;
    PDLP_INSTANCE_CONTEXT instCtx = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    ULONG volumeClass = DLP_VOL_REMOVABLE;   /* fallback: inspect-all           */
    LONG cached;
    LONG version;
    LONG policyEpoch;
    ULONGLONG fileId = 0;
    PVOID content = NULL;
    ULONG contentBytes = 0;
    BOOLEAN truncated = FALSE;
    UCHAR fullHash[32] = {0};
    ULONGLONG fullSize = 0;
    BOOLEAN hashComplete = FALSE;
    BOOLEAN block = FALSE;
    BOOLEAN positiveMatch = FALSE;           /* TRUE only on a real sensitive hit */
    BOOLEAN upCalled = FALSE;                /* TRUE once a real verdict up-call ran */
    BOOLEAN guardHeld;
    UCHAR sha[DLP_SHA256_LEN];
    BOOLEAN bluetooth = (Reason == DLP_REASON_BLUETOOTH);
    BOOLEAN remote = (Reason == DLP_REASON_REMOTE_READ || Reason == DLP_REASON_REMOTE_AUDIT);
    BOOLEAN capture = (Reason == DLP_REASON_CAPTURE_READ);
    ULONG failBlock = (bluetooth || remote || capture) ? 1u : gDlpData.ExfilReadFailBlock;
    /* Windows-file safety (read_policy.h): TRUE once the reader is a Windows
     * service or the file is a SYSTEM/Administrators-owned OS file. Then a "no
     * verdict" outcome (agent absent, timeout, unreadable) allows. The agent's
     * own "still inspecting" answer still holds a service's read back, except
     * on an OS file (osFile), which only an administrator can have written. */
    BOOLEAN lenient = FALSE;
    BOOLEAN osFile = FALSE;
    LONG nativeKind;
    KIRQL inspectionIrql;
    DLP_INSPECTION_CACHE inspection;
    BOOLEAN reuseInspection = FALSE;
    LONG64 readGeneration = 0;
    volatile LONG *cachedVerdict, *cachedPositive, *cachedEpoch;

    /* `Positive` separates a genuine sensitive match (known-bad hash / real
     * verdict / SensFile hit) from a fail-safe DENY (unreadable / timeout). The
     * OPEN-deny path (DlpPostCreate) cancels a create only on a positive match,
     * so it never blocks creation of empty/new/unparseable files; DlpPreRead
     * passes NULL and denies on ANY DENY (reads fail secure). */
    if (Positive != NULL) {
        *Positive = FALSE;
    }
    if (Reported != NULL) *Reported = FALSE;

    /* Windows services: no fail-block on plain read-deny (read_policy.h rule 2).
     * Bluetooth, remote and capture keep their forced fail-closed rule. */
    if (Reason == DLP_REASON_READ && DlpRequestorIsWindowsService(Data)) {
        lenient = TRUE;
        failBlock = 0;
    }

    /* A. Get/attach the cross-open verdict cache (stream context). */
    status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                 (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status)) {
        status = FltAllocateContext(gDlpData.Filter, FLT_STREAM_CONTEXT,
                                    sizeof(DLP_STREAM_CONTEXT), NonPagedPoolNx,
                                    (PFLT_CONTEXT *)&ctx);
        if (!NT_SUCCESS(status)) {
            return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
        }
        ctx->WriteCandidate = 0;
        ctx->Dirty = 0;
        ctx->Inspected = 0;
        ctx->Epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
        ctx->BluetoothVerdict = DLP_EXFIL_UNKNOWN;
        ctx->BluetoothPositive = 0;
        ctx->BluetoothEpoch = 0;
        ctx->ExfilVerdict = DLP_EXFIL_UNKNOWN;
        ctx->RemoteVerdict = DLP_EXFIL_UNKNOWN; ctx->RemotePositive = 0;
        ctx->RemoteEpoch = 0; ctx->RemoteClassifiedClean = 0;
        ctx->CaptureVerdict = DLP_EXFIL_UNKNOWN; ctx->CapturePositive = 0;
        ctx->CaptureEpoch = 0; ctx->CaptureVersion = 0; ctx->CaptureClassifiedClean = 0; ctx->CaptureGeneration = 0; ctx->CaptureImmutable = 0;
        ctx->WriteEvicted = 0;
                KeInitializeSpinLock(&ctx->InspectionLock); RtlZeroMemory(&ctx->Inspection, sizeof(ctx->Inspection));
                ctx->ContentVersion = 0; ctx->VerdictVersion = 0; ctx->WritesInFlight = 0; ctx->WritableMapped = 0; ctx->NativeUnknownKind = 0; ctx->NativeUnknownVersion = 0; ctx->NativeUnknownEpoch = 0; ctx->OsFileClass = 0; ctx->OsFileVersion = 0;
        ctx->ExfilPositive = 0;
        status = FltSetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                     FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                     (PFLT_CONTEXT)ctx, NULL);
        if (!NT_SUCCESS(status)) {
            /* Another thread attached first; adopt the existing context. */
            FltReleaseContext((PFLT_CONTEXT)ctx);
            ctx = NULL;
            if (!NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                    FltObjects->FileObject, (PFLT_CONTEXT *)&ctx)) || ctx == NULL) {
                return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
            }
        }
    }

    if (capture) {
        LONG captureCached;
        if (!DlpCaptureMappedStateSafe(FltObjects->FileObject, ctx)) {
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return DLP_EXFIL_DENY;
        }
        captureCached = DlpCaptureStreamVerdict(ctx, Positive);
        if (captureCached != DLP_EXFIL_UNKNOWN) {
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return captureCached;
        }
    }
    version = InterlockedCompareExchange(&ctx->ContentVersion, 0, 0);
    policyEpoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    /* Windows-file safety rule 1: a TrustedInstaller-owned file found earlier for
     * this content is never inspected or blocked (no name or security query). */
    if (!capture &&
        InterlockedCompareExchange(&ctx->OsFileClass, 0, 0) == DLP_OS_FILE_WINDOWS &&
        InterlockedCompareExchange(&ctx->OsFileVersion, 0, 0) == version + 1) {
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return DLP_EXFIL_ALLOW;
    }
    if (InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) != 0) {
        InterlockedExchange(&ctx->ExfilVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->BluetoothVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->RemoteVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->CaptureVerdict, DLP_EXFIL_UNKNOWN);
    }
    if (InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) != 0) {
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
    }
    if (InterlockedCompareExchange(&ctx->VerdictVersion, 0, 0) != version) {
        InterlockedExchange(&ctx->ExfilVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->BluetoothVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->RemoteVerdict, DLP_EXFIL_UNKNOWN);
        InterlockedExchange(&ctx->CaptureVerdict, DLP_EXFIL_UNKNOWN);
    }
    cachedVerdict = capture ? &ctx->CaptureVerdict : (remote ? &ctx->RemoteVerdict : (bluetooth ? &ctx->BluetoothVerdict : &ctx->ExfilVerdict));
    cachedPositive = capture ? &ctx->CapturePositive : (remote ? &ctx->RemotePositive : (bluetooth ? &ctx->BluetoothPositive : &ctx->ExfilPositive));
    cachedEpoch = capture ? &ctx->CaptureEpoch : (remote ? &ctx->RemoteEpoch : (bluetooth ? &ctx->BluetoothEpoch : &ctx->Epoch));
    /* B. Verdict already decided for this file (any prior open)? O(1). This is the
     *    path that serves EVERY untrusted open after the first classification, so a
     *    cached DENY here is the repeat attempt to audit — once per open.
     *
     *    ONLY if it was decided under the CURRENT content epoch. The stream context
     *    lives as long as the file stays in the cache manager — hours, for a file on
     *    the desktop — so without this check a verdict outlived every agent
     *    reconnect, and with it every new fingerprint index and ML policy: a
     *    document registered today stayed readable by an exfil tool that read it
     *    (and was answered "clean") yesterday. SensFile / CleanFile / BadHash have
     *    always compared their epoch; this cache stamped one and never read it.
     *    A stale verdict is dropped (not just ignored) so the classification below
     *    re-scores the file under the new content and re-caches it. */
    {
        LONG epochNow = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
        cached = capture ? DLP_EXFIL_UNKNOWN : InterlockedCompareExchange(cachedVerdict, 0, 0);
        if (InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) != 0) {
            cached = DLP_EXFIL_UNKNOWN;
        }
        if ((cached == DLP_EXFIL_DENY || cached == DLP_EXFIL_ALLOW) &&
            InterlockedCompareExchange(cachedEpoch, 0, 0) != epochNow) {
            InterlockedExchange(cachedVerdict, DLP_EXFIL_UNKNOWN);
            InterlockedExchange(cachedPositive, 0);
            cached = DLP_EXFIL_UNKNOWN;
        }
        if (bluetooth && cached == DLP_EXFIL_ALLOW) {
            InterlockedExchange(cachedVerdict, DLP_EXFIL_UNKNOWN);
            cached = DLP_EXFIL_UNKNOWN;
        }
        if (capture && (InterlockedCompareExchange(&ctx->CaptureVersion, 0, 0) != version ||
                InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) != 0)) cached = DLP_EXFIL_UNKNOWN;
        if (capture && cached == DLP_EXFIL_ALLOW &&
            !DlpCaptureCleanReusable(cached, InterlockedCompareExchange(&ctx->CaptureClassifiedClean, 0, 0),
                InterlockedCompareExchange(&ctx->CaptureVersion, 0, 0), version,
                InterlockedCompareExchange(cachedEpoch, 0, 0), epochNow,
                InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0),
                InterlockedCompareExchange(&ctx->WritableMapped, 0, 0),
                InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0),
                ctx->CaptureGeneration, InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0),
                InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0))) cached = DLP_EXFIL_UNKNOWN;
        if (remote && cached == DLP_EXFIL_ALLOW &&
            !DlpRemoteCleanReusable(cached, InterlockedCompareExchange(&ctx->RemoteClassifiedClean, 0, 0),
                InterlockedCompareExchange(&ctx->VerdictVersion, 0, 0), version,
                InterlockedCompareExchange(cachedEpoch, 0, 0), epochNow,
                InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0),
                InterlockedCompareExchange(&ctx->WritableMapped, 0, 0),
                InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0))) cached = DLP_EXFIL_UNKNOWN;
        if (cached != DLP_EXFIL_DENY && cached != DLP_EXFIL_ALLOW) {
            /* About to classify: stamp the epoch the new verdict is decided under.
             * If the epoch moves again mid-classification, the stored verdict is
             * stale on the next open and is simply re-scored — the safe direction. */
            if (!capture) InterlockedExchange(cachedEpoch, epochNow);
        }
    }
    if (cached == DLP_EXFIL_DENY || cached == DLP_EXFIL_ALLOW) {
        /* Capture records are read atomically above, never through the legacy
         * independently published fields below. */
        if (capture) cached = DLP_EXFIL_UNKNOWN;
    }
    if (cached == DLP_EXFIL_DENY || cached == DLP_EXFIL_ALLOW) {
        if (cached == DLP_EXFIL_DENY) {
            if (!remote && !capture) DlpAuditSilentDeny(FltObjects, Pid, Reason);
            /* Carry the cached DENY's positiveness so the OPEN-deny cancels EVERY
             * untrusted open of a known-sensitive file, not only the first (which took
             * the step-E path). Without this, once a file is classified its stream
             * verdict serves later opens here with *Positive FALSE, and the open-deny
             * (which fires only on a positive match, #4) silently stops cancelling --
             * re-opening the delegate-read window this whole mechanism closes. A
             * fail-safe DENY (ExfilPositive==0) still does NOT cancel opens. */
            if (Positive != NULL) {
                *Positive = (InterlockedCompareExchange(cachedPositive, 0, 0) != 0);
            }
        }
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return cached;
    }

    /* C. Scope: fixed volumes only under a watch prefix; removable/network all.
     *    A failed name query cannot be scoped -> allow (never break an unrelated
     *    read on a name failure); cache allow. */
    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        if (bluetooth) { FltReleaseContext((PFLT_CONTEXT)ctx); return DLP_EXFIL_DENY; }
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
    }
    (VOID)FltParseFileNameInformation(nameInfo);

    if (NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance,
                                         (PFLT_CONTEXT *)&instCtx)) &&
        instCtx != NULL) {
        volumeClass = instCtx->VolumeClass;
        FltReleaseContext((PFLT_CONTEXT)instCtx);
    }
    if (!bluetooth && !remote && !capture && volumeClass == DLP_VOL_FIXED &&
        !DlpConfigPathIsWatched(&nameInfo->Name)) {
        FltReleaseFileNameInformation(nameInfo);
        InterlockedExchange(&ctx->VerdictVersion, version);
        InterlockedExchange(cachedVerdict, DLP_EXFIL_ALLOW);   /* out of scope */
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return DLP_EXFIL_ALLOW;
    }

    /* Windows-file safety (read_policy.h). Rule 1: a TrustedInstaller-owned file
     * is allowed and cached clean like an out-of-scope file. Rule 2: an OS file
     * owned by SYSTEM/Administrators is still inspected, but on plain read-deny
     * only a confirmed sensitive match denies it. */
    if (!capture && volumeClass == DLP_VOL_FIXED) {
        LONG osClass = DlpOsFileClass(FltObjects, nameInfo);
        if (InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) == version) {
            InterlockedExchange(&ctx->OsFileClass, osClass);
            InterlockedExchange(&ctx->OsFileVersion, version + 1);
        }
        if (osClass == DLP_OS_FILE_WINDOWS) {
            FltReleaseFileNameInformation(nameInfo);
            InterlockedExchange(&ctx->VerdictVersion, version);
            if (remote) InterlockedExchange(&ctx->RemoteClassifiedClean, 1);
            if (InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0)
                InterlockedExchange(cachedVerdict, DLP_EXFIL_ALLOW);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return DLP_EXFIL_ALLOW;
        }
        if (osClass == DLP_OS_FILE_LENIENT && Reason == DLP_REASON_READ) {
            lenient = TRUE;
            osFile = TRUE;
            failBlock = 0;
        }
    }

    /* An uninspectable native binary is still UNKNOWN. The classifier cannot
     * extract/model these executable extensions. Retain a live UNKNOWN for
     * this actual stream and unchanged data, then apply CURRENT failure policy.
     * This is not a name/header exemption and never covers another ADS. */
    nativeKind = DlpNativeBinaryKind(nameInfo);
    if (!bluetooth &&
        DlpNativeMemoHit(InterlockedCompareExchange(&ctx->NativeUnknownKind, 0, 0), nativeKind,
                         InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0),
                         (BOOLEAN)(Reason == DLP_REASON_READ)) &&
        InterlockedCompareExchange(&ctx->NativeUnknownEpoch, 0, 0) == policyEpoch &&
        InterlockedCompareExchange(&ctx->NativeUnknownVersion, 0, 0) == version &&
        InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) == version &&
        InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) == 0 &&
        InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0) {
        FltReleaseFileNameInformation(nameInfo);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
    }

    /* D. Cross-open file-id caches (one FileInternalInformation query, reused for
     *    both lookups and any later seed): known sensitive -> deny; known clean ->
     *    allow. Neither reads content nor up-calls. */
    {
        FILE_INTERNAL_INFORMATION intInfo;
        RtlZeroMemory(&intInfo, sizeof(intInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                FltObjects->FileObject, &intInfo, sizeof(intInfo),
                FileInternalInformation, NULL))) {
            fileId = (ULONGLONG)intInfo.IndexNumber.QuadPart;
        }
    }
    /* No global file-number allow cache: NTFS streams share a file number,
     * and numbers are only volume-local. The FltMgr stream context binds the
     * actual (instance, stream) and is invalidated on every mutation. */

    /* Recheck current policy/ML for the exact bytes already inspected. This
     * cache is stream-local metadata, not a CLEAN verdict or a path exemption.
     * Writes, mapped writers, renames and content/policy epochs invalidate it. */
    RtlZeroMemory(&inspection, sizeof(inspection));
    if (!bluetooth && InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0) != 0) {
        KeAcquireSpinLock(&ctx->InspectionLock, &inspectionIrql);
        if (DlpInspectionMatches(&ctx->Inspection, version, policyEpoch) &&
            InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) == version &&
            InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) == 0 &&
            InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0) {
            inspection = ctx->Inspection;
            reuseInspection = TRUE;
        }
        KeReleaseSpinLock(&ctx->InspectionLock, inspectionIrql);
    }
    if (reuseInspection) {
        NTSTATUS memoStatus;
        RtlCopyMemory(sha, inspection.PrefixHash, sizeof(sha));
        truncated = (inspection.Size > DLP_MAX_CONTENT);
        /* A newly learned positive hash always overrides an older UNKNOWN. */
        if (!capture && InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) == 0 &&
            DlpBadHashLookup(inspection.PrefixHash)) {
            block = TRUE;
            positiveMatch = TRUE;
            goto inspectionScored;
        }
        /* A live unsupported-format reply remains UNKNOWN. Native bytes can
         * reuse it only until the scanner begins publishing any ML result or
         * policy change. Policy is applied afresh; no CLEAN verdict is seeded. */
        readGeneration = InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0);
        if (InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0) == 2 &&
            DlpInspectionLeaseMatches(&inspection, version, policyEpoch, nativeKind,
                readGeneration, InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0)) &&
            readGeneration == InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0)) {
            FltReleaseFileNameInformation(nameInfo);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
        }
        memoStatus = DlpQueryVerdict(&nameInfo->Name, fileId, Pid, NULL, 0,
            TRUE, capture ? DLP_REASON_CAPTURE_CACHED : (remote ? (Reason == DLP_REASON_REMOTE_AUDIT ? DLP_REASON_REMOTE_AUDIT_CACHED : DLP_REASON_REMOTE_CACHED) :
                DLP_REASON_READ_CACHED), inspection.Hash, inspection.Size, TRUE, &block);
        if (memoStatus == STATUS_SUCCESS) {
            upCalled = TRUE;
            positiveMatch = block;
            goto inspectionScored;
        }
        if (memoStatus != STATUS_MORE_PROCESSING_REQUIRED) {
            if (memoStatus == STATUS_RETRY || memoStatus == STATUS_NOT_FOUND || memoStatus == STATUS_NOT_SUPPORTED) {
                KeAcquireSpinLock(&ctx->InspectionLock, &inspectionIrql);
                if (DlpInspectionMatches(&ctx->Inspection, version, policyEpoch)) {
                    ctx->Inspection.Pending = (memoStatus == STATUS_RETRY);
                    ctx->Inspection.StableUnknown = (memoStatus == STATUS_NOT_SUPPORTED);
                    ctx->Inspection.DecisionGeneration = readGeneration;
                }
                KeReleaseSpinLock(&ctx->InspectionLock, inspectionIrql);
            }
            FltReleaseFileNameInformation(nameInfo);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            /* The agent's current "still inspecting" answer denies for now, except
             * on an OS file. An older pending mark with no current answer (agent
             * gone or slow) denies only readers that are not lenient. */
            return ((!osFile && memoStatus == STATUS_RETRY) ||
                (!lenient && memoStatus != STATUS_NOT_FOUND && memoStatus != STATUS_NOT_SUPPORTED &&
                 inspection.Pending) ||
                failBlock) ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
        }
        /* An evicted fingerprint result must be re-inspected, never inferred
         * clean from its absence. Continue with the original content path. */
    }

    /* E. SYNCHRONOUS classify (first time this file is seen by an exfil PID under
     *    the current content epoch): read content in-kernel, known-bad hash, up-
     *    call. Guarded so the cached read's own data-section creation re-enters
     *    DlpPreAcquireForSection on this thread and is waved through. */
    guardHeld = DlpClassifyEnter();
    if (capture && !guardHeld) {
        FltReleaseFileNameInformation(nameInfo);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return DLP_EXFIL_DENY;
    }
    status = DlpReadStreamContent(FltObjects->Instance, FltObjects->FileObject,
                                  &content, &contentBytes, &truncated, fullHash, &fullSize, &hashComplete);
    if (guardHeld) {
        DlpClassifyExit();
    }
    if (status == STATUS_SUCCESS && contentBytes == 0 && !truncated) {
        if (capture) {
            readGeneration = InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0);
            goto inspectionScored;
        }
        if (content != NULL) ExFreePoolWithTag(content, DLP_GENERAL_TAG);
        FltReleaseFileNameInformation(nameInfo);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return DLP_EXFIL_ALLOW; // a complete empty stream contains no data
    }
    if (!NT_SUCCESS(status) || content == NULL || contentBytes == 0) {
        if (content != NULL) ExFreePoolWithTag(content, DLP_GENERAL_TAG);
        FltReleaseFileNameInformation(nameInfo);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
    }

    DlpComputeSha256((const UCHAR *)content, contentBytes, sha);
    if (!bluetooth && !capture && InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) == 0 && DlpBadHashLookup(sha)) {
        block = TRUE;                          /* known-bad content -> deny       */
        positiveMatch = TRUE;
    } else {
        NTSTATUS vstatus;
        readGeneration = InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0);
        vstatus = DlpQueryVerdict(&nameInfo->Name, fileId, Pid, content, contentBytes,
                            truncated, Reason, fullHash, fullSize, hashComplete, &block);
        /* ONLY an exact STATUS_SUCCESS is a genuine verdict. STATUS_TIMEOUT (and
         * other IPC failures) are NT_SUCCESS-*severity* codes but mean "no verdict"
         * -- treating them as a real BLOCK would deny every read under agent load
         * AND poison the SensFile cache. On any non-SUCCESS, fail-safe per
         * ExfilReadFailBlock and seed NOTHING. */
        if (vstatus == STATUS_SUCCESS) {
            /* Genuine verdict -> the guard raised an incident for THIS attempt, so
             * it must NOT also be ring-audited (that would double-count). */
            upCalled = TRUE;
            /* Genuine verdict -> seed the matching cross-open cache. */
            if (block) {
                positiveMatch = TRUE;          /* real sensitive match            */

            } else {
                /* Complete clean replies are cached only on this stream. */
            }
        } else {
            // Unknown, timeout and unavailable do not seed ANY allow/deny cache.
            if (!bluetooth && hashComplete && InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0) != 0 &&
                (vstatus == STATUS_NOT_FOUND || vstatus == STATUS_RETRY || vstatus == STATUS_NOT_SUPPORTED)) {
                KeAcquireSpinLock(&ctx->InspectionLock, &inspectionIrql);
                if (version == InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) &&
                    policyEpoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
                    InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) == 0 &&
                    InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0) {
                    RtlCopyMemory(ctx->Inspection.Hash, fullHash, 32);
                    RtlCopyMemory(ctx->Inspection.PrefixHash, sha, 32);
                    ctx->Inspection.Size = fullSize;
                    ctx->Inspection.Version = version;
                    ctx->Inspection.Epoch = policyEpoch;
                    ctx->Inspection.Pending = (vstatus == STATUS_RETRY);
                    ctx->Inspection.NativeKind = DlpHasPeHeader((const UCHAR *)content, contentBytes) ? nativeKind : 0;
                    ctx->Inspection.StableUnknown = (vstatus == STATUS_NOT_SUPPORTED);
                    ctx->Inspection.DecisionGeneration = readGeneration;
                    ctx->Inspection.Valid = 1;
                }
                KeReleaseSpinLock(&ctx->InspectionLock, inspectionIrql);
            }
            if (!bluetooth && vstatus == STATUS_NOT_FOUND &&
                version == InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) &&
                policyEpoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
                InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) == 0 &&
                InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0) {
                LONG memoKind = DlpNativeMemoKind(hashComplete,
                    DlpHasPeHeader((const UCHAR *)content, contentBytes), nativeKind,
                    (BOOLEAN)(Reason == DLP_REASON_READ));
                if (memoKind != 0) {
                    InterlockedExchange(&ctx->NativeUnknownVersion, version);
                    InterlockedExchange(&ctx->NativeUnknownEpoch, policyEpoch);
                    InterlockedExchange(&ctx->NativeUnknownKind, memoKind);
                }
            }
            ExFreePoolWithTag(content, DLP_GENERAL_TAG);
            FltReleaseFileNameInformation(nameInfo);
            FltReleaseContext((PFLT_CONTEXT)ctx);
            /* "Still inspecting" denies for now, except on an OS file. */
            return ((vstatus == STATUS_RETRY && !osFile) || failBlock) ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
        }
    }

inspectionScored:
    if (content != NULL) ExFreePoolWithTag(content, DLP_GENERAL_TAG);
    FltReleaseFileNameInformation(nameInfo);

    if (capture) {
        BOOLEAN current = DlpCaptureMappedStateSafe(FltObjects->FileObject, ctx);
        KeAcquireSpinLock(&ctx->InspectionLock, &inspectionIrql);
        current = current && version == ctx->ContentVersion &&
            policyEpoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
            ctx->WritesInFlight == 0 && ctx->WritableMapped == 0 &&
            readGeneration == InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0) &&
            InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) == 0 &&
            InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0) == 0;
        if (current) {
            ctx->CaptureVersion = version;
            ctx->CaptureEpoch = policyEpoch;
            ctx->CaptureGeneration = readGeneration;
            ctx->CapturePositive = block && positiveMatch;
            ctx->CaptureClassifiedClean = !block;
            ctx->CaptureVerdict = block ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
            InterlockedExchange(&ctx->WriteEvicted, 0);
        }
        KeReleaseSpinLock(&ctx->InspectionLock, inspectionIrql);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        if (Positive != NULL) *Positive = current && block && positiveMatch;
        return current && !block ? DLP_EXFIL_ALLOW : DLP_EXFIL_DENY;
    }

    if (version != InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) ||
        policyEpoch != InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) ||
        InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) != 0) {
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return failBlock ? DLP_EXFIL_DENY : DLP_EXFIL_ALLOW;
    }
    InterlockedExchange(&ctx->VerdictVersion, version);
    /* Remote sensitivity is independent of the local ML action. In particular,
     * a remote restriction on an ML Audit finding must not seed a legacy deny
     * and change later local reads. Its positive stays in RemoteVerdict only. */
    if (block && !bluetooth && !remote && !capture && !truncated) DlpBadHashInsert(sha);
    /* A fresh verdict was just produced for the CURRENT content and seeded into the
     * cross-open caches. Re-arm the write-eviction gate so the NEXT write to this
     * stream invalidates this verdict (handles repeated overwrite/read cycles). */
    InterlockedExchange(&ctx->WriteEvicted, 0);

    if (block) {
        /* A real up-call verdict is already surfaced by the guard's incident; a
         * known-bad-hash or fail-secure deny (no up-call) is NOT, so ring-audit
         * those — once per open via the handle context. */
        if (!upCalled && !remote && !capture) {
            DlpAuditSilentDeny(FltObjects, Pid, Reason);
        }
        /* Publish the sensitive marker before the DENY verdict. A concurrent
         * cache-only mapping must not observe a real positive as unresolved
         * under the explicit audit-unknown policy. Interlocked operations
         * provide the required publication ordering. */
        InterlockedExchange(cachedPositive, positiveMatch ? 1 : 0);
        if (InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0)
            InterlockedExchange(cachedVerdict, DLP_EXFIL_DENY);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        if (Positive != NULL) {
            *Positive = positiveMatch;
        }
        if (Reported != NULL) *Reported = upCalled && positiveMatch;
        return DLP_EXFIL_DENY;
    }
    if (remote) InterlockedExchange(&ctx->RemoteClassifiedClean, 1);
    if (InterlockedCompareExchange(&ctx->WritableMapped, 0, 0) == 0)
        InterlockedExchange(cachedVerdict, DLP_EXFIL_ALLOW);
    FltReleaseContext((PFLT_CONTEXT)ctx);
    return DLP_EXFIL_ALLOW;
}

/* Independent remote policy: PASSIVE only; never hold this lock over FS/IPC. */
static VOID DlpRemoteLockShared(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&gDlpData.RemoteControlLock);
}
static VOID DlpRemoteUnlockShared(VOID)
{
    ExReleasePushLockShared(&gDlpData.RemoteControlLock);
    KeLeaveCriticalRegion();
}
VOID DlpRemoteControlQuery(_Out_ DLP_REMOTE_ACK *Ack)
{
    RtlZeroMemory(Ack, sizeof(*Ack));
    Ack->Version = DLP_REMOTE_VERSION;
    Ack->Protocol = DLP_REMOTE_PROTOCOL;
    DlpRemoteLockShared();
    Ack->Mode = gDlpData.RemoteControl.Mode;
    Ack->Generation = gDlpData.RemoteControl.Generation;
    Ack->SessionCount = gDlpData.RemoteControl.SessionCount;
    Ack->RootCount = gDlpData.RemoteControl.RootCount;
    Ack->Scope = gDlpData.RemoteControl.Scope;
    Ack->UnknownAction = gDlpData.RemoteControl.UnknownAction;
    Ack->ProcessCount = gDlpData.RemoteControl.ProcessCount;
    DlpRemoteUnlockShared();
}
NTSTATUS DlpRemoteControlReplace(_In_ const DLP_REMOTE_UPDATE *Update, _In_ ULONG WireProtocol)
{
    ULONG i;
    NTSTATUS status = STATUS_SUCCESS;
    if (!DlpRemoteUpdateValid(Update)) return STATUS_INVALID_PARAMETER;
    if (Update->Mode != DLP_REMOTE_OFF && Update->Scope == DLP_REMOTE_SCOPE_DIRECTORIES &&
        gBluetoothSystemRoot.Length == 0) return STATUS_DEVICE_NOT_READY;
    /* Preserve v1 directory-scope validation. All-files is an explicit v2
     * policy and has no Windows-directory or native-binary exemption. */
    for (i = 0; Update->Scope == DLP_REMOTE_SCOPE_DIRECTORIES && i < Update->RootCount; ++i) {
        UNICODE_STRING root;
        RtlInitUnicodeString(&root, Update->Roots[i]);
        if (gBluetoothSystemRoot.Length != 0 &&
            (DlpRemotePathWithin(&root, &gBluetoothSystemRoot) ||
             DlpRemotePathWithin(&gBluetoothSystemRoot, &root))) return STATUS_ACCESS_DENIED;
    }
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&gDlpData.RemoteControlLock);
    if (!DlpRemoteGenerationNew(Update->Generation, gDlpData.RemoteControl.Generation)) status = STATUS_REVISION_MISMATCH;
    /* A legacy enabled snapshot cannot silently remove v3 process restrictions.
     * Explicit Off remains available for authorized downgrade maintenance. */
    else if (Update->Mode != DLP_REMOTE_OFF &&
        !DlpRemoteLegacyProcessesRepresentable(WireProtocol, gDlpData.RemoteControl.ProcessCount))
        status = STATUS_REVISION_MISMATCH;
    else {
        RtlCopyMemory(&gDlpData.RemoteControl, Update, sizeof(*Update));
        InterlockedExchange(&gDlpData.RemoteControlMode, (LONG)Update->Mode);
    }
    ExReleasePushLockExclusive(&gDlpData.RemoteControlLock);
    KeLeaveCriticalRegion();
    return status;
}
static ULONG DlpRemoteRequestorModeLocked(ULONG SessionId, ULONG ProcessId, ULONGLONG Created)
{
    return DlpRemoteRequestorMatches(&gDlpData.RemoteControl, SessionId, ProcessId, Created) ?
        gDlpData.RemoteControl.Mode : DLP_REMOTE_OFF;
}
static BOOLEAN DlpRemotePathWithin(_In_ const UNICODE_STRING *Root,
                                   _In_ const UNICODE_STRING *Path)
{
    if (!RtlPrefixUnicodeString(Root, Path, TRUE)) return FALSE;
    return DlpRemotePrefixBoundary(Root->Length, Path->Buffer, Path->Length);
}
static ULONG DlpRemoteScopeMode(_In_ PFLT_CALLBACK_DATA Data, _In_ BOOLEAN CacheOnly,
                                _Out_ PULONG UnknownAction)
{
    PEPROCESS process;
    PACCESS_TOKEN token;
    LUID logon = {0};
    ULONG session, pid, mode, scope, i;
    ULONGLONG logonId, created;
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION name = NULL;
    *UnknownAction = DLP_REMOTE_UNKNOWN_BLOCK;
    if (InterlockedCompareExchange(&gDlpData.RemoteControlMode, 0, 0) == DLP_REMOTE_OFF) return DLP_REMOTE_OFF;
    process = FltGetRequestorProcess(Data);
    if (process == NULL) return DLP_REMOTE_OFF;
    session = PsGetProcessSessionId(process);
    pid = (ULONG)(ULONG_PTR)PsGetProcessId(process);
    created = (ULONGLONG)PsGetProcessCreateTimeQuadPart(process);
    DlpRemoteLockShared();
    mode = DlpRemoteRequestorModeLocked(session, pid, created);
    scope = gDlpData.RemoteControl.Scope;
    *UnknownAction = gDlpData.RemoteControl.UnknownAction;
    DlpRemoteUnlockShared();
    if (mode == DLP_REMOTE_OFF) return mode;
    /* Unrestricted services are the common session-zero case. Do not query
     * their token or file names merely because remote protection is enabled. */
    token = PsReferencePrimaryToken(process);
    if (token != NULL) {
        if (!NT_SUCCESS(SeQueryAuthenticationIdToken(token, &logon))) RtlZeroMemory(&logon, sizeof(logon));
        PsDereferencePrimaryToken(token);
    }
    logonId = ((ULONGLONG)(ULONG)logon.HighPart << 32) | logon.LowPart;
    if (logonId == 0) DlpDenyReport((ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data), 0,
        DLP_REASON_REMOTE_IDENTITY_UNKNOWN);
    /* All-files scope is independent of directory names, mount letters,
     * extensions and normalization success. Keep the existing callback safety
     * gates. Session zero is covered only for explicitly identified processes;
     * ordinary services remain outside this additional gate. */
    if (scope == DLP_REMOTE_SCOPE_ALL_FILES) return mode;
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED |
        (CacheOnly ? FLT_FILE_NAME_QUERY_CACHE_ONLY : FLT_FILE_NAME_QUERY_DEFAULT), &name);
    if (!NT_SUCCESS(status) || name == NULL) {
        /* The legacy selected-directory contract needs proof of membership.
         * Recheck in case all-files was published while querying the name. */
        DlpDenyReport((ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data), 0, DLP_REASON_REMOTE_SCOPE_UNKNOWN);
        DlpRemoteLockShared();
        mode = gDlpData.RemoteControl.Scope == DLP_REMOTE_SCOPE_ALL_FILES ?
            DlpRemoteRequestorModeLocked(session, pid, created) : DLP_REMOTE_OFF;
        *UnknownAction = gDlpData.RemoteControl.UnknownAction;
        DlpRemoteUnlockShared();
        return mode;
    }
    DlpRemoteLockShared();
    mode = DlpRemoteRequestorModeLocked(session, pid, created);
    *UnknownAction = gDlpData.RemoteControl.UnknownAction;
    if (mode != DLP_REMOTE_OFF && gDlpData.RemoteControl.Scope == DLP_REMOTE_SCOPE_DIRECTORIES) {
        for (i = 0; i < gDlpData.RemoteControl.RootCount; ++i) {
            UNICODE_STRING root;
            RtlInitUnicodeString(&root, gDlpData.RemoteControl.Roots[i]);
            if (DlpRemotePathWithin(&root, &name->Name)) break;
        }
        if (i == gDlpData.RemoteControl.RootCount) mode = DLP_REMOTE_OFF;
    }
    DlpRemoteUnlockShared();
    FltReleaseFileNameInformation(name);
    return mode;
}
static BOOLEAN DlpRemoteVolumeWatched(_In_ PFLT_VOLUME Volume)
{
    WCHAR buffer[DLP_REMOTE_ROOT_CHARS];
    UNICODE_STRING volume = {0};
    ULONG i;
    BOOLEAN found = FALSE;
    if (InterlockedCompareExchange(&gDlpData.RemoteControlMode, 0, 0) == DLP_REMOTE_OFF) return FALSE;
    DlpRemoteLockShared();
    found = gDlpData.RemoteControl.Mode != DLP_REMOTE_OFF &&
        gDlpData.RemoteControl.Scope == DLP_REMOTE_SCOPE_ALL_FILES;
    DlpRemoteUnlockShared();
    if (found) return TRUE; /* new supported fixed/removable/network mounts */
    volume.Buffer = buffer;
    volume.MaximumLength = sizeof(buffer);
    if (!NT_SUCCESS(FltGetVolumeName(Volume, &volume, NULL))) return FALSE;
    DlpRemoteLockShared();
    for (i = 0; i < gDlpData.RemoteControl.RootCount; ++i) {
        UNICODE_STRING root;
        RtlInitUnicodeString(&root, gDlpData.RemoteControl.Roots[i]);
        if (DlpRemotePathWithin(&volume, &root)) { found = TRUE; break; }
    }
    DlpRemoteUnlockShared();
    return found;
}

/* Cache-only on every new section type, including images in remote scope.
 * Existing OS image exemptions remain unchanged outside remote scope. */
static BOOLEAN DlpRemoteDenySection(_In_ PFLT_CALLBACK_DATA Data,
                                    _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    ULONG unknownAction;
    ULONG remoteMode = DlpRemoteScopeMode(Data, TRUE, &unknownAction);
    LONG remoteVerdict = DLP_EXFIL_UNKNOWN;
    BOOLEAN positive = FALSE;
    BOOLEAN deny;
    PDLP_STREAM_CONTEXT ctx = NULL;
    if (remoteMode == DLP_REMOTE_OFF) return FALSE;
    if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        LONG current = InterlockedCompareExchange(&ctx->RemoteVerdict, 0, 0);
        LONG version = InterlockedCompareExchange(&ctx->VerdictVersion, 0, 0);
        LONG currentVersion = InterlockedCompareExchange(&ctx->ContentVersion, 0, 0);
        LONG epoch = InterlockedCompareExchange(&ctx->RemoteEpoch, 0, 0);
        LONG currentEpoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
        LONG writing = InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0);
        LONG mapped = InterlockedCompareExchange(&ctx->WritableMapped, 0, 0);
        LONG publishing = InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0);
        if (DlpRemoteCleanReusable(current, InterlockedCompareExchange(&ctx->RemoteClassifiedClean, 0, 0),
                version, currentVersion, epoch, currentEpoch, writing, mapped, publishing)) remoteVerdict = DLP_EXFIL_ALLOW;
        else if (current == DLP_EXFIL_DENY && version == currentVersion && epoch == currentEpoch &&
                 writing == 0 && mapped == 0 && publishing == 0) {
            remoteVerdict = DLP_EXFIL_DENY;
            positive = InterlockedCompareExchange(&ctx->RemotePositive, 0, 0) != 0;
        }
        FltReleaseContext((PFLT_CONTEXT)ctx);
    }
    if (remoteVerdict == DLP_EXFIL_ALLOW) return FALSE;
    /* No name/file-ID queries, content reads or IPC on section acquisition. */
    deny = DlpRemoteShouldDeny(remoteMode, unknownAction, positive);
    DlpDenyReport((ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data), 0, !deny ?
        (positive ? DLP_REASON_REMOTE_WOULD_SENSITIVE : DLP_REASON_REMOTE_WOULD_UNKNOWN) :
        (positive ? DLP_REASON_REMOTE_DENY_SENSITIVE : DLP_REASON_REMOTE_DENY_UNKNOWN));
    return deny;
}

static FLT_PREOP_CALLBACK_STATUS
DlpPreReadPolicy(_Inout_ PFLT_CALLBACK_DATA Data,
           _In_ PCFLT_RELATED_OBJECTS FltObjects,
           _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG pid, reason;
    LONG verdict;

    *CompletionContext = NULL;

    /* 1. Kill-switch (default OFF). Monitor AND enforce both classify here; only
     *    enforce denies (step 5). */
    if (gDlpData.ExfilReadBlockEnabled == DLP_EXFILREAD_DISABLED && gDlpData.BluetoothMode == 0 && gDlpData.CaptureMode == 0 &&
        InterlockedCompareExchange(&gDlpData.RemoteControlMode, 0, 0) == DLP_REMOTE_OFF) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* 2. Top-of-callback gate: PASSIVE + no re-entrancy + skip agent/System. */
    if (DlpShouldSkip(Data, FltObjects)) {
        if (Data->Iopb->Parameters.Read.Length != 0 && !DlpCaptureCachedAllow(Data, FltObjects))
            return DlpDenyRead(Data);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->Parameters.Read.Length != 0) {
        if(!DlpCaptureObserve(Data,FltObjects))return DlpDenyRead(Data);
        ULONG unknownAction;
        ULONG remoteMode = DlpRemoteScopeMode(Data, FALSE, &unknownAction);
        if (remoteMode != DLP_REMOTE_OFF) {
            BOOLEAN positive = FALSE;
            BOOLEAN reported = FALSE;
            ULONG remoteReason = remoteMode == DLP_REMOTE_AUDIT ? DLP_REASON_REMOTE_AUDIT : DLP_REASON_REMOTE_READ;
            pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
            if (DlpExfilClassifyAndCache(FltObjects, Data, pid, &positive, remoteReason, &reported) == DLP_EXFIL_DENY) {
                BOOLEAN deny = DlpRemoteShouldDeny(remoteMode, unknownAction, positive);
                DlpAuditRead(FltObjects, pid, !deny ?
                    (positive ? DLP_REASON_REMOTE_WOULD_SENSITIVE : DLP_REASON_REMOTE_WOULD_UNKNOWN) :
                    (positive ? DLP_REASON_REMOTE_DENY_SENSITIVE : DLP_REASON_REMOTE_DENY_UNKNOWN), reported);
                if (deny) return DlpDenyRead(Data);
            }
        }
    }
    /* 3. Only exfil-channel PIDs -- or a requestor in a flagged REMOTE (RDP)
     *    session -- are subject to read-deny. The common case (ordinary app on the
     *    console) exits here after ONE spinlocked scan; the session check is
     *    short-circuited when no RDP session is flagged. */
    reason = DlpReadReason(Data);
    if (DlpReadMode(reason) == DLP_EXFILREAD_DISABLED) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (reason != DLP_REASON_BLUETOOTH && !DlpExfilLookup(pid) && !DlpSessionIsRemote(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* 4. Zero-length read: nothing to gate. */
    if (Data->Iopb->Parameters.Read.Length == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 5. Classify (cache-first; reads + up-calls at most once per file/epoch).
     *    DlpDenyRead completes the buffered read as STATUS_ACCESS_DENIED. */
    verdict = DlpExfilClassifyAndCache(FltObjects, Data, pid, NULL, reason, NULL);
    if (verdict == DLP_EXFIL_DENY &&
        DlpReadMode(reason) == DLP_EXFILREAD_ENABLED) {
        return DlpDenyRead(Data);   /* MONITOR: classify ran (would-block reported); allow */
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


/* The ordinary-read delivery barrier follows Microsoft's swapBuffers model.
 * https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter/swapBuffers
 * Lower drivers fill only our private buffer. A current classification and,
 * for sensitive content, a committed kernel grant authorize copying the result
 * to the original locked buffer. Observer acknowledgement is not a permit. */
#define DLP_CAPTURE_READ_TAG 'RplD'
#define DLP_CAPTURE_READ_LIMIT (4u * 1024u * 1024u)
typedef struct _DLP_CAPTURE_READ_STAMP {
    LONG Version;
    LONG Epoch;
    LONG Verdict;
    LONG64 Generation;
} DLP_CAPTURE_READ_STAMP, *PDLP_CAPTURE_READ_STAMP;
typedef struct _DLP_CAPTURE_READ_CONTEXT {
    PDLP_STREAM_CONTEXT Stream;
    PVOID PrivateBuffer;
    PVOID OriginalSystemBuffer;
    ULONG AllocationLength;
    ULONG RequestedLength;
    DLP_CAPTURE_READ_STAMP Stamp;
    DLP_CAPTURE_GRANT_TOKEN Grant;
    PEPROCESS Reader;
    BOOLEAN GrantHeld;
    BOOLEAN RundownHeld;
} DLP_CAPTURE_READ_CONTEXT, *PDLP_CAPTURE_READ_CONTEXT;

static BOOLEAN DlpCaptureDeliveryStamp(PFILE_OBJECT FileObject, PDLP_STREAM_CONTEXT Stream,
                                   PDLP_CAPTURE_READ_STAMP Stamp)
{
    KIRQL irql;
    BOOLEAN clean;
    LONG epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
    LONG64 generation = InterlockedCompareExchange64(&gDlpData.InspectionGeneration, 0, 0);
    if (!DlpCaptureMappedStateSafe(FileObject, Stream)) return FALSE;
    KeAcquireSpinLock(&Stream->InspectionLock, &irql);
    clean = DlpCaptureSnapshotReusable(Stream->CaptureImmutable, Stream->CaptureVerdict,
        Stream->CaptureClassifiedClean, Stream->CapturePositive,
        Stream->CaptureVersion, Stream->ContentVersion, Stream->CaptureEpoch, epoch,
        Stream->WritesInFlight, Stream->WritableMapped,
        InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0),
        Stream->CaptureGeneration, generation,
        InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0));
    if (clean) {
        Stamp->Version = Stream->CaptureVersion;
        Stamp->Epoch = epoch;
        Stamp->Verdict = Stream->CaptureVerdict;
        Stamp->Generation = Stream->CaptureGeneration;
    }
    /* The terminal verdict belongs to this immutable stream, not to the
     * replaceable user-mode result cache. Semantic changes still invalidate
     * it, and are frozen while committed leases exist. */
    clean = clean && epoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
        InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) == 0;
    KeReleaseSpinLock(&Stream->InspectionLock, irql);
    return clean;
}

static VOID DlpCaptureReadFree(PCFLT_RELATED_OBJECTS Objects, PDLP_CAPTURE_READ_CONTEXT Read)
{
    if (Read->GrantHeld) DlpCaptureGrantCancel(&Read->Grant);
    if (Read->Reader != NULL) ObDereferenceObject(Read->Reader);
    if (Read->PrivateBuffer != NULL) {
        RtlSecureZeroMemory(Read->PrivateBuffer, Read->AllocationLength);
        FltFreePoolAlignedWithTag(Objects->Instance, Read->PrivateBuffer, DLP_CAPTURE_READ_TAG);
    }
    if (Read->Stream != NULL) FltReleaseContext((PFLT_CONTEXT)Read->Stream);
    if (Read->RundownHeld) ExReleaseRundownProtection(&DlpCaptureImmutableRundown);
    ExFreePoolWithTag(Read, DLP_CAPTURE_READ_TAG);
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostReadSafe(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS Objects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PDLP_CAPTURE_READ_CONTEXT read = (PDLP_CAPTURE_READ_CONTEXT)CompletionContext;
    DLP_CAPTURE_READ_STAMP current = {0};
    BOOLEAN deliver;
    NT_ASSERT(KeGetCurrentIrql() <= APC_LEVEL);
    if (read == NULL) return FLT_POSTOP_FINISHED_PROCESSING;
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        DlpCaptureReadFree(Objects, read);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    deliver = NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Information <= read->RequestedLength &&
        Data->IoStatus.Information <= read->AllocationLength &&
        DlpCaptureDeliveryStamp(Objects->FileObject, read->Stream, &current) &&
        current.Version == read->Stamp.Version && current.Epoch == read->Stamp.Epoch &&
        current.Generation == read->Stamp.Generation && current.Verdict == read->Stamp.Verdict;
    if (deliver) {
        KeEnterCriticalRegion(); ExAcquirePushLockShared(&gDlpData.CaptureLock);
        deliver = gDlpData.CaptureMode == 2 && current.Epoch == gDlpData.Epoch &&
            DlpCaptureActivationReady(read->Reader, (ULONG)current.Epoch);
        if (deliver && current.Verdict == DLP_EXFIL_DENY) {
            deliver = read->GrantHeld && NT_SUCCESS(DlpCaptureGrantCommit(&read->Grant,
                read->Reader, (ULONG)current.Epoch));
            if (deliver) read->GrantHeld = FALSE;
        }
        ExReleasePushLockShared(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
    }
    if (!deliver) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    } else if (Data->IoStatus.Information != 0) {
        /* The pinned destination is valid in every process context. Only the
         * private immutable snapshot is copied, after a coherent final check;
         * a subsequent file mutation cannot change these approved bytes. */
        __try {
            RtlCopyMemory(read->OriginalSystemBuffer, read->PrivateBuffer,
                (SIZE_T)Data->IoStatus.Information);
        } __except (FsRtlIsNtstatusExpected(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            Data->IoStatus.Status = GetExceptionCode();
            Data->IoStatus.Information = 0;
        }
    }
    DlpCaptureReadFree(Objects, read);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS FLTAPI DlpPostRead(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PDLP_CAPTURE_READ_CONTEXT read = (PDLP_CAPTURE_READ_CONTEXT)CompletionContext;
    FLT_POSTOP_CALLBACK_STATUS postStatus;
    if (read == NULL) return FLT_POSTOP_FINISHED_PROCESSING;
    /* No user bytes were touched, including cancellation, lower-stack failure,
     * teardown, or inability to queue a safe completion. Filter Manager owns
     * the swapped MDL and restores the original IOPB before calling us, just as
     * in swapBuffers. Do not restore IOPB pointers or free that MDL here. */
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        /* Data is a COPY during detach: only clean up our completion context.
         * Do not modify IoStatus, queue completion, or copy private bytes to
         * the original destination. That destination remains untouched. */
        DlpCaptureReadFree(FltObjects, read);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Information == 0) {
        Data->IoStatus.Information = 0;
        DlpCaptureReadFree(FltObjects, read);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (FltDoCompletionProcessingWhenSafe(Data, FltObjects, CompletionContext, Flags,
            DlpPostReadSafe, &postStatus)) return postStatus;
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    DlpCaptureReadFree(FltObjects, read);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS FLTAPI DlpPreRead(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    PDLP_CAPTURE_READ_CONTEXT read = NULL;
    PDLP_INSTANCE_CONTEXT instance = NULL;
    PDLP_HANDLE_CONTEXT handle = NULL;
    PEPROCESS reader;
    PMDL privateMdl = NULL;
    PMDL originalMdl;
    NTSTATUS status;
    ULONG length = Data->Iopb->Parameters.Read.Length, allocationLength, sector;
    FLT_PREOP_CALLBACK_STATUS policy;
    *CompletionContext = NULL;
    /* The private-snapshot read path is the other half of create-time
     * containment: it delivers bytes out of a lease under a committed grant.
     * Without a lease there is nothing for it to serve, so the sensitivity
     * scope uses the ordinary policy read path, which classifies and holds the
     * read until this reader's windows are verified excluded. */
    if (length == 0 || gDlpData.CaptureMode != 2 || !DlpCaptureCreateContainment() ||
            DlpCaptureTrustedIo(Data, FltObjects))
        return DlpPreReadPolicy(Data, FltObjects, CompletionContext);
    /* An unsafe/unresolvable scope cannot authorize an unbuffered disclosure. */
    if (KeGetCurrentIrql() > APC_LEVEL) return DlpDenyRead(Data);
    if (DlpCaptureScope(Data, KeGetCurrentIrql() != PASSIVE_LEVEL || IoGetTopLevelIrp() != NULL) != 2 &&
        !DlpCaptureObjectImmutable(FltObjects))
        return DlpPreReadPolicy(Data, FltObjects, CompletionContext);
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) {
        PDLP_STREAM_CONTEXT stream = NULL;
        DLP_CAPTURE_READ_STAMP stamp = {0};
        BOOLEAN permitted = FALSE;
        /* A readonly section can fault in Cache Manager context, long after
         * the viewer closes its handle. CREATE already committed disclosure
         * (including sticky capture closure for sensitive content) before
         * releasing that handle. The retained share-deny lease keeps these
         * bytes immutable; no new reader identity/IPC belongs on paging I/O.
         * The fresh activation contract must also cover handle delegation.
         * Pending leases and pre-activation views cannot use this path. */
        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                (PFLT_CONTEXT *)&stream)) && stream != NULL) {
            permitted = DlpCaptureDeliveryStamp(FltObjects->FileObject, stream, &stamp);
            FltReleaseContext((PFLT_CONTEXT)stream);
        }
        return permitted ? FLT_PREOP_SUCCESS_NO_CALLBACK : DlpDenyRead(Data);
    }
    if (FLT_IS_FASTIO_OPERATION(Data)) return FLT_PREOP_DISALLOW_FASTIO;
    /* MDL-read/compressed/minor operations have different output ownership.
     * They need their own verified protocol; never let them use a plain copy. */
    if (!FLT_IS_IRP_OPERATION(Data) || Data->Iopb->MinorFunction != 0 ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || IoGetTopLevelIrp() != NULL ||
        length > DLP_CAPTURE_READ_LIMIT) return DlpDenyRead(Data);
    reader = FltGetRequestorProcess(Data);
    if (reader == NULL || !NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance,
            FltObjects->FileObject, (PFLT_CONTEXT *)&handle)) || handle == NULL) return DlpDenyRead(Data);
    status = handle->CaptureAdmitted != 0 &&
        handle->CaptureOpenEpoch == InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) &&
        handle->CaptureReaderPid == (ULONG)(ULONG_PTR)PsGetProcessId(reader) &&
        handle->CaptureReaderCreated == (ULONGLONG)PsGetProcessCreateTimeQuadPart(reader) &&
        handle->CaptureReaderSession == PsGetProcessSessionId(reader) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    FltReleaseContext((PFLT_CONTEXT)handle);
    if (!NT_SUCCESS(status)) return DlpDenyRead(Data);
    policy = DlpPreReadPolicy(Data, FltObjects, CompletionContext);
    if (policy != FLT_PREOP_SUCCESS_NO_CALLBACK) return policy;
    allocationLength = length;
    if (FlagOn(Data->Iopb->IrpFlags, IRP_NOCACHE)) {
        if (!NT_SUCCESS(FltGetInstanceContext(FltObjects->Instance, (PFLT_CONTEXT *)&instance)) || instance == NULL)
            return DlpDenyRead(Data);
        sector = instance->SectorSize;
        FltReleaseContext((PFLT_CONTEXT)instance);
        if (sector == 0 || length > MAXULONG - (sector - 1)) return DlpDenyRead(Data);
        allocationLength = (length + sector - 1) & ~(sector - 1);
    }
    if (!ExAcquireRundownProtection(&DlpCaptureImmutableRundown)) return DlpDenyRead(Data);
    /* Ownership leaves this callback through CompletionContext on success;
     * DlpPostRead/DlpPostReadSafe release it on every completion path. */
#pragma warning(suppress: 4996 28197)
    read = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*read), DLP_CAPTURE_READ_TAG);
    if (read == NULL) {
        ExReleaseRundownProtection(&DlpCaptureImmutableRundown);
        return DlpDenyRead(Data);
    }
    RtlZeroMemory(read, sizeof(*read));
    read->RundownHeld = TRUE;
    ObReferenceObject(reader);
    read->Reader = reader;
    read->AllocationLength = allocationLength;
    read->RequestedLength = length;
    if (!NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&read->Stream)) || read->Stream == NULL ||
        !DlpCaptureDeliveryStamp(FltObjects->FileObject, read->Stream, &read->Stamp)) goto deny;
    if (read->Stamp.Verdict == DLP_EXFIL_DENY) {
        status = DlpCaptureGrantAcquire(reader, (ULONG)read->Stamp.Epoch, &read->Grant);
        if (!NT_SUCCESS(status)) goto deny;
        read->GrantHeld = TRUE;
    }
    /* Lock the ORIGINAL destination before replacing either parameter. The
     * original MDL remains owned by Filter Manager/I/O manager until completion. */
    if (Data->Iopb->Parameters.Read.MdlAddress == NULL) {
        status = FltLockUserBuffer(Data);
        if (!NT_SUCCESS(status)) goto deny;
    }
    originalMdl = Data->Iopb->Parameters.Read.MdlAddress;
    if (originalMdl == NULL || originalMdl->Next != NULL || MmGetMdlByteCount(originalMdl) < length) goto deny;
    read->OriginalSystemBuffer = MmGetSystemAddressForMdlSafe(originalMdl, NormalPagePriority | MdlMappingNoExecute);
    if (read->OriginalSystemBuffer == NULL) goto deny;
    read->PrivateBuffer = FltAllocatePoolAlignedWithTag(FltObjects->Instance,
        NonPagedPoolNx, allocationLength, DLP_CAPTURE_READ_TAG);
    if (read->PrivateBuffer == NULL) goto deny;
    RtlZeroMemory(read->PrivateBuffer, allocationLength);
    privateMdl = IoAllocateMdl(read->PrivateBuffer, allocationLength, FALSE, FALSE, NULL);
    if (privateMdl == NULL) goto deny;
    MmBuildMdlForNonPagedPool(privateMdl);
    Data->Iopb->Parameters.Read.ReadBuffer = read->PrivateBuffer;
    Data->Iopb->Parameters.Read.MdlAddress = privateMdl;
    FltSetCallbackDataDirty(Data);
    *CompletionContext = read;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
deny:
    /* Ownership transfers only after the IOPB swap. On a pre-op failure the
     * replacement MDL is still ours; the original locked MDL is never ours. */
    if (privateMdl != NULL) IoFreeMdl(privateMdl);
    DlpCaptureReadFree(FltObjects, read);
    return DlpDenyRead(Data);
}

/* ------------------------------------------------------------------------- *
 *  DlpPreAcquireForSection (IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, pre) *
 *                                                                           *
 *  The MAPPED-read half of read-deny. When an exfil PID creates a data       *
 *  section over a file, the ensuing reads are page faults (paging I/O) that   *
 *  never reach DlpPreRead -- so we block the SECTION here. This callback is   *
 *  cache-only (versioned stream context, seeded by DlpPreRead               *
 *  classifier); we never read or up-call on the delicate section path, and an *
 *  UNKNOWN mapping by an exfil PID fails secure per ExfilReadFailBlock.       *
 * ------------------------------------------------------------------------- */
FLT_PREOP_CALLBACK_STATUS FLTAPI
DlpPreAcquireForSection(_Inout_ PFLT_CALLBACK_DATA Data,
                        _In_ PCFLT_RELATED_OBJECTS FltObjects,
                        _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG pid, reason;
    LONG verdict = DLP_EXFIL_UNKNOWN;
    PDLP_STREAM_CONTEXT ctx = NULL;
    LONG osClass = DLP_OS_FILE_NONE;
    BOOLEAN pendingNow = FALSE;

    *CompletionContext = NULL;

    /* 1. Kill-switch. */
    if (gDlpData.ExfilReadBlockEnabled != DLP_EXFILREAD_ENABLED && gDlpData.BluetoothMode != 1 && gDlpData.CaptureMode == 0 &&
        InterlockedCompareExchange(&gDlpData.RemoteControlMode, 0, 0) == DLP_REMOTE_OFF) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* 2. Our OWN classification read lazily creates this file's data section on
     *    the same thread -- wave it through, or we would deny our own read. */
    if (DlpClassifyActive()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* 3. Only act on a real section CREATE; other acquisitions are not mappings. */
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType
            != SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* Capture access control is at CREATE, backed by a retained immutable
     * file handle and session admission. This callback also serves cache
     * initialization; it has no supported arbitrary policy-denial contract.
     * Do not fail a section here or infer user mapping from PAGE_READWRITE.
     * The independent legacy channel policies below retain their behavior. */
    /* Executable data mappings can read sensitive bytes too. Only a real
     * image section is exempt from document classification. */
    if (FlagOn(Data->Iopb->Parameters.AcquireForSectionSynchronization.AllocationAttributes, SEC_IMAGE)) {
        if (InterlockedCompareExchange(&gDlpData.RemoteControlMode, 0, 0) != DLP_REMOTE_OFF &&
            !DlpShouldSkip(Data, FltObjects) && DlpRemoteDenySection(Data, FltObjects)) {
            Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* Only a process's own writable section is a mapped writer; the Cache
     * Manager's section for buffered I/O is not (section_sync.h). */
    if (FltObjects->FileObject != NULL &&
        DlpSectionMayWriteWithoutIrp(FltObjects->FileObject->WriteAccess,
            Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection,
            (BOOLEAN)(IoGetTopLevelIrp() != NULL)) &&
        NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
            (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        InterlockedExchange(&ctx->WritableMapped, 1);
        DlpInvalidateStream(ctx);
        FltReleaseContext((PFLT_CONTEXT)ctx); ctx = NULL;
    }
    /* 5. PASSIVE + FileObject + skip agent/System (paging flag is irrelevant here). */
    if (DlpShouldSkip(Data, FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (DlpRemoteDenySection(Data, FltObjects)) {
        Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    /* 6. Only exfil-channel PIDs -- or a requestor in a flagged REMOTE (RDP)
     *    session (mapped-read half of the same gate). */
    reason = DlpReadReason(Data);
    if (DlpReadMode(reason) != DLP_EXFILREAD_ENABLED) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    pid = (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (reason != DLP_REASON_BLUETOOTH && !DlpExfilLookup(pid) && !DlpSessionIsRemote(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* 7. Cache-only decision for this actual stream and current content version.
     * No carrier-wide file-id allow can authorize a different ADS.
     * UNKNOWN falls back to ExfilReadFailBlock. */
    if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                                       (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        verdict = InterlockedCompareExchange((reason == DLP_REASON_BLUETOOTH ? &ctx->BluetoothVerdict : &ctx->ExfilVerdict), 0, 0);
        /* Same epoch rule as step B of DlpExfilClassifyAndCache: a verdict decided
         * under an older content epoch (a new index or ML policy since) is not an
         * answer. This path is cache-only, so it is treated as UNKNOWN — falling
         * through to the epoch-checked file-id caches and then the fail-safe — and
         * the buffered-read classifier re-scores and re-stamps it. */
        if (verdict != DLP_EXFIL_UNKNOWN &&
            (InterlockedCompareExchange(&ctx->VerdictVersion, 0, 0) != InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) ||
             InterlockedCompareExchange(&ctx->WritesInFlight, 0, 0) != 0 ||
             InterlockedCompareExchange((reason == DLP_REASON_BLUETOOTH ? &ctx->BluetoothEpoch : &ctx->Epoch), 0, 0) !=
                InterlockedCompareExchange(&gDlpData.Epoch, 0, 0))) {
            verdict = DLP_EXFIL_UNKNOWN;
        }
        if (InterlockedCompareExchange(&ctx->OsFileVersion, 0, 0) ==
                InterlockedCompareExchange(&ctx->ContentVersion, 0, 0) + 1)
            osClass = InterlockedCompareExchange(&ctx->OsFileClass, 0, 0);
        /* The agent last answered "still inspecting" for these exact bytes under
         * the current connection (the epoch is bumped on every reconnect). */
        if (InterlockedCompareExchange(&gDlpData.ServicePid, 0, 0) != 0) {
            KIRQL pendingIrql;
            KeAcquireSpinLock(&ctx->InspectionLock, &pendingIrql);
            pendingNow = DlpInspectionMatches(&ctx->Inspection,
                    InterlockedCompareExchange(&ctx->ContentVersion, 0, 0),
                    InterlockedCompareExchange(&gDlpData.Epoch, 0, 0)) &&
                ctx->Inspection.Pending != 0;
            KeReleaseSpinLock(&ctx->InspectionLock, pendingIrql);
        }
        FltReleaseContext((PFLT_CONTEXT)ctx);
    }
    /* Windows-file safety (read_policy.h), from the classifier's stamp only: a
     * TrustedInstaller-owned file is never denied; a lenient read (OS file or
     * Windows service) is denied only on a known-sensitive verdict, or, for a
     * service on a non-OS file, while the agent is still inspecting it. */
    if (osClass == DLP_OS_FILE_WINDOWS) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (verdict == DLP_EXFIL_UNKNOWN && reason == DLP_REASON_READ && gDlpData.ExfilReadFailBlock &&
        (osClass == DLP_OS_FILE_LENIENT || (!pendingNow && DlpRequestorIsWindowsService(Data)))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    /* Deny a KNOWN-sensitive mapping; and, when fail-secure is configured, also
     * deny an UNKNOWN one (an exfil tool mapping an in-scope file we have not yet
     * cleared -- e.g. it maps without ever issuing a buffered read the classifier
     * could score). Our OWN re-entrant classification read was already waved
     * through at step 2 (DlpClassifyActive), so an UNKNOWN reaching here is the
     * exfil process's real mapping -- failing it secure is correct, and
     * MmCreateSection then aborts the mmap/copy. */
    if (verdict == DLP_EXFIL_DENY ||
        (verdict == DLP_EXFIL_UNKNOWN && (reason == DLP_REASON_BLUETOOTH || gDlpData.ExfilReadFailBlock))) {
        /* This FSFilter callback permits an insufficient-resources failure for
         * section creation. Use that supported status rather than an ordinary
         * IRP access-denied status. No section is created on denial. */
        Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


/* ========================================================================= *
 *  Read-deny -- known-sensitive file-id cache (CONTENT epoch)               *
 *                                                                           *
 *  Same ring pattern as the BadHash table, stamped with the CONTENT-policy   *
 *  gDlpData.Epoch: an agent reconnect's epoch bump invalidates cached        *
 *  sensitivity, which is correct for a content verdict. VolumeId 0 is the    *
 *  documented "unknown volume" fallback (v1). PASSIVE.                       *
 * ------------------------------------------------------------------------- */

BOOLEAN
DlpSensFileLookup(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    LONG epoch;
    ULONG i;

    if (FileId == 0) {
        return FALSE;                      /* unknown file id -> never cached */
    }

    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);

    KeAcquireSpinLock(&gDlpData.SensFileLock, &oldIrql);
    for (i = 0; i < DLP_SENSFILE_MAX; i++) {
        if (gDlpData.SensFile[i].Valid &&
            gDlpData.SensFile[i].Epoch == epoch &&
            gDlpData.SensFile[i].FileId == FileId &&
            gDlpData.SensFile[i].VolumeId == VolumeId) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gDlpData.SensFileLock, oldIrql);
    return found;
}

VOID
DlpSensFileInsert(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    LONG epoch;
    LONG slot;
    ULONG i;

    if (FileId == 0) {
        return;                            /* never cache a zero file id */
    }

    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);

    KeAcquireSpinLock(&gDlpData.SensFileLock, &oldIrql);

    /* Dedup within the current content epoch. */
    for (i = 0; i < DLP_SENSFILE_MAX; i++) {
        if (gDlpData.SensFile[i].Valid &&
            gDlpData.SensFile[i].Epoch == epoch &&
            gDlpData.SensFile[i].FileId == FileId &&
            gDlpData.SensFile[i].VolumeId == VolumeId) {
            KeReleaseSpinLock(&gDlpData.SensFileLock, oldIrql);
            return;
        }
    }

    slot = gDlpData.SensFileNext;
    if (slot < 0 || slot >= DLP_SENSFILE_MAX) {
        slot = 0;
    }
    gDlpData.SensFile[slot].FileId = FileId;
    gDlpData.SensFile[slot].VolumeId = VolumeId;
    gDlpData.SensFile[slot].Epoch = epoch;
    gDlpData.SensFile[slot].Valid = TRUE;
    gDlpData.SensFileNext = (slot + 1) % DLP_SENSFILE_MAX;

    KeReleaseSpinLock(&gDlpData.SensFileLock, oldIrql);
}


/* ------------------------------------------------------------------------- *
 *  Known-clean file-id cache (read-deny) -- exact mirror of SensFile, its    *
 *  own lock/ring, same content Epoch stamp. Bounds the classify up-call load *
 *  so an exfil PID re-opening innocent files does not re-read + re-up-call.  *
 * ------------------------------------------------------------------------- */
BOOLEAN
DlpCleanFileLookup(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;
    LONG epoch;
    ULONG i;

    if (FileId == 0) {
        return FALSE;
    }
    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);

    KeAcquireSpinLock(&gDlpData.CleanFileLock, &oldIrql);
    for (i = 0; i < DLP_CLEANFILE_MAX; i++) {
        if (gDlpData.CleanFile[i].Valid &&
            gDlpData.CleanFile[i].Epoch == epoch &&
            gDlpData.CleanFile[i].FileId == FileId &&
            gDlpData.CleanFile[i].VolumeId == VolumeId) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gDlpData.CleanFileLock, oldIrql);
    return found;
}

VOID
DlpCleanFileInsert(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    LONG epoch;
    LONG slot;
    ULONG i;

    if (FileId == 0) {
        return;
    }
    epoch = InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);

    KeAcquireSpinLock(&gDlpData.CleanFileLock, &oldIrql);
    for (i = 0; i < DLP_CLEANFILE_MAX; i++) {
        if (gDlpData.CleanFile[i].Valid &&
            gDlpData.CleanFile[i].Epoch == epoch &&
            gDlpData.CleanFile[i].FileId == FileId &&
            gDlpData.CleanFile[i].VolumeId == VolumeId) {
            KeReleaseSpinLock(&gDlpData.CleanFileLock, oldIrql);
            return;
        }
    }
    slot = gDlpData.CleanFileNext;
    if (slot < 0 || slot >= DLP_CLEANFILE_MAX) {
        slot = 0;
    }
    gDlpData.CleanFile[slot].FileId = FileId;
    gDlpData.CleanFile[slot].VolumeId = VolumeId;
    gDlpData.CleanFile[slot].Epoch = epoch;
    gDlpData.CleanFile[slot].Valid = TRUE;
    gDlpData.CleanFileNext = (slot + 1) % DLP_CLEANFILE_MAX;
    KeReleaseSpinLock(&gDlpData.CleanFileLock, oldIrql);
}


/* ------------------------------------------------------------------------- *
 *  Read-deny file-id cache eviction (content change, DlpPreWrite)           *
 *                                                                           *
 *  Drop ALL entries for a file id (any epoch) so an overwritten file is      *
 *  re-classified on the next read instead of served a stale verdict. Same    *
 *  spinlocks as the lookup/insert; PASSIVE-level callers.                    *
 * ------------------------------------------------------------------------- */
VOID
DlpSensFileRemove(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    ULONG i;

    if (FileId == 0) {
        return;
    }
    KeAcquireSpinLock(&gDlpData.SensFileLock, &oldIrql);
    for (i = 0; i < DLP_SENSFILE_MAX; i++) {
        if (gDlpData.SensFile[i].Valid &&
            gDlpData.SensFile[i].FileId == FileId &&
            gDlpData.SensFile[i].VolumeId == VolumeId) {
            gDlpData.SensFile[i].Valid = FALSE;
        }
    }
    KeReleaseSpinLock(&gDlpData.SensFileLock, oldIrql);
}

VOID
DlpCleanFileRemove(_In_ ULONGLONG FileId, _In_ ULONGLONG VolumeId)
{
    KIRQL oldIrql;
    ULONG i;

    if (FileId == 0) {
        return;
    }
    KeAcquireSpinLock(&gDlpData.CleanFileLock, &oldIrql);
    for (i = 0; i < DLP_CLEANFILE_MAX; i++) {
        if (gDlpData.CleanFile[i].Valid &&
            gDlpData.CleanFile[i].FileId == FileId &&
            gDlpData.CleanFile[i].VolumeId == VolumeId) {
            gDlpData.CleanFile[i].Valid = FALSE;
        }
    }
    KeReleaseSpinLock(&gDlpData.CleanFileLock, oldIrql);
}


/* ------------------------------------------------------------------------- *
 *  Read-deny AUDIT ring — record a cache-hit deny for the guard to drain    *
 * ------------------------------------------------------------------------- */
VOID
DlpDenyReport(_In_ ULONG Pid, _In_ ULONGLONG FileId, _In_ ULONG Reason)
{
    KIRQL oldIrql;
    LONG count;

    KeAcquireSpinLock(&gDlpData.DenyRingLock, &oldIrql);
    count = gDlpData.DenyRingCount;
    if (count >= 0 && count < DLP_DENYRING_MAX) {
        gDlpData.DenyRing[count].Pid = Pid;
        gDlpData.DenyRing[count].Reason = Reason;
        gDlpData.DenyRing[count].FileId = FileId;
        gDlpData.DenyRingCount = count + 1;
    } else {
        gDlpData.DenyRingDropped++;             /* full — surfaced via the drain    */
    }
    KeReleaseSpinLock(&gDlpData.DenyRingLock, oldIrql);
}


/* ------------------------------------------------------------------------- *
 *  Per-thread classification re-entrancy guard                              *
 *                                                                           *
 *  The classifier's cached FltReadFile lazily creates the file's data       *
 *  section (CcInitializeCacheMap -> MmCreateSection), re-entering            *
 *  DlpPreAcquireForSection on the SAME thread. Without a guard that inner    *
 *  section would be gated (and, under fail-block, DENIED) -- sabotaging our  *
 *  own read. We record the classifying thread ids in a small spinlocked set  *
 *  and let the section-sync pre-op wave through anything issued by a thread  *
 *  currently inside DlpExfilClassifyAndCache. Sized well above the CPU count *
 *  (concurrent classifiers are bounded by cores doing read/create work).    *
 * ------------------------------------------------------------------------- */
#define DLP_CLASSIFY_SLOTS  64
static KSPIN_LOCK gClassifyLock;
static HANDLE     gClassifyThreads[DLP_CLASSIFY_SLOTS];   /* NULL = empty slot */

static VOID
DlpClassifyGuardInit(VOID)
{
    KeInitializeSpinLock(&gClassifyLock);
    RtlZeroMemory(gClassifyThreads, sizeof(gClassifyThreads));
}

/* Mark the current thread as classifying. Returns TRUE if it was recorded (so
 * the caller must pair a DlpClassifyExit); FALSE only if the set is full, in
 * which case the caller proceeds WITHOUT re-entrancy protection (rare; the inner
 * section then falls to the cache-only fail-safe -- never a crash). */
static BOOLEAN
DlpClassifyEnter(VOID)
{
    HANDLE tid = PsGetCurrentThreadId();
    KIRQL oldIrql;
    ULONG i, slot = DLP_CLASSIFY_SLOTS;
    BOOLEAN ok = FALSE;

    KeAcquireSpinLock(&gClassifyLock, &oldIrql);
    for (i = 0; i < DLP_CLASSIFY_SLOTS; i++) {
        if (gClassifyThreads[i] == tid) {          /* already recorded (defensive) */
            KeReleaseSpinLock(&gClassifyLock, oldIrql);
            return FALSE;
        }
        if (gClassifyThreads[i] == NULL && slot == DLP_CLASSIFY_SLOTS) {
            slot = i;
        }
    }
    if (slot < DLP_CLASSIFY_SLOTS) {
        gClassifyThreads[slot] = tid;
        ok = TRUE;
    }
    KeReleaseSpinLock(&gClassifyLock, oldIrql);
    return ok;
}

static VOID
DlpClassifyExit(VOID)
{
    HANDLE tid = PsGetCurrentThreadId();
    KIRQL oldIrql;
    ULONG i;

    KeAcquireSpinLock(&gClassifyLock, &oldIrql);
    for (i = 0; i < DLP_CLASSIFY_SLOTS; i++) {
        if (gClassifyThreads[i] == tid) {
            gClassifyThreads[i] = NULL;
            break;
        }
    }
    KeReleaseSpinLock(&gClassifyLock, oldIrql);
}

static BOOLEAN
DlpClassifyActive(VOID)
{
    HANDLE tid = PsGetCurrentThreadId();
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN active = FALSE;

    KeAcquireSpinLock(&gClassifyLock, &oldIrql);
    for (i = 0; i < DLP_CLASSIFY_SLOTS; i++) {
        if (gClassifyThreads[i] == tid) {
            active = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gClassifyLock, oldIrql);
    return active;
}

/* ========================================================================= *
 *  Read-deny -- process-exit notify                                         *
 *                                                                           *
 *  Registered in DriverEntry (gated) with PsSetCreateProcessNotifyRoutineEx  *
 *  (needs /INTEGRITYCHECK, already on the link line). On process EXIT we      *
 *  drop the PID from the exfil set -- closing the PID-reuse window between    *
 *  agent pushes. PASSIVE_LEVEL. Unregistered in Unload.                      *
 * ------------------------------------------------------------------------- */
VOID
DlpCreateProcessNotify(_In_ PEPROCESS Process,
                       _In_ HANDLE ProcessId,
                       _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    /* CreateInfo == NULL => the process is EXITING. On create we do nothing. */
    if (CreateInfo == NULL) {
        /* Drop an exfil-channel PID on exit (defence in depth; the agent's
         * next full-replace would clear it anyway). */
        DlpExfilRemove((ULONG)(ULONG_PTR)ProcessId);
    }
}
