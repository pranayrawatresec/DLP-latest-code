/*++

comms.c  --  DLP minifilter communication port (SPEC 2.3).

Owns the \DlpFltPort filter port that the user-mode DLP service (dlp-agent
usb-guard) connects to. Provides:
  * DlpCreateCommunicationPort / DlpCloseCommunicationPort  (lifecycle)
  * ConnectNotify / DisconnectNotify  (record the service PID for self-skip)
  * DlpQueryVerdict  (kernel -> user request via FltSendMessage, with timeout)
  * DlpReadFailMode  (registry-driven fail behavior)

Security: the port is created with a default security descriptor granting
FLT_PORT_ALL_ACCESS to Administrators and SYSTEM only, and a maximum of ONE
connection (SPEC 2.3). The verdict request carries the file path, metadata, and
(v2) up to DLP_MAX_CONTENT bytes of file content read in-kernel so the service
can fingerprint without re-opening the file. Content is capped at 4 MiB and is
NEVER logged; it exists only in the in-flight message buffer.

--*/

#include "dlpflt.h"
#include "capture_process.h"

/* ------------------------------------------------------------------------- *
 *  Forward declarations                                                     *
 * ------------------------------------------------------------------------- */
static NTSTATUS FLTAPI DlpPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionPortCookie);

static VOID FLTAPI DlpPortDisconnect(_In_opt_ PVOID ConnectionCookie);

static VOID DlpReadDword(_In_ HANDLE Key, _In_ PCWSTR Name, _Inout_ PULONG Out);

static LONG DlpConfigExceptionFilter(_In_ ULONG Code);

/* Serialize policy persistence separately from the capture read-path lock.
 * Registry hive I/O must never run with CaptureLock held. DriverEntry calls
 * DlpCapturePolicyLoad before publishing any filter port or I/O callbacks. */
static EX_PUSH_LOCK DlpCapturePolicyUpdateLock;
/* Kept across scanner disconnection so an unchanged protocol can reconnect
 * without invalidating immutable mapped bytes. Protected by CaptureLock. */
static ULONG DlpLastInspectionProtocol;

static VOID DlpCaptureConfigCanonicalize(_Inout_ DLP_CAPTURE_CONFIG *Config);

static NTSTATUS FLTAPI DlpPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength);

static NTSTATUS DlpCaptureApplyConfig(_In_ const DLP_CAPTURE_CONFIG *Config)
{
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN changed, cleanup = FALSE;
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&DlpCapturePolicyUpdateLock);
    ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
    changed = RtlCompareMemory(&gDlpData.CaptureConfig, Config, sizeof(*Config)) != sizeof(*Config);
    if (gDlpData.CaptureMaintenance || (changed && Config->Mode != 0 && DlpCaptureImmutableLeasesPresent())) {
        status = STATUS_DEVICE_BUSY;
        ExReleasePushLockExclusive(&gDlpData.CaptureLock);
        goto finishUpdate;
    }
    if (!changed) { ExReleasePushLockExclusive(&gDlpData.CaptureLock); goto finishUpdate; }
    /* This barrier blocks new leases/proofs while registry I/O runs without
     * CaptureLock. Other classification publishers must observe it too. */
    InterlockedExchange(&gDlpData.CaptureMaintenance, 1);
    ExReleasePushLockExclusive(&gDlpData.CaptureLock);
    status = DlpCapturePolicyStore(Config);
    ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
    if (NT_SUCCESS(status)) {
        RtlCopyMemory(&gDlpData.CaptureConfig, Config, sizeof(*Config));
        InterlockedIncrement(&gDlpData.Epoch);
        InterlockedExchange(&gDlpData.CaptureScope, (LONG)Config->Scope);
        InterlockedExchange(&gDlpData.CaptureUnknownAction, (LONG)Config->UnknownAction);
        InterlockedExchange(&gDlpData.CaptureMode, (LONG)Config->Mode);
        DlpCaptureInvalidateProofs();
        cleanup = Config->Mode == 0;
    }
    if (!cleanup) InterlockedExchange(&gDlpData.CaptureMaintenance, 0);
    ExReleasePushLockExclusive(&gDlpData.CaptureLock);
finishUpdate:
    ExReleasePushLockExclusive(&DlpCapturePolicyUpdateLock);
    KeLeaveCriticalRegion();
    if (cleanup) {
        /* No IPC/config/policy lock may be held across guard-handle close or
         * rundown waits. Off has already been durably published. */
        status = DlpCaptureImmutableMaintenanceOff();
        if (NT_SUCCESS(status)) {
            DlpCaptureProcessMaintenanceOff();
            KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
            InterlockedExchange(&gDlpData.CaptureMaintenance, 0);
            ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        }
    }
    return status;
}

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, DlpCreateCommunicationPort)
#pragma alloc_text(PAGE, DlpCloseCommunicationPort)
#pragma alloc_text(PAGE, DlpPortConnect)
#pragma alloc_text(PAGE, DlpPortDisconnect)
#pragma alloc_text(PAGE, DlpReadFailMode)
#pragma alloc_text(PAGE, DlpReadDword)
#pragma alloc_text(PAGE, DlpReadExfilPolicy)
#pragma alloc_text(PAGE, DlpReadScanScope)
#pragma alloc_text(PAGE, DlpCapturePolicyLoad)
#pragma alloc_text(PAGE, DlpCapturePolicyStore)
#endif


/* ------------------------------------------------------------------------- *
 *  Port lifecycle                                                           *
 * ------------------------------------------------------------------------- */
NTSTATUS
DlpCreateCommunicationPort(_In_ PFLT_FILTER Filter)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;

    PAGED_CODE();

    /* Default SD: FLT_PORT_ALL_ACCESS to Administrators + SYSTEM only. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlInitUnicodeString(&portName, DLP_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, sd);

    status = FltCreateCommunicationPort(
        Filter,
        &gDlpData.ServerPort,
        &oa,
        NULL,                       /* server port cookie */
        DlpPortConnect,
        DlpPortDisconnect,
        DlpPortMessage,             /* user->kernel: DLP_CONFIG + DLP_EXFIL_UPDATE */
        6);                         /* scanner + exfil-push + deny-drain + remote
                                     * pull + 1 headroom. Each agent worker uses its
                                     * OWN connection so FilterSendMessage never shares
                                     * a handle with the scanner's FilterGetMessage;
                                     * with only 2 the deny-drain starved the pusher
                                     * (0x800704D6) and the driver lost the untrusted
                                     * PID set, so nothing got denied. */

    FltFreeSecurityDescriptor(sd);
    return status;
}

VOID
DlpCloseCommunicationPort(VOID)
{
    PAGED_CODE();

    if (gDlpData.ServerPort != NULL) {
        FltCloseCommunicationPort(gDlpData.ServerPort);
        gDlpData.ServerPort = NULL;
    }
    /* ClientPort is closed by FltMgr via DisconnectNotify; clear defensively. */
    gDlpData.ClientPort = NULL;
    InterlockedExchange(&gDlpData.BluetoothReady, 0);
    InterlockedExchange(&gDlpData.InspectionReady, 0);
    InterlockedExchange(&gDlpData.ServicePid, 0);
}


/* ------------------------------------------------------------------------- *
 *  Connect / disconnect                                                     *
 * ------------------------------------------------------------------------- */
/* Per-connection role cookies. The SCANNER connection (usb-guard's receive/reply
 * loop) owns ClientPort + ServicePid; a second PUSH connection -- opened with the
 * DLP_EXFIL_VERSION context so its FilterSendMessage(exfil-set) never shares a
 * handle with the scanner's FilterGetMessage -- must NOT touch ClientPort on
 * connect or disconnect. */
#define DLP_CONN_SCAN  ((PVOID)(ULONG_PTR)1)
#define DLP_CONN_PUSH  ((PVOID)(ULONG_PTR)2)

static NTSTATUS FLTAPI
DlpPortConnect(_In_ PFLT_PORT ClientPort,
               _In_opt_ PVOID ServerPortCookie,
               _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
               _In_ ULONG SizeOfContext,
               _Outptr_result_maybenull_ PVOID *ConnectionPortCookie)
{
    ULONG connCtx = 0;

    UNREFERENCED_PARAMETER(ServerPortCookie);

    PAGED_CODE();

    /* Read the connection context to detect the push-only connection. FltMgr
     * copies the caller's context into a NONPAGED-POOL kernel buffer before it
     * invokes this callback, so ConnectionContext is a KERNEL-mode pointer -- it
     * must be read directly. (The previous ProbeForRead was wrong: ProbeForRead
     * rejects any non-user address, so it ALWAYS faulted here, the SEH forced
     * connCtx=0, and the push connection was misclassified as the scanner -- which
     * clobbered ClientPort with the push port and made every up-call time out.)
     * Keep an SEH guard purely as a belt-and-braces against a malformed buffer. */
    if (ConnectionContext != NULL && SizeOfContext >= sizeof(ULONG)) {
        __try {
            connCtx = *(const volatile ULONG *)ConnectionContext;
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            connCtx = 0;
        }
    }

    if (connCtx == DLP_EXFIL_VERSION) {
        /* Push-only connection: exists solely to deliver DLP_EXFIL_UPDATE via
         * DlpPortMessage on its OWN handle. Do NOT become the ClientPort. */
        *ConnectionPortCookie = DLP_CONN_PUSH;
        return STATUS_SUCCESS;
    }

    /* Scanner connection. ConnectNotify runs in the connecting process's context,
     * so PsGetCurrentProcessId() is the service PID we self-skip on (SPEC 2.4). */
    InterlockedExchange(&gDlpData.BluetoothReady, 0);
    InterlockedExchange(&gDlpData.InspectionReady, 0);
    gDlpData.ClientPort = ClientPort;
    InterlockedExchange(&gDlpData.ServicePid,
                        (LONG)(ULONG_PTR)PsGetCurrentProcessId());

    /* Item 4 (H2): a fresh agent connection may carry fresh policy -- bump the
     * epoch so any known-bad hash / cached verdict from a previous session is
     * treated as a miss. Item 3 (H5): a new agent is healthy by definition, so
     * reset the circuit breaker. */
    KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
    if (!DlpCaptureImmutableLeasesPresent() && !gDlpData.CaptureMaintenance)
        InterlockedIncrement(&gDlpData.Epoch);
    ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
    DlpBreakerReset(&gDlpData.ConsecutiveTimeouts, &gDlpData.BreakerRetryAt);

    *ConnectionPortCookie = DLP_CONN_SCAN;
    return STATUS_SUCCESS;
}

static VOID FLTAPI
DlpPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    PAGED_CODE();

    /* The push-only connection closing must NOT tear down the scanner's client
     * state. Only the scanner connection clears ClientPort/ServicePid. */
    if (ConnectionCookie == DLP_CONN_PUSH) {
        return;
    }

    /* Clear client state; new scans will now honor FailMode until a client
     * reconnects. FltMgr closes the client port after this returns. */
    if (gDlpData.ClientPort != NULL) {
        FltCloseClientPort(gDlpData.Filter, &gDlpData.ClientPort);
        gDlpData.ClientPort = NULL;
    }
    InterlockedExchange(&gDlpData.BluetoothReady, 0);
    InterlockedExchange(&gDlpData.InspectionReady, 0);
    InterlockedExchange(&gDlpData.ServicePid, 0);
}

/* SEH filter for the DLP_CONFIG copy: handle ONLY the faults a bad user buffer
 * can raise (access violation / misalignment from ProbeForRead or the copy) and
 * let any other exception propagate -- masking everything would hide unrelated
 * bugs (analyzer C6320). */
static LONG
DlpConfigExceptionFilter(_In_ ULONG Code)
{
    if (Code == STATUS_ACCESS_VIOLATION ||
        Code == STATUS_DATATYPE_MISALIGNMENT) {
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Message-notify callback (user -> kernel). Verdicts flow the other way
 * (kernel -> user, FltSendMessage); the ONE user-initiated message we accept is
 * a DLP_CONFIG that sets the scan scope (watch prefixes + fixed/network flags).
 * Anything else is rejected: the verdict protocol stays kernel->user only.
 *
 * Runs at PASSIVE_LEVEL in the caller's (service's) thread context, so the
 * InputBuffer is user memory -- probe it and copy under SEH. The ERESOURCE
 * stays at PASSIVE_LEVEL, so the user copy (which may fault) is legal while it
 * is held; the lock is released on both the normal and exception paths. */
/* Remote-policy mutation is owned by the live scanner's service process, not
 * merely by any administrator who can open the legacy port. Service SID type
 * must be UNRESTRICTED on DLPAgent; absence safely refuses this new feature. */
BOOLEAN DlpCaptureServiceTokenProcess(_In_ PEPROCESS Process)
{
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    PTOKEN_GROUPS groups = NULL;
    UCHAR sidBuffer[SECURITY_MAX_SID_SIZE];
    PSID serviceSid = (PSID)sidBuffer;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    static const ULONG sub[] = {80, 392729379u, 3125887638u, 573060794u, 338941240u, 2807309953u};
    ULONG i;
    BOOLEAN authorized = FALSE;
    token = PsReferencePrimaryToken(Process);
    if (token == NULL) return FALSE;
    if (!NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID *)&user)) || user == NULL ||
        !RtlEqualSid(user->User.Sid, SeExports->SeLocalSystemSid)) goto done;
    if (!NT_SUCCESS(SeQueryInformationToken(token, TokenGroups, (PVOID *)&groups)) || groups == NULL) goto done;
    if (!NT_SUCCESS(RtlInitializeSid(serviceSid, &authority, RTL_NUMBER_OF(sub)))) goto done;
    for (i = 0; i < RTL_NUMBER_OF(sub); ++i) *RtlSubAuthoritySid(serviceSid, i) = sub[i];
    for (i = 0; i < groups->GroupCount; ++i) {
        /* TOKEN_GROUPS attributes: SE_GROUP_ENABLED / USE_FOR_DENY_ONLY. */
        if (DlpRemoteGroupGrants(groups->Groups[i].Attributes) &&
            RtlEqualSid(groups->Groups[i].Sid, serviceSid)) { authorized = TRUE; break; }
    }
done:
    if (groups != NULL) ExFreePool(groups);
    if (user != NULL) ExFreePool(user);
    PsDereferencePrimaryToken(token);
    return authorized;
}
static BOOLEAN DlpRemoteControllerAuthorized(VOID)
{
    return (LONG)(ULONG_PTR)PsGetCurrentProcessId() == InterlockedCompareExchange(&gDlpData.ServicePid, 0, 0) &&
        DlpCaptureServiceTokenProcess(PsGetCurrentProcess());
}

static NTSTATUS FLTAPI
DlpPortMessage(_In_opt_ PVOID PortCookie,
               _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
               _In_ ULONG InputBufferLength,
               _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
               _In_ ULONG OutputBufferLength,
               _Out_ PULONG ReturnOutputBufferLength)
{
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    ULONG version = 0;

    *ReturnOutputBufferLength = 0;

    /* Two user->kernel messages share this port: DLP_CONFIG (scan scope) and
     * DLP_EXFIL_UPDATE (exfil-PID set). They are discriminated by the first ULONG:
     * DLP_CONFIG_VERSION (1) vs the DLP_EXFIL_VERSION magic. Read it first (SEH). */
    if (InputBuffer == NULL || InputBufferLength < sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        ProbeForRead(InputBuffer, sizeof(ULONG), __alignof(ULONG));
        version = *(volatile ULONG *)InputBuffer;
    } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
        return STATUS_INVALID_USER_BUFFER;
    }

    if (version == DLP_CAPTURE_PROOF_MAGIC) {
        DLP_CAPTURE_PROOF_REQUEST request;
        DLP_CAPTURE_PROOF_ACK ack;
        if ((PortCookie != DLP_CONN_SCAN && PortCookie != DLP_CONN_PUSH) || InputBufferLength != sizeof(request) ||
            OutputBuffer == NULL || OutputBufferLength < sizeof(ack) || !DlpRemoteControllerAuthorized()) return STATUS_ACCESS_DENIED;
        __try {
            ProbeForRead(InputBuffer, sizeof(request), __alignof(ULONGLONG));
            RtlCopyMemory(&request, InputBuffer, sizeof(request));
            ProbeForWrite(OutputBuffer, sizeof(ack), __alignof(ULONGLONG));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) { return STATUS_INVALID_USER_BUFFER; }
        KeEnterCriticalRegion();
        ExAcquirePushLockShared(&gDlpData.CaptureLock);
        status = DlpCaptureProofControl(&request, &ack);
        ExReleasePushLockShared(&gDlpData.CaptureLock);
        KeLeaveCriticalRegion();
        if (!NT_SUCCESS(status)) return status;
        __try { RtlCopyMemory(OutputBuffer, &ack, sizeof(ack)); *ReturnOutputBufferLength = sizeof(ack); }
        __except (DlpConfigExceptionFilter(GetExceptionCode())) { return STATUS_INVALID_USER_BUFFER; }
        return STATUS_SUCCESS;
    }
    if (version == DLP_CAPTURE_PROCESS_MAGIC) {
        DLP_CAPTURE_PROCESS_REQUEST request;
        DLP_CAPTURE_PROCESS_ACK ack;
        if (InputBufferLength == sizeof(DLP_CAPTURE_PROCESS_REQUEST_V2)) {
            DLP_CAPTURE_PROCESS_REQUEST_V2 requestV2;
            DLP_CAPTURE_PROCESS_REPLY_V2 *reply;
            ULONG outputBytes;
            if ((PortCookie != DLP_CONN_SCAN && PortCookie != DLP_CONN_PUSH) || OutputBuffer == NULL ||
                OutputBufferLength < sizeof(DLP_CAPTURE_PROCESS_ACK_V2) || !DlpRemoteControllerAuthorized()) return STATUS_ACCESS_DENIED;
            __try {
                ProbeForRead(InputBuffer, sizeof(requestV2), __alignof(ULONGLONG));
                RtlCopyMemory(&requestV2, InputBuffer, sizeof(requestV2));
            } __except (DlpConfigExceptionFilter(GetExceptionCode())) { return STATUS_INVALID_USER_BUFFER; }
            outputBytes = sizeof(DLP_CAPTURE_PROCESS_ACK_V2);
            if (requestV2.Operation == DLP_CAPTURE_V2_ENUMERATE) {
                if (requestV2.Count > DLP_CAPTURE_PROCESS_PAGE) return STATUS_INVALID_PARAMETER;
                outputBytes += requestV2.Count * sizeof(DLP_CAPTURE_PROCESS_MEMBER_V2);
            } else if (requestV2.Operation == DLP_CAPTURE_V2_PERMIT_QUERY) outputBytes += sizeof(DLP_CAPTURE_PROCESS_MEMBER_V2);
            if (OutputBufferLength < outputBytes) return STATUS_BUFFER_TOO_SMALL;
            __try { ProbeForWrite(OutputBuffer, outputBytes, __alignof(ULONGLONG)); }
            __except (DlpConfigExceptionFilter(GetExceptionCode())) { return STATUS_INVALID_USER_BUFFER; }
#pragma warning(suppress: 4996) /* Windows 10 base allocation contract, matching existing port messages. */
            reply = (DLP_CAPTURE_PROCESS_REPLY_V2 *)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*reply), '2PaC');
            if (reply == NULL) return STATUS_INSUFFICIENT_RESOURCES;
            status = DlpCaptureProcessControlV2(&requestV2, reply);
            if (NT_SUCCESS(status)) {
                outputBytes = sizeof(reply->Ack) + reply->Ack.Returned * sizeof(reply->Members[0]);
                __try { RtlCopyMemory(OutputBuffer, reply, outputBytes); *ReturnOutputBufferLength = outputBytes; }
                __except (DlpConfigExceptionFilter(GetExceptionCode())) { status = STATUS_INVALID_USER_BUFFER; }
            }
            ExFreePoolWithTag(reply, '2PaC');
            return status;
        }
        /* The service uses a PUSH connection to avoid racing FilterGetMessage
         * on its scanner handle. Cookie alone grants nothing: authenticate
         * SYSTEM + service SID + the live scanner PID for every operation. */
        if ((PortCookie != DLP_CONN_SCAN && PortCookie != DLP_CONN_PUSH) || InputBufferLength != sizeof(request) ||
            OutputBuffer == NULL || OutputBufferLength < sizeof(ack) ||
            !DlpRemoteControllerAuthorized()) return STATUS_ACCESS_DENIED;
        __try {
            ProbeForRead(InputBuffer, sizeof(request), __alignof(ULONGLONG));
            RtlCopyMemory(&request, InputBuffer, sizeof(request));
            /* Reject an invalid output before mutating the gate. A later
             * caller unmapping still cannot cause an implicit rollback/Open. */
            ProbeForWrite(OutputBuffer, sizeof(ack), __alignof(ULONGLONG));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        status = DlpCaptureProcessControl(&request, &ack);
        if (!NT_SUCCESS(status)) return status;
        __try {
            RtlCopyMemory(OutputBuffer, &ack, sizeof(ack));
            *ReturnOutputBufferLength = sizeof(ack);
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        return STATUS_SUCCESS;
    }
    if (version == DLP_CAPTURE_CONFIG_VERSION) {
        DLP_CAPTURE_CONFIG *config;
        DLP_CAPTURE_ACK ack;
        if(InputBufferLength==8 && OutputBuffer!=NULL && OutputBufferLength>=sizeof(ack)){
            ULONG protocol;
            __try {ProbeForRead(InputBuffer,8,__alignof(ULONG));protocol=((ULONG*)InputBuffer)[1];}
            __except(DlpConfigExceptionFilter(GetExceptionCode())){return STATUS_INVALID_USER_BUFFER;}
            if(protocol!=DLP_CAPTURE_PROTOCOL)return STATUS_REVISION_MISMATCH;
            KeEnterCriticalRegion();ExAcquirePushLockShared(&gDlpData.CaptureLock);
            /* Every field is assigned: this ack is copied to user mode, so an
             * unset member would disclose stack contents. */
            ack.Version=DLP_CAPTURE_CONFIG_VERSION;ack.Protocol=DLP_CAPTURE_PROTOCOL;
            ack.Mode=gDlpData.ClientPort!=NULL?gDlpData.CaptureConfig.Mode:0xffffffffu;ack.RootCount=gDlpData.CaptureConfig.RootCount;
            ack.Scope=gDlpData.CaptureConfig.Scope;ack.UnknownAction=gDlpData.CaptureConfig.UnknownAction;
            ExReleasePushLockShared(&gDlpData.CaptureLock);KeLeaveCriticalRegion();
            __try {ProbeForWrite(OutputBuffer,sizeof(ack),__alignof(ULONG));RtlCopyMemory(OutputBuffer,&ack,sizeof(ack));*ReturnOutputBufferLength=sizeof(ack);}
            __except(DlpConfigExceptionFilter(GetExceptionCode())){return STATUS_INVALID_USER_BUFFER;}
            return STATUS_SUCCESS;
        }
        if(PortCookie!=DLP_CONN_SCAN || InputBufferLength!=sizeof(DLP_CAPTURE_CONFIG) ||
            OutputBuffer==NULL || OutputBufferLength<sizeof(ack) || !DlpRemoteControllerAuthorized()) return STATUS_ACCESS_DENIED;
#pragma warning(suppress:4996)
        config=ExAllocatePoolWithTag(NonPagedPoolNx,sizeof(*config),DLP_GENERAL_TAG);
        if(config==NULL)return STATUS_INSUFFICIENT_RESOURCES;
        __try {ProbeForRead(InputBuffer,sizeof(*config),__alignof(ULONG));RtlCopyMemory(config,InputBuffer,sizeof(*config));}
        __except(DlpConfigExceptionFilter(GetExceptionCode())){ExFreePoolWithTag(config,DLP_GENERAL_TAG);return STATUS_INVALID_USER_BUFFER;}
        if(!DlpCaptureConfigValid(config)){ExFreePoolWithTag(config,DLP_GENERAL_TAG);return STATUS_INVALID_PARAMETER;}
        DlpCaptureConfigCanonicalize(config);
        status = DlpCaptureApplyConfig(config);
        if (!NT_SUCCESS(status)) { ExFreePoolWithTag(config, DLP_GENERAL_TAG); return status; }
        ack.Version=config->Version;ack.Protocol=config->Protocol;ack.Mode=config->Mode;ack.RootCount=config->RootCount;ack.Scope=config->Scope;ack.UnknownAction=config->UnknownAction;
        ExFreePoolWithTag(config,DLP_GENERAL_TAG);
        __try {ProbeForWrite(OutputBuffer,sizeof(ack),__alignof(ULONG));RtlCopyMemory(OutputBuffer,&ack,sizeof(ack));*ReturnOutputBufferLength=sizeof(ack);}
        __except(DlpConfigExceptionFilter(GetExceptionCode())){return STATUS_INVALID_USER_BUFFER;}
        return STATUS_SUCCESS;
    }
    if (version == DLP_REMOTE_VERSION) {
        DLP_REMOTE_UPDATE *update;
        DLP_REMOTE_ACK ack;
        ULONG wireProtocol, ackBytes;
        if ((InputBufferLength != sizeof(DLP_REMOTE_UPDATE) && InputBufferLength != sizeof(DLP_REMOTE_UPDATE_V1) &&
             InputBufferLength != sizeof(DLP_REMOTE_UPDATE_V2)) ||
            OutputBuffer == NULL || OutputBufferLength < DLP_REMOTE_ACK_V1_BYTES) return STATUS_INVALID_PARAMETER;
#pragma warning(suppress: 4996) /* same Win10-base allocation contract as legacy messages */
        update = (DLP_REMOTE_UPDATE *)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*update), DLP_EXFIL_TAG);
        if (update == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        __try {
            ProbeForRead(InputBuffer, InputBufferLength, __alignof(ULONGLONG));
            RtlZeroMemory(update, sizeof(*update));
            RtlCopyMemory(update, InputBuffer, InputBufferLength);
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(update, DLP_EXFIL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        wireProtocol = update->Protocol;
        ackBytes = wireProtocol == DLP_REMOTE_PROTOCOL_V1 ? DLP_REMOTE_ACK_V1_BYTES :
            (wireProtocol == DLP_REMOTE_PROTOCOL_V2 ? DLP_REMOTE_ACK_V2_BYTES : sizeof(ack));
        if (OutputBufferLength < ackBytes) {
            ExFreePoolWithTag(update, DLP_EXFIL_TAG);
            return STATUS_BUFFER_TOO_SMALL;
        }
        __try {
            ProbeForWrite(OutputBuffer, ackBytes, __alignof(ULONGLONG));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(update, DLP_EXFIL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        if (!DlpRemoteNormalize(update, InputBufferLength)) status = STATUS_REVISION_MISMATCH;
        else if (update->Operation == DLP_REMOTE_QUERY) {
            if (update->Mode != 0 || update->Generation != 0 || update->SessionCount != 0 || update->RootCount != 0 ||
                update->Scope != 0 || update->UnknownAction != 0 || update->ProcessCount != 0 || update->Reserved != 0)
                status = STATUS_INVALID_PARAMETER;
        } else if (update->Operation == DLP_REMOTE_REPLACE) {
            status = DlpRemoteControllerAuthorized() ? DlpRemoteControlReplace(update, wireProtocol) : STATUS_ACCESS_DENIED;
        } else status = STATUS_INVALID_PARAMETER;
        ExFreePoolWithTag(update, DLP_EXFIL_TAG);
        if (!NT_SUCCESS(status)) return status;
        DlpRemoteControlQuery(&ack);
        /* A v1 client cannot describe active all-files or audit-unknown. Off
         * truthfully means no controls for either protocol. */
        if (wireProtocol == DLP_REMOTE_PROTOCOL_V1 && !DlpRemoteV1Representable(ack.Mode, ack.Scope, ack.UnknownAction))
            return STATUS_REVISION_MISMATCH;
        if (!DlpRemoteLegacyProcessesRepresentable(wireProtocol, ack.ProcessCount)) return STATUS_REVISION_MISMATCH;
        ack.Protocol = wireProtocol;
        __try {
            ProbeForWrite(OutputBuffer, ackBytes, __alignof(ULONGLONG));
            RtlCopyMemory(OutputBuffer, &ack, ackBytes);
            *ReturnOutputBufferLength = ackBytes;
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) { return STATUS_INVALID_USER_BUFFER; }
        return STATUS_SUCCESS;
    }
    if (version == DLP_INSPECTION_VERSION) {
        DLP_INSPECTION_PROTOCOL protocol;
        if (PortCookie != DLP_CONN_SCAN || InputBufferLength != sizeof(protocol)) return STATUS_INVALID_PARAMETER;
        __try {
            ProbeForRead(InputBuffer, sizeof(protocol), __alignof(ULONG));
            RtlCopyMemory(&protocol, InputBuffer, sizeof(protocol));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        if (protocol.Version != DLP_INSPECTION_VERSION) return STATUS_INVALID_PARAMETER;
        if (protocol.Protocol != 1 && protocol.Protocol != 2) return STATUS_REVISION_MISMATCH;
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
        if (gDlpData.CaptureMaintenance ||
            (DlpCaptureImmutableLeasesPresent() && DlpLastInspectionProtocol != protocol.Protocol)) status = STATUS_DEVICE_BUSY;
        else {
            if (!DlpCaptureImmutableLeasesPresent()) {
                InterlockedIncrement64(&gDlpData.InspectionGeneration);
                InterlockedIncrement(&gDlpData.Epoch);
            }
            DlpLastInspectionProtocol = protocol.Protocol;
            InterlockedExchange(&gDlpData.InspectionBusy, 0);
            InterlockedExchange(&gDlpData.InspectionPolicyBusy, 0);
            InterlockedExchange(&gDlpData.InspectionReady, (LONG)protocol.Protocol);
        }
        ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        return status;
    }
    if (version == DLP_READ_CHANGE_VERSION) {
        DLP_READ_CHANGE change;
        if (PortCookie != DLP_CONN_SCAN || InputBufferLength != sizeof(change) ||
            InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0) != 2) return STATUS_INVALID_PARAMETER;
        __try {
            ProbeForRead(InputBuffer, sizeof(change), __alignof(ULONG));
            RtlCopyMemory(&change, InputBuffer, sizeof(change));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        if (change.Version != DLP_READ_CHANGE_VERSION ||
            (change.Phase != 1 && change.Phase != 2) || change.Policy > 1 || change.Reserved != 0) return STATUS_INVALID_PARAMETER;
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
        if (gDlpData.CaptureMaintenance || (change.Phase == 1 && change.Policy != 0 && DlpCaptureImmutableLeasesPresent())) {
            status = STATUS_DEVICE_BUSY;
        } else if (change.Phase == 1) {
            InterlockedIncrement(&gDlpData.InspectionBusy);
            InterlockedIncrement64(&gDlpData.InspectionGeneration);
            if (change.Policy) {
                InterlockedIncrement(&gDlpData.InspectionPolicyBusy);
                InterlockedIncrement(&gDlpData.Epoch);
            }
        } else {
            if (InterlockedCompareExchange(&gDlpData.InspectionBusy, 0, 0) <= 0 ||
                (change.Policy && InterlockedCompareExchange(&gDlpData.InspectionPolicyBusy, 0, 0) <= 0)) status = STATUS_INVALID_PARAMETER;
            else {
                InterlockedIncrement64(&gDlpData.InspectionGeneration);
                if (change.Policy) {
                    InterlockedIncrement(&gDlpData.Epoch);
                    InterlockedDecrement(&gDlpData.InspectionPolicyBusy);
                }
                InterlockedDecrement(&gDlpData.InspectionBusy);
            }
        }
        ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        return status;
    }
    /* Bluetooth policy is negotiated ONLY by the scanner. Persisted mode stays
     * effective across disconnection; an incompatible scanner cannot allow data. */
    if (version == DLP_BLUETOOTH_VERSION) {
        DLP_BLUETOOTH_POLICY policy;
        if (PortCookie != DLP_CONN_SCAN || InputBufferLength != sizeof(policy)) {
            return STATUS_INVALID_PARAMETER;
        }
        __try {
            ProbeForRead(InputBuffer, sizeof(policy), __alignof(ULONG));
            RtlCopyMemory(&policy, InputBuffer, sizeof(policy));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        if (policy.Protocol != DLP_BLUETOOTH_PROTOCOL || policy.Mode > 2) {
            return STATUS_REVISION_MISMATCH;
        }
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
        if (gDlpData.CaptureMaintenance ||
            ((ULONG)gDlpData.BluetoothMode != policy.Mode && DlpCaptureImmutableLeasesPresent())) status = STATUS_DEVICE_BUSY;
        else {
            if (InterlockedExchange(&gDlpData.BluetoothMode, (LONG)policy.Mode) != (LONG)policy.Mode)
                InterlockedIncrement(&gDlpData.Epoch);
            InterlockedExchange(&gDlpData.BluetoothReady, 1);
        }
        ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        return status;
    }

    /* Read-deny mode + fail behaviour, sent by the scanner on every connect and
     * reconnect. Replaces the registry values read at DriverEntry, so a console
     * change needs no reboot. A change bumps the content epoch: verdicts cached
     * under the old fail behaviour (UNKNOWN -> deny/allow) are re-decided. */
    if (version == DLP_READ_POLICY_VERSION) {
        DLP_READ_POLICY policy;
        if (PortCookie != DLP_CONN_SCAN || InputBufferLength != sizeof(policy)) {
            return STATUS_INVALID_PARAMETER;
        }
        __try {
            ProbeForRead(InputBuffer, sizeof(policy), __alignof(ULONG));
            RtlCopyMemory(&policy, InputBuffer, sizeof(policy));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            return STATUS_INVALID_USER_BUFFER;
        }
        if (!DlpReadPolicyValid(&policy)) {
            return STATUS_REVISION_MISMATCH;
        }
        /* Serialise with the other policy publishers (Epoch, CaptureLock rule). */
        KeEnterCriticalRegion(); ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
        {
            LONG oldMode = InterlockedExchange((volatile LONG *)&gDlpData.ExfilReadBlockEnabled, (LONG)policy.Mode);
            LONG oldFail = InterlockedExchange((volatile LONG *)&gDlpData.ExfilReadFailBlock, (LONG)policy.FailBlock);
            if (oldMode != (LONG)policy.Mode || oldFail != (LONG)policy.FailBlock) {
                InterlockedIncrement(&gDlpData.Epoch);
            }
        }
        ExReleasePushLockExclusive(&gDlpData.CaptureLock); KeLeaveCriticalRegion();
        return STATUS_SUCCESS;
    }

    /* ---- DLP_DRAIN_VERSION (read-deny audit drain: kernel -> user reply) --- *
     * The guard pulls buffered cache-hit deny events. Snapshot + clear the ring
     * under its spinlock into a NonPaged copy (no user memory touched at raised
     * IRQL), then copy to the user output buffer at PASSIVE under SEH. */
    if (version == DLP_DRAIN_VERSION) {
        KIRQL oldIrql;
        LONG count, i;
        ULONG needed;
        PDLP_DENY_DRAIN_REPLY snap;

        if (OutputBuffer == NULL || OutputBufferLength < sizeof(DLP_DENY_DRAIN_REPLY)) {
            return STATUS_BUFFER_TOO_SMALL;   /* don't drain if the guard can't hold it */
        }
#pragma warning(suppress: 4996)
        snap = (PDLP_DENY_DRAIN_REPLY)ExAllocatePoolWithTag(
            NonPagedPoolNx, sizeof(DLP_DENY_DRAIN_REPLY), DLP_GENERAL_TAG);
        if (snap == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        KeAcquireSpinLock(&gDlpData.DenyRingLock, &oldIrql);
        count = gDlpData.DenyRingCount;
        if (count < 0) {
            count = 0;
        }
        if (count > DLP_DENYRING_MAX) {
            count = DLP_DENYRING_MAX;
        }
        snap->Count = (ULONG)count;
        snap->Dropped = (ULONG)gDlpData.DenyRingDropped;
        for (i = 0; i < count; i++) {
            snap->Events[i] = gDlpData.DenyRing[i];
        }
        gDlpData.DenyRingCount = 0;
        gDlpData.DenyRingDropped = 0;
        KeReleaseSpinLock(&gDlpData.DenyRingLock, oldIrql);

        needed = (ULONG)FIELD_OFFSET(DLP_DENY_DRAIN_REPLY, Events) +
                 snap->Count * (ULONG)sizeof(DLP_DENY_EVENT);
        __try {
            /* Probe validates the user address, not its previous contents;
             * OutputBuffer is intentionally uninitialized until the copy. */
#pragma warning(suppress: 6001)
            ProbeForWrite(OutputBuffer, needed, __alignof(ULONG));
            RtlCopyMemory(OutputBuffer, snap, needed);
            *ReturnOutputBufferLength = needed;
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(snap, DLP_GENERAL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        ExFreePoolWithTag(snap, DLP_GENERAL_TAG);
        return STATUS_SUCCESS;
    }

    /* ---- DLP_EXFIL_UPDATE (read-deny exfil-PID full-replace) --------------- */
    if (version == DLP_EXFIL_VERSION) {
        ULONG count = 0;
        ULONG *kbuf;

        if (InputBufferLength < sizeof(DLP_EXFIL_UPDATE)) {
            return STATUS_INVALID_PARAMETER;
        }
        /* DlpExfilReplace takes a spinlock and must not touch user memory, so copy
         * the PID array into a kernel buffer under SEH first. Bounded. */
#pragma warning(suppress: 4996)
        kbuf = (ULONG *)ExAllocatePoolWithTag(NonPagedPoolNx,
                                              DLP_EXFIL_MSG_MAX * sizeof(ULONG),
                                              DLP_EXFIL_TAG);
        if (kbuf == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        __try {
            PDLP_EXFIL_UPDATE in = (PDLP_EXFIL_UPDATE)InputBuffer;
            ProbeForRead(InputBuffer, sizeof(DLP_EXFIL_UPDATE), __alignof(ULONG));
            count = in->Count;
            if (count > DLP_EXFIL_MSG_MAX) {
                count = DLP_EXFIL_MSG_MAX;
            }
            RtlCopyMemory(kbuf, in->Pids, count * sizeof(ULONG));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(kbuf, DLP_EXFIL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        DlpExfilReplace(kbuf, count);
        ExFreePoolWithTag(kbuf, DLP_EXFIL_TAG);
        return STATUS_SUCCESS;
    }

    /* Allowlist grant snapshots. Copy once before validation (no user TOCTOU). */
    if (version == DLP_READER_VERSION) {
        PDLP_READER_UPDATE snapshot;
        if (InputBufferLength != sizeof(DLP_READER_UPDATE)) return STATUS_INVALID_PARAMETER;
#pragma warning(suppress: 4996)
        snapshot = (PDLP_READER_UPDATE)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*snapshot), DLP_EXFIL_TAG);
        if (snapshot == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        __try {
            ProbeForRead(InputBuffer, sizeof(*snapshot), __alignof(ULONG));
            RtlCopyMemory(snapshot, InputBuffer, sizeof(*snapshot));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(snapshot, DLP_EXFIL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        if (snapshot->Version != DLP_READER_VERSION || snapshot->Allowlist > 1 ||
            snapshot->Count > DLP_EXFIL_MSG_MAX || snapshot->Reserved != 0) {
            ExFreePoolWithTag(snapshot, DLP_EXFIL_TAG);
            return STATUS_INVALID_PARAMETER;
        }
        DlpReaderReplace(snapshot);
        ExFreePoolWithTag(snapshot, DLP_EXFIL_TAG);
        return STATUS_SUCCESS;
    }

    /* ---- DLP_SESSION_UPDATE (remote/RDP session read-deny full-replace) ---- */
    if (version == DLP_SESSION_VERSION) {
        ULONG count = 0;
        ULONG *kbuf;

        if (InputBufferLength < sizeof(DLP_SESSION_UPDATE)) {
            return STATUS_INVALID_PARAMETER;
        }
        /* Copy the session-ID array into a kernel buffer under SEH before taking
         * the spinlock (DlpSessionReplace must not touch user memory). Bounded. */
#pragma warning(suppress: 4996)
        kbuf = (ULONG *)ExAllocatePoolWithTag(NonPagedPoolNx,
                                              DLP_MAX_SESSIONS * sizeof(ULONG),
                                              DLP_EXFIL_TAG);
        if (kbuf == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        __try {
            PDLP_SESSION_UPDATE in = (PDLP_SESSION_UPDATE)InputBuffer;
            ProbeForRead(InputBuffer, sizeof(DLP_SESSION_UPDATE), __alignof(ULONG));
            count = in->Count;
            if (count > DLP_MAX_SESSIONS) {
                count = DLP_MAX_SESSIONS;
            }
            RtlCopyMemory(kbuf, in->Sessions, count * sizeof(ULONG));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(kbuf, DLP_EXFIL_TAG);
            return STATUS_INVALID_USER_BUFFER;
        }
        DlpSessionReplace(kbuf, count);
        ExFreePoolWithTag(kbuf, DLP_EXFIL_TAG);
        return STATUS_SUCCESS;
    }

    /* ---- DLP_CONFIG (scan scope) ------------------------------------------- */
    if (version != DLP_CONFIG_VERSION || InputBufferLength < sizeof(DLP_CONFIG)) {
        return STATUS_INVALID_PARAMETER;
    }

    {
        PDLP_CONFIG snapshot;
        BOOLEAN changed;
#pragma warning(suppress: 4996)
        snapshot = (PDLP_CONFIG)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*snapshot), DLP_GENERAL_TAG);
        if (snapshot == NULL) return STATUS_INSUFFICIENT_RESOURCES;
        __try {
            ProbeForRead(InputBuffer, sizeof(*snapshot), __alignof(ULONG));
            RtlCopyMemory(snapshot, InputBuffer, sizeof(*snapshot));
        } __except (DlpConfigExceptionFilter(GetExceptionCode())) {
            ExFreePoolWithTag(snapshot, DLP_GENERAL_TAG); return STATUS_INVALID_USER_BUFFER;
        }
        if (snapshot->WatchCount > DLP_MAX_WATCH) {
            ExFreePoolWithTag(snapshot, DLP_GENERAL_TAG); return STATUS_INVALID_PARAMETER;
        }
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusive(&gDlpData.CaptureLock);
        ExAcquireResourceExclusiveLite(&gDlpData.ConfigLock, TRUE);
        changed = !gDlpData.ConfigValid || RtlCompareMemory(&gDlpData.Config, snapshot, sizeof(*snapshot)) != sizeof(*snapshot);
        if (gDlpData.CaptureMaintenance || (changed && DlpCaptureImmutableLeasesPresent())) status = STATUS_DEVICE_BUSY;
        else if (changed) {
            RtlCopyMemory(&gDlpData.Config, snapshot, sizeof(*snapshot));
            InterlockedExchange(&gDlpData.ConfigValid, 1);
            InterlockedIncrement(&gDlpData.Epoch);
        }
        ExReleaseResourceLite(&gDlpData.ConfigLock);
        ExReleasePushLockExclusive(&gDlpData.CaptureLock);
        KeLeaveCriticalRegion();
        ExFreePoolWithTag(snapshot, DLP_GENERAL_TAG);
    }
    return status;
}


/* ------------------------------------------------------------------------- *
 *  Scan-scope config accessors (Tier-1 extension)                           *
 *                                                                           *
 *  Readers of the DLP_CONFIG stored by DlpPortMessage. Each takes ConfigLock *
 *  SHARED (ERESOURCE => stays at PASSIVE_LEVEL, so the case-insensitive path *
 *  match is legal while held). ConfigValid short-circuits the common         *
 *  no-config case (removable-only) without touching the lock.               *
 * ------------------------------------------------------------------------- */

/* Case-insensitive watch-prefix test: does the path contain the needle (a watch
 * prefix that itself begins with '\') at a COMPONENT BOUNDARY? The needle's
 * leading '\' anchors the left boundary; here we additionally require the match
 * to be followed by end-of-path or a '\', so "\Users" matches "...\Users" and
 * "...\Users\file" but NOT "...\UsersData" (a loose substring would wrongly match
 * the latter). This makes watch_paths a folder-path match, not a substring.
 * RtlUpcaseUnicodeChar is a table lookup callable at any IRQL, safe under the
 * shared lock. Bounded by path length * needle length. */
static BOOLEAN
DlpUnicodeContainsCI(_In_ PCUNICODE_STRING Haystack,
                     _In_reads_(NeedleChars) PCWSTR Needle,
                     _In_ USHORT NeedleChars)
{
    USHORT hayChars;
    USHORT start;

    if (NeedleChars == 0 || Haystack == NULL || Haystack->Buffer == NULL) {
        return FALSE;
    }
    hayChars = (USHORT)(Haystack->Length / sizeof(WCHAR));
    if (hayChars < NeedleChars) {
        return FALSE;
    }

    for (start = 0; (USHORT)(start + NeedleChars) <= hayChars; start++) {
        USHORT j;
        for (j = 0; j < NeedleChars; j++) {
            if (RtlUpcaseUnicodeChar(Haystack->Buffer[start + j]) !=
                RtlUpcaseUnicodeChar(Needle[j])) {
                break;
            }
        }
        if (j == NeedleChars) {
            /* Right boundary: end-of-path or a path separator. */
            USHORT after = (USHORT)(start + NeedleChars);
            if (after == hayChars || Haystack->Buffer[after] == L'\\') {
                return TRUE;
            }
        }
    }
    return FALSE;
}

BOOLEAN
DlpConfigScanNetwork(VOID)
{
    BOOLEAN result;

    if (InterlockedCompareExchange(&gDlpData.ConfigValid, 0, 0) == 0) {
        return FALSE;   /* no config yet -> removable-only defaults */
    }

    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&gDlpData.ConfigLock, TRUE);
    result = (gDlpData.Config.ScanNetwork != 0);
    ExReleaseResourceLite(&gDlpData.ConfigLock);
    KeLeaveCriticalRegion();

    return result;
}

BOOLEAN
DlpConfigScanFixed(VOID)
{
    BOOLEAN result;

    if (InterlockedCompareExchange(&gDlpData.ConfigValid, 0, 0) == 0) {
        return FALSE;   /* no config yet -> never attach to fixed volumes */
    }

    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&gDlpData.ConfigLock, TRUE);
    /* Back-compat gate: fixed volumes are attached ONLY when ScanFixed is set
     * AND a non-empty watch-set is present. Empty watch-set => removable-only. */
    result = (gDlpData.Config.ScanFixed != 0 && gDlpData.Config.WatchCount > 0);
    ExReleaseResourceLite(&gDlpData.ConfigLock);
    KeLeaveCriticalRegion();

    return result;
}

BOOLEAN
DlpConfigPathIsWatched(_In_ PCUNICODE_STRING Path)
{
    BOOLEAN matched = FALSE;
    ULONG i, count;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return FALSE;
    }
    if (InterlockedCompareExchange(&gDlpData.ConfigValid, 0, 0) == 0) {
        return FALSE;
    }

    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&gDlpData.ConfigLock, TRUE);

    count = gDlpData.Config.WatchCount;
    if (count > DLP_MAX_WATCH) {
        count = DLP_MAX_WATCH;
    }
    for (i = 0; i < count; i++) {
        USHORT wlen = gDlpData.Config.WatchLen[i];
        if (wlen == 0 || wlen > DLP_WATCH_PATH_CHARS) {
            continue;
        }
        /* A watch of just "\" is the volume root: it means "the whole fixed drive".
         * DlpUnicodeContainsCI's right-boundary rule can NEVER match a bare "\" --
         * every "\" in a real path is followed by a name component, not a separator
         * or end -- so without this a whole-drive watch silently leaves the entire
         * volume UNwatched and disables read-deny. Treat it as match-everything so
         * the most intuitive admin setting ("protect all of C:") is honoured. */
        if (wlen == 1 && gDlpData.Config.Watch[i][0] == L'\\') {
            matched = TRUE;
            break;
        }
        if (DlpUnicodeContainsCI(Path, gDlpData.Config.Watch[i], wlen)) {
            matched = TRUE;
            break;
        }
    }

    ExReleaseResourceLite(&gDlpData.ConfigLock);
    KeLeaveCriticalRegion();

    return matched;
}


/* ------------------------------------------------------------------------- *
 *  Kernel -> user verdict request                                           *
 * ------------------------------------------------------------------------- */

/* Item 6: build a relative (negative) 100ns timeout from a millisecond value,
 * clamping the ms input to DLP_REPLY_TIMEOUT_MS_CEILING FIRST so the *10000
 * multiply into a LONGLONG can never overflow and a wedged agent can never pin
 * a file close longer than the ceiling. */
static VOID
DlpMakeTimeoutMs(_Out_ PLARGE_INTEGER Timeout, _In_ ULONG Milliseconds)
{
    if (Milliseconds > DLP_REPLY_TIMEOUT_MS_CEILING) {
        Milliseconds = DLP_REPLY_TIMEOUT_MS_CEILING;
    }
    Timeout->QuadPart = -((LONGLONG)Milliseconds * 10000LL);
}

NTSTATUS
DlpQueryVerdict(_In_ PUNICODE_STRING Path,
                _In_ ULONGLONG FileId,
                _In_ ULONG ProcessId,
                _In_reads_bytes_opt_(ContentLength) PVOID Content,
                _In_ ULONG ContentLength,
                _In_ BOOLEAN Truncated,
                _In_ ULONG Reason,
                _In_reads_(32) const UCHAR *ContentHash,
                _In_ ULONGLONG FileSize, _In_ BOOLEAN HashComplete,
                _Out_ PBOOLEAN Block)
{
    NTSTATUS status;
    PDLP_SCAN_REQUEST request;
    DLP_SCAN_REPLY reply;
    ULONG replyLength = sizeof(DLP_SCAN_REPLY);
    LARGE_INTEGER timeout;
    USHORT copyBytes;
    ULONG contentBytes;
    ULONG senderLength;

    /* Fail-safe default before any work. Every early return below leaves *Block
     * at this FailMode value -- fail-SECURE per registry policy (never a
     * hardcoded allow), which is where ours deliberately differs from the old
     * driver's fail-open. */
    *Block = (gDlpData.FailMode == DLP_FAILMODE_BLOCK);

    /* A3: FltSendMessage waits -> PASSIVE_LEVEL only. The cleanup pre-op caller
     * is at PASSIVE, but assert/guard here so any future higher-IRQL call site
     * fails-secure loudly rather than stalling. */
    NT_ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;   /* *Block already FailMode */
    }

    if (Reason == DLP_REASON_BLUETOOTH && !gDlpData.BluetoothReady) {
        return STATUS_REVISION_MISMATCH;
    }
    if (gDlpData.ClientPort == NULL) {
        return STATUS_PORT_DISCONNECTED;   /* *Block already set from FailMode */
    }

    /* Throttle a stalled scanner, but periodically permit one real request.
     * A permanent short-circuit cannot observe recovery without a reconnect.
     * Rejected requests still follow the caller's configured failure policy. */
    if (!DlpBreakerShouldSend(&gDlpData.ConsecutiveTimeouts,
                              &gDlpData.BreakerRetryAt, KeQueryInterruptTime())) {
        return STATUS_PORT_DISCONNECTED;   /* *Block already FailMode */
    }

    /* Bound the content to the wire cap. The caller already reads at most
     * DLP_MAX_CONTENT bytes, but clamp defensively so the sender length can
     * never exceed sizeof(header)+cap. */
    contentBytes = ContentLength;
    if (contentBytes > DLP_MAX_CONTENT) {
        contentBytes = DLP_MAX_CONTENT;
    }
    if (Content == NULL) {
        contentBytes = 0;
    }

    /* The v2 sender buffer is [DLP_SCAN_REQUEST header][content bytes]. It can
     * be up to sizeof(header)+4 MiB, far too large for the stack -- allocate it
     * from NonPagedPoolNx. On alloc failure, fail-safe from FailMode. */
    senderLength = sizeof(DLP_SCAN_REQUEST) + contentBytes;
    /* ExAllocatePool2 is unavailable at this NTDDI baseline (the proven build
     * recipe pins the Win10 base); ExAllocatePoolWithTag(NonPagedPoolNx) is the
     * correct tagged non-paged alloc here. Suppress only the C4996 nudge. */
#pragma warning(suppress: 4996)
    request = (PDLP_SCAN_REQUEST)ExAllocatePoolWithTag(
        NonPagedPoolNx, senderLength, DLP_GENERAL_TAG);
    if (request == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;  /* *Block already FailMode */
    }

    /* Build the request header. Path is copied inline, bounded to
     * DLP_MAX_PATH_CHARS; over-long paths are truncated and the truncation is
     * inherently visible to the service (PathLength < full name). The content
     * (read in-kernel by the caller) is appended after the header. */
    RtlZeroMemory(request, sizeof(DLP_SCAN_REQUEST));
    request->Version = DLP_MSG_VERSION;
    /* Repurposed Reserved field (offset 4): the scan reason. No wire size
     * change; the Rust mirror renames the same u32 reserved->reason. */
    request->Reserved = Reason;
    request->FileId = FileId;
    request->ProcessId = ProcessId;

    copyBytes = Path->Length;
    if (copyBytes > sizeof(request->Path)) {
        copyBytes = sizeof(request->Path);
    }
    if (Path->Buffer != NULL && copyBytes > 0) {
        RtlCopyMemory(request->Path, Path->Buffer, copyBytes);
    }
    request->PathLength = copyBytes;
    request->Pad = 0;
    request->ContentLength = contentBytes;
    request->Truncated = Truncated ? 1 : 0;
    RtlCopyMemory(request->ContentHash, ContentHash, 32);
    request->FileSize = FileSize;
    request->HashComplete = HashComplete ? 1u : 0u;

    if (contentBytes > 0) {
        /* Append content immediately after the fixed header. */
        RtlCopyMemory((PUCHAR)request + sizeof(DLP_SCAN_REQUEST),
                      Content, contentBytes);
    }

    RtlZeroMemory(&reply, sizeof(reply));
    DlpMakeTimeoutMs(&timeout, Reason==DLP_REASON_CAPTURE_OBSERVE?DLP_CAPTURE_OBSERVE_TIMEOUT_MS:DLP_REPLY_TIMEOUT_MS);   /* item 6: clamped */

    /* Item 2 (A4): bracket the send in rundown protection so Unload can drain
     * an in-flight FltSendMessage before it closes the ports / unregisters. If
     * the acquire fails the driver is unloading -> fail-secure per FailMode.
     * The send passes &gDlpData.ClientPort (the GLOBAL) so FltCloseClientPort's
     * NULL-on-close deterministically unblocks a send waiting here. */
    if (!ExAcquireRundownProtection(&gDlpData.SendRundown)) {
        ExFreePoolWithTag(request, DLP_GENERAL_TAG);
        return STATUS_PORT_DISCONNECTED;   /* *Block already FailMode */
    }

    status = FltSendMessage(
        gDlpData.Filter,
        &gDlpData.ClientPort,
        request, senderLength,
        &reply, &replyLength,
        &timeout);

    ExReleaseRundownProtection(&gDlpData.SendRundown);

    ExFreePoolWithTag(request, DLP_GENERAL_TAG);

    /* Item 3 (H5): STATUS_TIMEOUT is an NT_SUCCESS code -- branch on it
     * explicitly and count it toward the breaker. FailMode already governs
     * *Block, so a stalled agent fails-secure per policy. */
    if (status == STATUS_TIMEOUT) {
        DlpBreakerTimeout(&gDlpData.ConsecutiveTimeouts,
                          &gDlpData.BreakerRetryAt, KeQueryInterruptTime());
        return STATUS_TIMEOUT;   /* *Block already FailMode */
    }
    if (!NT_SUCCESS(status)) {
        return status;           /* disconnect mid-flight etc.; *Block FailMode */
    }

    /* A live reply proves the agent is healthy -- clear the breaker. */
    DlpBreakerReset(&gDlpData.ConsecutiveTimeouts, &gDlpData.BreakerRetryAt);

    /* Item 5: validate the reply BEFORE trusting the verdict. The reply carries
     * no version field (the frozen v2 protocol must not change), so validate
     * exact length + the echoed FileId instead, and require a known verdict.
     * Any mismatch falls back to FailMode (fail-secure). */
    if (replyLength != sizeof(DLP_SCAN_REPLY)) {
        return STATUS_INVALID_PARAMETER;   /* *Block already FailMode */
    }
    if (reply.FileId != FileId) {
        return STATUS_INVALID_PARAMETER;   /* stale/misrouted reply */
    }
    if (reply.Verdict == DLP_VERDICT_PENDING) {
        *Block = TRUE;
        return STATUS_RETRY;
    }
    if (reply.Verdict == DLP_VERDICT_NOVERDICT) {
        /* The agent has NO verdict for this content (e.g. no verified bundle yet —
         * the startup blind window). Return a non-success status so the caller
         * (DlpExfilClassifyAndCache) fails safe per ExfilReadFailBlock AND seeds
         * NOTHING: an un-scored file must never be cached clean. Does NOT count
         * toward the IPC timeout breaker (a live reply already cleared it above). */
        return STATUS_NOT_FOUND;
    }
    if (Reason == DLP_REASON_READ || Reason == DLP_REASON_READ_CACHED ||
        (Reason >= DLP_REASON_REMOTE_READ && Reason <= DLP_REASON_REMOTE_AUDIT_CACHED)) {
        if (reply.Verdict == DLP_VERDICT_STABLE_UNKNOWN) {
            return InterlockedCompareExchange(&gDlpData.InspectionReady, 0, 0) == 2 ? STATUS_NOT_SUPPORTED : STATUS_NOT_FOUND;
        }
        if (reply.Verdict == DLP_VERDICT_RESCAN) return STATUS_MORE_PROCESSING_REQUIRED;
    }
    if (reply.Verdict != DLP_VERDICT_ALLOW && reply.Verdict != DLP_VERDICT_BLOCK) {
        return STATUS_INVALID_PARAMETER;   /* unknown verdict -> FailMode */
    }

    /* Honor the validated service verdict. */
    *Block = (reply.Verdict == DLP_VERDICT_BLOCK);
    return STATUS_SUCCESS;
}


/* ------------------------------------------------------------------------- *
 *  Durable capture policy                                                    *
 * ------------------------------------------------------------------------- */
static VOID
DlpCaptureConfigCanonicalize(_Inout_ DLP_CAPTURE_CONFIG *Config)
{
    ULONG i, j;
    /* Call only after validation. Ignore unused wire bytes so repeated policy
     * pushes cannot cause writes/epoch churn solely through trailing padding. */
    for (i = 0; i < Config->RootCount; ++i) {
        for (j = 0; j < DLP_CAPTURE_ROOT_CHARS && Config->Roots[i][j] != 0; ++j) { }
        if (j < DLP_CAPTURE_ROOT_CHARS) {
            RtlZeroMemory(&Config->Roots[i][j],
                          (DLP_CAPTURE_ROOT_CHARS - j) * sizeof(WCHAR));
        }
    }
    for (i = Config->RootCount; i < DLP_CAPTURE_ROOTS; ++i) {
        RtlZeroMemory(Config->Roots[i], sizeof(Config->Roots[i]));
    }
}

NTSTATUS
DlpCapturePolicyLoad(_In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING keyPath, valueName;
    HANDLE key = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    DLP_CAPTURE_CONFIG *config;
    ULONG resultLength = 0;
    const ULONG bufferBytes = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + sizeof(DLP_CAPTURE_CONFIG);

    PAGED_CODE();

    ExInitializePushLock(&DlpCapturePolicyUpdateLock);
    RtlZeroMemory(gDlpData.CaptureRegistryPath, sizeof(gDlpData.CaptureRegistryPath));
    RtlZeroMemory(&gDlpData.CaptureConfig, sizeof(gDlpData.CaptureConfig));
    gDlpData.CaptureConfig.Version = DLP_CAPTURE_CONFIG_VERSION;
    gDlpData.CaptureConfig.Protocol = DLP_CAPTURE_PROTOCOL;
    InterlockedExchange(&gDlpData.CaptureScope, (LONG)DLP_CAPTURE_SCOPE_SENSITIVITY);
    InterlockedExchange(&gDlpData.CaptureUnknownAction, (LONG)DLP_CAPTURE_UNKNOWN_BLOCK);
    InterlockedExchange(&gDlpData.CaptureMode, 0);

    if (RegistryPath == NULL || RegistryPath->Buffer == NULL ||
        RegistryPath->Length == 0 || RegistryPath->Length % sizeof(WCHAR) != 0 ||
        RegistryPath->Length > RegistryPath->MaximumLength ||
        RegistryPath->Length > sizeof(gDlpData.CaptureRegistryPath) - sizeof(WCHAR)) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(gDlpData.CaptureRegistryPath, RegistryPath->Buffer, RegistryPath->Length);
    RtlInitUnicodeString(&keyPath, gDlpData.CaptureRegistryPath);
    InitializeObjectAttributes(&oa, &keyPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &oa);
    if (!NT_SUCCESS(status)) return status;

#pragma warning(suppress:4996)
    info = ExAllocatePoolWithTag(PagedPool, bufferBytes, DLP_GENERAL_TAG);
    if (info == NULL) { ZwClose(key); return STATUS_INSUFFICIENT_RESOURCES; }
    RtlZeroMemory(info, bufferBytes);
    RtlInitUnicodeString(&valueName, L"CapturePolicyV2");
    status = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation,
                             info, bufferBytes, &resultLength);
    ZwClose(key);

    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        /* Fresh install: no capture policy has ever been committed. Other
         * registry errors must not silently downgrade a persisted Enforce. */
        status = STATUS_SUCCESS;
    } else if (NT_SUCCESS(status)) {
        if (info->Type != REG_BINARY || info->DataLength != sizeof(DLP_CAPTURE_CONFIG) ||
            resultLength != bufferBytes) {
            status = STATUS_DATA_ERROR;
        } else {
            config = (DLP_CAPTURE_CONFIG *)info->Data;
            /* Only the current paired protocol is accepted. A v1 payload in
             * this value is corrupt/incompatible, never a migration to Off. */
            if (!DlpCaptureConfigValid(config)) {
                status = STATUS_DATA_ERROR;
            } else {
                DlpCaptureConfigCanonicalize(config);
                RtlCopyMemory(&gDlpData.CaptureConfig, config, sizeof(*config));
                InterlockedExchange(&gDlpData.CaptureScope, (LONG)config->Scope);
                InterlockedExchange(&gDlpData.CaptureUnknownAction, (LONG)config->UnknownAction);
                InterlockedExchange(&gDlpData.CaptureMode, (LONG)config->Mode);
            }
        }
    }
    ExFreePoolWithTag(info, DLP_GENERAL_TAG);
    return status;
}

NTSTATUS
DlpCapturePolicyStore(_In_ const DLP_CAPTURE_CONFIG *Config)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING keyPath, valueName;
    HANDLE key = NULL;

    PAGED_CODE();

    if (Config == NULL || !DlpCaptureConfigValid(Config) ||
        gDlpData.CaptureRegistryPath[0] == 0) return STATUS_INVALID_PARAMETER;
    RtlInitUnicodeString(&keyPath, gDlpData.CaptureRegistryPath);
    InitializeObjectAttributes(&oa, &keyPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&key, KEY_SET_VALUE | KEY_QUERY_VALUE, &oa);
    if (!NT_SUCCESS(status)) return status;
    RtlInitUnicodeString(&valueName, L"CapturePolicyV2");
    status = ZwSetValueKey(key, &valueName, 0, REG_BINARY, (PVOID)Config, sizeof(*Config));
    if (NT_SUCCESS(status)) {
        /* ZwSetValueKey can leave data in the hive cache. Policy changes are
         * infrequent; flush before publishing/ACK so reboot preserves the gate.
         * Periodic identical pushes never enter this function. */
        status = ZwFlushKey(key);
    }
    ZwClose(key);
    return status;
}

/* ------------------------------------------------------------------------- *
 *  FailMode from the service registry key (SPEC 2.3)                        *
 * ------------------------------------------------------------------------- */
VOID
DlpReadFailMode(_In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    UNICODE_STRING valueName;
    UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)] = { 0 };
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    ULONG resultLength = 0;

    PAGED_CODE();

    /* Default already set by DriverEntry; only override if the value is
     * present and valid. */
    InitializeObjectAttributes(&oa, RegistryPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    status = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) {
        return;
    }

    RtlInitUnicodeString(&valueName, L"FailMode");
    status = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation,
                             buffer, sizeof(buffer), &resultLength);
    if (NT_SUCCESS(status) &&
        info->Type == REG_DWORD &&
        info->DataLength == sizeof(ULONG)) {
        ULONG value = *(PULONG)info->Data;
        gDlpData.FailMode =
            (value == DLP_FAILMODE_BLOCK) ? DLP_FAILMODE_BLOCK : DLP_FAILMODE_ALLOW;
    }

    ZwClose(key);
}

/* Read one REG_DWORD from the open key into *Out; leaves *Out unchanged if the
 * value is absent or not a DWORD. Helper for DlpReadExfilPolicy. */
static VOID
DlpReadDword(_In_ HANDLE Key, _In_ PCWSTR Name, _Inout_ PULONG Out)
{
    NTSTATUS status;
    UNICODE_STRING valueName;
    UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)] = { 0 };
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    ULONG resultLength = 0;

    RtlInitUnicodeString(&valueName, Name);
    status = ZwQueryValueKey(Key, &valueName, KeyValuePartialInformation,
                             buffer, sizeof(buffer), &resultLength);
    if (NT_SUCCESS(status) &&
        info->Type == REG_DWORD &&
        info->DataLength == sizeof(ULONG)) {
        *Out = *(PULONG)info->Data;
    }
}

VOID
DlpReadExfilPolicy(_In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    ULONG enabled = DLP_EXFILREAD_DISABLED;
    ULONG bluetoothMode = 0;
    ULONG allowlist = 0;
    ULONG failBlock = 1;                    /* default: deny unverifiable content */

    PAGED_CODE();

    /* Defaults already set by DriverEntry (disabled + fail-block). Only override
     * from explicit, valid REG_DWORD values -- an absent key keeps read-deny OFF. */
    InitializeObjectAttributes(&oa, RegistryPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    status = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) {
        return;
    }

    DlpReadDword(key, L"BluetoothMode", &bluetoothMode);
    gDlpData.BluetoothMode = bluetoothMode <= 2 ? (LONG)bluetoothMode : 1;
    DlpReadDword(key, L"ExfilReadBlockEnabled", &enabled);
    DlpReadDword(key, L"ExfilReadFailBlock", &failBlock);
    DlpReadDword(key, L"ExfilAllowlist", &allowlist);
    gDlpData.ExfilAllowlist = allowlist != 0;

    ZwClose(key);

    gDlpData.ExfilReadBlockEnabled =
        (enabled == DLP_EXFILREAD_ENABLED) ? DLP_EXFILREAD_ENABLED
      : (enabled == DLP_EXFILREAD_MONITOR) ? DLP_EXFILREAD_MONITOR
                                           : DLP_EXFILREAD_DISABLED;
    gDlpData.ExfilReadFailBlock = (failBlock != 0) ? 1u : 0u;
}

/* ------------------------------------------------------------------------- *
 *  Fixed-volume scan scope from the service registry key (audit item #8)    *
 *                                                                           *
 *  Seeds gDlpData.Config from the registry at DriverEntry, BEFORE any volume *
 *  mounts, so DlpInstanceSetup attaches fixed volumes (C:) from the first    *
 *  instant of boot — not only after the agent later sends a DLP_CONFIG       *
 *  message (which never re-runs InstanceSetup for an already-mounted C:).    *
 *  The agent writes these values on every read-deny policy apply, so the     *
 *  registry is the boot-time mirror of the live watch-set. The runtime       *
 *  DLP_CONFIG message still full-replaces this seed.                         *
 *                                                                           *
 *    ExfilScanFixed   REG_DWORD      0|1                                     *
 *    ExfilWatchPaths  REG_MULTI_SZ   folder prefixes, e.g. "\Users"          *
 *                                                                           *
 *  Absent/empty ExfilWatchPaths => leave the removable-only default          *
 *  (ConfigValid stays 0). PASSIVE_LEVEL (DriverEntry); paged. Takes          *
 *  ConfigLock exclusive for symmetry with the message path (no concurrency   *
 *  yet — filtering has not started). */
VOID
DlpReadScanScope(_In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    HANDLE key = NULL;
    UNICODE_STRING valueName;
    ULONG scanFixed = 0;
    ULONG resultLength = 0;
    ULONG infoSize;
    PKEY_VALUE_PARTIAL_INFORMATION info;

    PAGED_CODE();

    InitializeObjectAttributes(&oa, RegistryPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    status = ZwOpenKey(&key, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) {
        return;
    }

    DlpReadDword(key, L"ExfilScanFixed", &scanFixed);

    /* Room for the whole MULTI_SZ: DLP_MAX_WATCH strings of up to
     * DLP_WATCH_PATH_CHARS chars, each null-terminated, plus the final null. */
    infoSize = (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)
             + (DLP_MAX_WATCH * (DLP_WATCH_PATH_CHARS + 1) + 1) * (ULONG)sizeof(WCHAR);
#pragma warning(suppress: 4996)
    info = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(PagedPool, infoSize,
                                                                 DLP_GENERAL_TAG);
    if (info == NULL) {
        ZwClose(key);
        return;
    }

    RtlInitUnicodeString(&valueName, L"ExfilWatchPaths");
    status = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation,
                             info, infoSize, &resultLength);
    ZwClose(key);

    if (!NT_SUCCESS(status) || info->Type != REG_MULTI_SZ ||
        info->DataLength < sizeof(WCHAR)) {
        ExFreePoolWithTag(info, DLP_GENERAL_TAG);
        return;                     /* no watch-set => removable-only default */
    }

    {
        PCWSTR p = (PCWSTR)info->Data;
        ULONG dataChars = info->DataLength / (ULONG)sizeof(WCHAR);
        ULONG consumed = 0;
        ULONG count = 0;

        KeEnterCriticalRegion();
        ExAcquireResourceExclusiveLite(&gDlpData.ConfigLock, TRUE);

        RtlZeroMemory(&gDlpData.Config, sizeof(gDlpData.Config));
        gDlpData.Config.Version = DLP_CONFIG_VERSION;
        gDlpData.Config.ScanFixed = (scanFixed != 0) ? 1u : 0u;
        gDlpData.Config.ScanNetwork = 0;

        while (consumed < dataChars && count < DLP_MAX_WATCH) {
            ULONG full = 0;         /* full length of this MULTI_SZ string */
            ULONG copy;
            while (consumed + full < dataChars && p[consumed + full] != L'\0') {
                full++;
            }
            if (full == 0) {
                break;              /* empty string == MULTI_SZ terminator */
            }
            copy = (full > DLP_WATCH_PATH_CHARS - 1) ? (DLP_WATCH_PATH_CHARS - 1) : full;
            RtlCopyMemory(gDlpData.Config.Watch[count], &p[consumed], copy * sizeof(WCHAR));
            gDlpData.Config.Watch[count][copy] = L'\0';
            gDlpData.Config.WatchLen[count] = (USHORT)copy;
            count++;
            consumed += full + 1;   /* advance past the FULL string + its null */
        }
        gDlpData.Config.WatchCount = count;

        /* Mirror the runtime rule: empty watch-set == removable-only. Only a
         * non-empty set makes the config "valid" so DlpConfigScanFixed can arm. */
        if (count > 0) {
            InterlockedExchange(&gDlpData.ConfigValid, 1);
        }

        ExReleaseResourceLite(&gDlpData.ConfigLock);
        KeLeaveCriticalRegion();
    }

    ExFreePoolWithTag(info, DLP_GENERAL_TAG);
}
