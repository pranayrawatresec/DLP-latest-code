#include "dlpflt.h"
#include "capture_process_roster.h"
#include "capture_grant_state.h"

/* Exported kernel helper also used by dlpflt.c on the supported Windows build. */
NTKERNELAPI ULONG PsGetProcessSessionId(_In_ PEPROCESS Process);

static KSPIN_LOCK DlpCaptureProcessLock;
static EX_RUNDOWN_REF DlpCaptureProcessControlRundown;
static DLP_CAPTURE_PROCESS_TABLE DlpCaptureProcessTable;
static DLP_CAPTURE_ROSTER DlpCaptureRoster;
static PEPROCESS DlpCaptureMemberReferences[DLP_CAPTURE_PROCESS_MEMBERS];
typedef struct _DLP_CAPTURE_PERMIT {
    ULONGLONG Nonce, GateGeneration, Expires;
    PEPROCESS Creator;
    PETHREAD Thread;
    ULONG Armed, Consumed;
    DLP_CAPTURE_PROCESS_MEMBER_V2 Child;
} DLP_CAPTURE_PERMIT;
static DLP_CAPTURE_PERMIT DlpCapturePermits[DLP_CAPTURE_PROCESS_SESSIONS];
typedef struct _DLP_CAPTURE_DOMAIN_PROOF {
    ULONGLONG ProofId, PolicyRevision, GateGeneration, RosterGeneration, Expires, AnchorCreated;
    ULONG PolicyEpoch, AnchorPid, Active;
} DLP_CAPTURE_DOMAIN_PROOF;
static DLP_CAPTURE_DOMAIN_PROOF DlpCaptureProofs[DLP_CAPTURE_PROCESS_SESSIONS];
static DLP_CAPTURE_GRANT_BOOK DlpCaptureGrantBook;
/* 0=uninitialized, 1=initializing, 2=registered. Ports may already be live while
 * final DriverEntry registration runs; they must not touch an uninitialized
 * spinlock/rundown or close a session during startup rollback. */
static volatile LONG DlpCaptureProcessInitialized;

C_ASSERT(sizeof(DLP_CAPTURE_PROCESS_REQUEST) == 40);
C_ASSERT(sizeof(DLP_CAPTURE_PROCESS_ACK) == 64);
C_ASSERT(sizeof(DLP_CAPTURE_PROCESS_REQUEST_V2) == 96);
C_ASSERT(sizeof(DLP_CAPTURE_PROCESS_ACK_V2) == 96);
C_ASSERT(sizeof(DLP_CAPTURE_PROCESS_MEMBER_V2) == 64);
C_ASSERT(sizeof(DLP_CAPTURE_PROOF_REQUEST) == 72);
C_ASSERT(sizeof(DLP_CAPTURE_PROOF_ACK) == 64);
C_ASSERT(sizeof(DLP_CAPTURE_GRANT_TOKEN) == 56);

static VOID
DlpCaptureProcessNotify(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                        _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    KIRQL oldIrql;
    ULONG session = PsGetProcessSessionId(Process);
    BOOLEAN deny = FALSE;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    DLP_CAPTURE_PERMIT *permit = NULL;
    DLP_CAPTURE_PROCESS_MEMBER_V2 member;
    PEPROCESS acquired = NULL, released = NULL, releasedCreator = NULL;
    PETHREAD releasedThread = NULL;
    LONG index;
    ULONG i;
    if (session == 0 || session == 0xffffffffu) return;
    RtlZeroMemory(&member, sizeof(member));
    if (CreateInfo != NULL && NT_SUCCESS(CreateInfo->CreationStatus)) {
        /* Pin BEFORE publication, outside the spinlock. No allocation or lookup. */
        ObReferenceObject(Process); acquired = Process;
        member.Pid = (ULONG)(ULONG_PTR)ProcessId; member.SessionId = session;
        member.Created = (ULONGLONG)PsGetProcessCreateTimeQuadPart(Process);
        member.State = DLP_CAPTURE_V2_OBSERVED_PENDING;
        member.CreatorPid = (ULONG)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueProcess;
        member.CreatorTid = (ULONG)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueThread;
        member.CreatorCreated = (ULONGLONG)PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
    }
    /* No allocation, process lookup, IPC, registry, normal lock waits or
     * injected code. Already-admitted startup is explicitly unverified. */
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    DlpCaptureProcessRecordEvent(&DlpCaptureProcessTable, session);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, session);
    if (CreateInfo == NULL) {
        for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i) {
            if (DlpCaptureMemberReferences[i] == Process) {
                released = DlpCaptureMemberReferences[i]; DlpCaptureMemberReferences[i] = NULL;
                DlpCaptureRosterRemove(&DlpCaptureProcessTable, &DlpCaptureRoster, i); break;
            }
        }
    } else if (acquired != NULL) {
        if (gate != NULL && gate->Closed) {
            permit = &DlpCapturePermits[gate - DlpCaptureProcessTable.Sessions];
            deny = !(permit->Armed && permit->GateGeneration == gate->Generation &&
                permit->Expires > KeQueryInterruptTime() && permit->Creator == PsGetCurrentProcess() &&
                permit->Thread == PsGetCurrentThread() &&
                CreateInfo->CreatingThreadId.UniqueProcess == PsGetCurrentProcessId() &&
                CreateInfo->CreatingThreadId.UniqueThread == PsGetCurrentThreadId());
            if (!deny) { member.State = DLP_CAPTURE_V2_PERMITTED_PENDING; member.PermitNonce = permit->Nonce; }
        }
        if (!deny) {
            index = DlpCaptureRosterAdd(&DlpCaptureProcessTable, &DlpCaptureRoster, &member);
            if (index < 0) {
                /* Open domains keep ordinary launches working but become
                 * explicitly incomplete. Closed domains deny on exhaustion. */
                deny = gate != NULL && gate->Closed;
            } else {
                if (DlpCaptureMemberReferences[index] == NULL) {
                    DlpCaptureMemberReferences[index] = acquired; acquired = NULL;
                }
                if (permit != NULL && member.PermitNonce) {
                    DlpCaptureRoster.Members[index].State = member.State;
                    DlpCaptureRoster.Members[index].PermitNonce = member.PermitNonce;
                    DlpCaptureRosterChange(&DlpCaptureProcessTable, &DlpCaptureRoster, session);
                    permit->Child = DlpCaptureRoster.Members[index]; permit->Armed = 0; permit->Consumed = 1;
                    releasedCreator = permit->Creator; releasedThread = permit->Thread;
                    permit->Creator = NULL; permit->Thread = NULL;
                }
            }
        }
        if (deny && gate != NULL && gate->DeniedCreates != ~(ULONGLONG)0) ++gate->DeniedCreates;
    }
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    if (acquired != NULL) ObDereferenceObject(acquired);
    if (released != NULL) ObDereferenceObject(released);
    if (releasedCreator != NULL) ObDereferenceObject(releasedCreator);
    if (releasedThread != NULL) ObDereferenceObject(releasedThread);
    if (deny && CreateInfo != NULL && NT_SUCCESS(CreateInfo->CreationStatus)) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    }
}

NTSTATUS
DlpCaptureProcessInitialize(VOID)
{
    NTSTATUS status;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 1, 0) != 0)
        return STATUS_ALREADY_REGISTERED;
    KeInitializeSpinLock(&DlpCaptureProcessLock);
    ExInitializeRundownProtection(&DlpCaptureProcessControlRundown);
    RtlZeroMemory(&DlpCaptureProcessTable, sizeof(DlpCaptureProcessTable));
    RtlZeroMemory(&DlpCaptureRoster, sizeof(DlpCaptureRoster));
    RtlZeroMemory(DlpCaptureMemberReferences, sizeof(DlpCaptureMemberReferences));
    RtlZeroMemory(DlpCapturePermits, sizeof(DlpCapturePermits));
    RtlZeroMemory(DlpCaptureProofs, sizeof(DlpCaptureProofs));
    RtlZeroMemory(&DlpCaptureGrantBook, sizeof(DlpCaptureGrantBook));
    status = PsSetCreateProcessNotifyRoutineEx(DlpCaptureProcessNotify, FALSE);
    if (!NT_SUCCESS(status)) {
        InterlockedExchange(&DlpCaptureProcessInitialized, 0);
        return status;
    }
    /* Callbacks may record events; control remains explicitly disabled. */
    DlpCaptureProcessTable.Registered = 1;
    InterlockedExchange(&DlpCaptureProcessInitialized, 2);
    return STATUS_SUCCESS;
}

VOID
DlpCaptureProcessEnableControl(VOID)
{
    KIRQL oldIrql;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2) return;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    if (DlpCaptureProcessTable.Registered && !DlpCaptureProcessTable.Stopping)
        DlpCaptureProcessTable.ControlEnabled = 1;
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
}

NTSTATUS
DlpCaptureProcessBeginShutdown(VOID)
{
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_RESULT result;
    LONG state = InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0);
    if (state != 2) return state == 0 ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    result = DlpCaptureProcessStopTable(&DlpCaptureProcessTable);
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    return result == DlpCaptureProcessOk ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
}

NTSTATUS
DlpCaptureProcessShutdown(VOID)
{
    NTSTATUS status;
    KIRQL oldIrql;
    BOOLEAN stopping;
    ULONG i;
    LONG state = InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0);
    if (state != 2) return state == 0 ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    stopping = DlpCaptureProcessTable.Stopping != 0;
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    if (!stopping) return STATUS_INVALID_DEVICE_STATE;
    /* The OS waits for in-flight callbacks here. This is called at unload,
     * never from a notification callback. Retain state on unregister failure. */
    status = PsSetCreateProcessNotifyRoutineEx(DlpCaptureProcessNotify, TRUE);
    if (!NT_SUCCESS(status)) return status;
    ExWaitForRundownProtectionRelease(&DlpCaptureProcessControlRundown);
    /* Both callback and control producers are drained; release references at
     * PASSIVE_LEVEL, never while holding the process spinlock. */
    for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i) {
        if (DlpCaptureMemberReferences[i] != NULL) {
            ObDereferenceObject(DlpCaptureMemberReferences[i]); DlpCaptureMemberReferences[i] = NULL;
        }
    }
    for (i = 0; i < DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
        if (DlpCapturePermits[i].Creator != NULL) ObDereferenceObject(DlpCapturePermits[i].Creator);
        if (DlpCapturePermits[i].Thread != NULL) ObDereferenceObject(DlpCapturePermits[i].Thread);
    }
    RtlZeroMemory(DlpCapturePermits, sizeof(DlpCapturePermits));
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    DlpCaptureProcessTable.Registered = 0;
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    InterlockedExchange(&DlpCaptureProcessInitialized, 0);
    return STATUS_SUCCESS;
}

NTSTATUS
DlpCaptureProcessControl(_In_ const DLP_CAPTURE_PROCESS_REQUEST *Request,
                         _Out_ DLP_CAPTURE_PROCESS_ACK *Ack)
{
    KIRQL oldIrql;
    NTSTATUS status;
    PEPROCESS anchor = NULL;
    PEPROCESS releasedCreator = NULL;
    PETHREAD releasedThread = NULL;
    DLP_CAPTURE_PROCESS_RESULT result;
    BOOLEAN anchorValid = FALSE;
    ULONG controllerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONGLONG controllerCreated = (ULONGLONG)PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
    RtlZeroMemory(Ack, sizeof(*Ack));
    if (!DlpCaptureProcessRequestValid(Request)) return STATUS_INVALID_PARAMETER;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return STATUS_DEVICE_NOT_READY;
    /* comms authenticates the live service SID + SYSTEM + exact scanner PID.
     * The controller identity here is derived, never supplied by a message. */
    if (Request->Operation == DLP_CAPTURE_PROCESS_CLOSE) {
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Request->AnchorPid, &anchor);
        if (NT_SUCCESS(status)) {
            anchorValid = (ULONGLONG)PsGetProcessCreateTimeQuadPart(anchor) == Request->AnchorCreated &&
                PsGetProcessSessionId(anchor) == Request->SessionId;
        }
        /* Keep the reference through publication, preventing PID-object reuse.
         * Exit concurrent with close can only leave an orphaned CLOSED row. */
    }
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    result = DlpCaptureProcessApply(&DlpCaptureProcessTable, Request, controllerPid,
                                    controllerCreated, anchorValid, Ack);
    if (result == DlpCaptureProcessOk && Request->Operation != DLP_CAPTURE_PROCESS_QUERY) {
        DLP_CAPTURE_PROCESS_SESSION *gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, Request->SessionId);
        DLP_CAPTURE_PERMIT *permit = &DlpCapturePermits[gate - DlpCaptureProcessTable.Sessions];
        releasedCreator = permit->Creator; releasedThread = permit->Thread;
        RtlZeroMemory(permit, sizeof(*permit));
        gate->BaselineSealed = 0;
        DlpCaptureRosterChange(&DlpCaptureProcessTable, &DlpCaptureRoster, Request->SessionId);
    }
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    if (releasedCreator != NULL) ObDereferenceObject(releasedCreator);
    if (releasedThread != NULL) ObDereferenceObject(releasedThread);
    if (anchor != NULL) ObDereferenceObject(anchor);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    switch (result) {
    case DlpCaptureProcessOk: return STATUS_SUCCESS;
    case DlpCaptureProcessStale: return STATUS_REVISION_MISMATCH;
    case DlpCaptureProcessFull: return STATUS_INSUFFICIENT_RESOURCES;
    case DlpCaptureProcessAnchorInvalid: return STATUS_INVALID_CID;
    case DlpCaptureProcessUnavailable: return STATUS_DEVICE_NOT_READY;
    case DlpCaptureProcessOverflow: return STATUS_INTEGER_OVERFLOW;
    case DlpCaptureProcessBusy: return STATUS_DEVICE_BUSY;
    default: return STATUS_INVALID_PARAMETER;
    }
}

BOOLEAN
DlpCaptureProcessGateClosed(_In_ ULONG SessionId, _In_ ULONGLONG Generation)
{
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *entry;
    BOOLEAN closed = FALSE;
    if (Generation == 0 || InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return FALSE;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    entry = DlpCaptureProcessFind(&DlpCaptureProcessTable, SessionId);
    closed = DlpCaptureProcessTable.Registered && DlpCaptureProcessTable.ControlEnabled && !DlpCaptureProcessTable.Stopping &&
        entry != NULL && entry->Closed && entry->Generation == Generation;
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return closed;
}

static VOID
DlpCaptureSnapshotV2(const DLP_CAPTURE_PROCESS_REQUEST_V2 *Request,
                     DLP_CAPTURE_PROCESS_SESSION *Gate, DLP_CAPTURE_PROCESS_REPLY_V2 *Reply)
{
    ULONG i;
    DLP_CAPTURE_PROCESS_ACK_V2 *ack = &Reply->Ack;
    DLP_CAPTURE_PERMIT *permit = Gate != NULL ? &DlpCapturePermits[Gate - DlpCaptureProcessTable.Sessions] : NULL;
    ack->Magic = DLP_CAPTURE_PROCESS_MAGIC; ack->Protocol = DLP_CAPTURE_PROCESS_PROTOCOL_V2;
    ack->Operation = Request->Operation; ack->SessionId = Request->SessionId;
    ack->EventSequence = DlpCaptureProcessTable.EventSequence;
    if (DlpCaptureRoster.Incomplete) ack->Flags |= DLP_CAPTURE_V2_ROSTER_INCOMPLETE;
    if (DlpCaptureProcessTable.SequenceExhausted || DlpCaptureRoster.Sequence == ~(ULONGLONG)0)
        ack->Flags |= DLP_CAPTURE_V2_SEQUENCE_EXHAUSTED;
    if (Gate != NULL) {
        ack->GateGeneration = Gate->Generation; ack->RosterGeneration = Gate->RosterGeneration;
        ack->ControllerPid = Gate->ControllerPid; ack->ControllerCreated = Gate->ControllerCreated;
        ack->AnchorPid = Gate->AnchorPid; ack->AnchorCreated = Gate->AnchorCreated; ack->DeniedCreates = Gate->DeniedCreates;
        if (Gate->Closed) ack->Flags |= DLP_CAPTURE_V2_GATE_CLOSED;
        if (Gate->BaselineSealed) ack->Flags |= DLP_CAPTURE_V2_BASELINE_SEALED;
        ack->Nonce = permit->Nonce;
        if (permit->Armed && permit->Expires > KeQueryInterruptTime()) ack->Flags |= DLP_CAPTURE_V2_PERMIT_ARMED;
        if (permit->Consumed) ack->Flags |= DLP_CAPTURE_V2_PERMIT_CONSUMED;
    }
    for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i)
        if (DlpCaptureRoster.Members[i].State && DlpCaptureRoster.Members[i].SessionId == Request->SessionId) ++ack->TotalMembers;
}

NTSTATUS
DlpCaptureProcessControlV2(_In_ const DLP_CAPTURE_PROCESS_REQUEST_V2 *Request,
                          _Out_ DLP_CAPTURE_PROCESS_REPLY_V2 *Reply)
{
    NTSTATUS status = STATUS_SUCCESS;
    KIRQL oldIrql;
    PEPROCESS subject = NULL, creator = NULL, releasedCreator = NULL, releasedSubject = NULL;
    PETHREAD thread = NULL, releasedThread = NULL;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    DLP_CAPTURE_PERMIT *permit;
    DLP_CAPTURE_PROCESS_MEMBER_V2 member;
    LONG index;
    ULONG i;
    RtlZeroMemory(Reply, sizeof(*Reply));
    if (!DlpCaptureRequestV2Valid(Request)) return STATUS_INVALID_PARAMETER;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return STATUS_DEVICE_NOT_READY;
    if (Request->Operation == DLP_CAPTURE_V2_BASELINE_ADD) {
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Request->SubjectPid, &subject);
        if (!NT_SUCCESS(status)) goto done;
        if ((ULONGLONG)PsGetProcessCreateTimeQuadPart(subject) != Request->SubjectCreated ||
            PsGetProcessSessionId(subject) != Request->SessionId) { status = STATUS_INVALID_CID; goto done; }
    }
    if (Request->Operation == DLP_CAPTURE_V2_REAP_EXITED) {
        HANDLE waitHandle = NULL;
        LARGE_INTEGER zeroTimeout;
        KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
        index = DlpCaptureRosterFind(&DlpCaptureRoster, Request->SubjectPid, Request->SubjectCreated);
        if (index >= 0 && DlpCaptureRoster.Members[index].SessionId == Request->SessionId && DlpCaptureMemberReferences[index] != NULL) {
            subject = DlpCaptureMemberReferences[index]; ObReferenceObject(subject);
        }
        KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
        if (subject == NULL) { status = STATUS_INVALID_CID; goto done; }
        status = ObOpenObjectByPointer(subject, OBJ_KERNEL_HANDLE, NULL, SYNCHRONIZE, *PsProcessType, KernelMode, &waitHandle);
        if (!NT_SUCCESS(status)) goto done;
        zeroTimeout.QuadPart = 0;
        status = ZwWaitForSingleObject(waitHandle, FALSE, &zeroTimeout);
        ZwClose(waitHandle);
        if (status != STATUS_SUCCESS) { if (status == STATUS_TIMEOUT) status = STATUS_DEVICE_BUSY; goto done; }
    }
    if (Request->Operation == DLP_CAPTURE_V2_PERMIT_ARM) {
        status = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Request->CreatorPid, &creator);
        if (!NT_SUCCESS(status)) goto done;
        status = PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)Request->CreatorTid, &thread);
        if (!NT_SUCCESS(status)) goto done;
        if ((ULONGLONG)PsGetProcessCreateTimeQuadPart(creator) != Request->CreatorCreated ||
            (ULONGLONG)PsGetThreadCreateTime(thread) != Request->ThreadCreated || PsGetThreadProcess(thread) != creator ||
            PsGetProcessSessionId(creator) != 0 || !DlpCaptureServiceTokenProcess(creator)) {
            status = STATUS_ACCESS_DENIED; goto done;
        }
    }
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, Request->SessionId);
    if (!DlpCaptureProcessTable.Registered || !DlpCaptureProcessTable.ControlEnabled || DlpCaptureProcessTable.Stopping) {
        status = STATUS_DEVICE_NOT_READY; goto unlock;
    }
    if (Request->Operation == DLP_CAPTURE_V2_QUERY) {
        DlpCaptureSnapshotV2(Request, gate, Reply); goto unlock;
    }
    if (gate == NULL || !gate->Closed || Request->GateGeneration != gate->Generation ||
        Request->RosterGeneration != gate->RosterGeneration) { status = STATUS_REVISION_MISMATCH; goto unlock; }
    permit = &DlpCapturePermits[gate - DlpCaptureProcessTable.Sessions];
    if (Request->Operation == DLP_CAPTURE_V2_REAP_EXITED) {
        index = DlpCaptureRosterFind(&DlpCaptureRoster, Request->SubjectPid, Request->SubjectCreated);
        if (index < 0 || DlpCaptureMemberReferences[index] != subject) { status = STATUS_INVALID_CID; goto unlock; }
        releasedSubject = DlpCaptureMemberReferences[index]; DlpCaptureMemberReferences[index] = NULL;
        DlpCaptureRosterRemove(&DlpCaptureProcessTable, &DlpCaptureRoster, (ULONG)index);
    } else if (Request->Operation == DLP_CAPTURE_V2_BASELINE_ADD) {
        RtlZeroMemory(&member, sizeof(member));
        member.Pid = Request->SubjectPid; member.Created = Request->SubjectCreated;
        member.SessionId = Request->SessionId; member.State = DLP_CAPTURE_V2_BASELINE_PENDING;
        index = DlpCaptureRosterAdd(&DlpCaptureProcessTable, &DlpCaptureRoster, &member);
        if (index < 0) { status = STATUS_INSUFFICIENT_RESOURCES; goto unlock; }
        if (DlpCaptureMemberReferences[index] == NULL) { DlpCaptureMemberReferences[index] = subject; subject = NULL; }
        gate->BaselineSealed = 0;
    } else if (Request->Operation == DLP_CAPTURE_V2_BASELINE_SEAL) {
        if (DlpCaptureRoster.Incomplete || DlpCaptureProcessTable.SequenceExhausted || permit->Armed) {
            status = STATUS_DEVICE_NOT_READY; goto unlock;
        }
        if (!DlpCaptureRosterChange(&DlpCaptureProcessTable, &DlpCaptureRoster, Request->SessionId)) {
            status = STATUS_INTEGER_OVERFLOW; goto unlock;
        }
        /* The authenticated service declares a successful complete baseline.
         * This does not bless any OS/application exclusion or mark a member safe. */
        gate->BaselineSealed = 1;
    } else if (Request->Operation == DLP_CAPTURE_V2_PERMIT_ARM) {
        if (DlpCaptureRoster.Incomplete || DlpCaptureProcessTable.SequenceExhausted ||
            (permit->Armed && permit->Expires > KeQueryInterruptTime()) || permit->Nonce == Request->Nonce) {
            status = STATUS_DEVICE_NOT_READY; goto unlock;
        }
        if (!DlpCaptureRosterChange(&DlpCaptureProcessTable, &DlpCaptureRoster, Request->SessionId)) {
            status = STATUS_INTEGER_OVERFLOW; goto unlock;
        }
        releasedCreator = permit->Creator; releasedThread = permit->Thread;
        RtlZeroMemory(permit, sizeof(*permit));
        permit->Creator = creator; creator = NULL; permit->Thread = thread; thread = NULL;
        permit->GateGeneration = gate->Generation; permit->Nonce = Request->Nonce;
        permit->Expires = KeQueryInterruptTime() + (ULONGLONG)Request->TtlMs * 10000;
        permit->Armed = 1;
    } else if (Request->Operation == DLP_CAPTURE_V2_PERMIT_CANCEL || Request->Operation == DLP_CAPTURE_V2_PERMIT_QUERY) {
        if (permit->Nonce != Request->Nonce) { status = STATUS_REVISION_MISMATCH; goto unlock; }
        if (Request->Operation == DLP_CAPTURE_V2_PERMIT_CANCEL) {
            releasedCreator = permit->Creator; releasedThread = permit->Thread;
            permit->Creator = NULL; permit->Thread = NULL; permit->Armed = 0;
            if (!DlpCaptureRosterChange(&DlpCaptureProcessTable, &DlpCaptureRoster, Request->SessionId)) {
                status = STATUS_INTEGER_OVERFLOW; goto unlock;
            }
        }
    }
    DlpCaptureSnapshotV2(Request, gate, Reply);
    if (Request->Operation == DLP_CAPTURE_V2_ENUMERATE) {
        for (i = Request->Cursor; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i) {
            if (DlpCaptureRoster.Members[i].State && DlpCaptureRoster.Members[i].SessionId == Request->SessionId) {
                Reply->Members[Reply->Ack.Returned++] = DlpCaptureRoster.Members[i];
                if (Reply->Ack.Returned == Request->Count) { ++i; break; }
            }
        }
        Reply->Ack.NextCursor = i;
    } else if (Request->Operation == DLP_CAPTURE_V2_PERMIT_QUERY && permit->Consumed) {
        Reply->Members[0] = permit->Child; Reply->Ack.Returned = 1;
    }
unlock:
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
done:
    if (subject != NULL) ObDereferenceObject(subject);
    if (creator != NULL) ObDereferenceObject(creator);
    if (thread != NULL) ObDereferenceObject(thread);
    if (releasedCreator != NULL) ObDereferenceObject(releasedCreator);
    if (releasedThread != NULL) ObDereferenceObject(releasedThread);
    if (releasedSubject != NULL) ObDereferenceObject(releasedSubject);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return status;
}

static BOOLEAN DlpCaptureReaderLiveLocked(PEPROCESS Reader, ULONG SessionId)
{
    LONG i = DlpCaptureRosterFind(&DlpCaptureRoster, (ULONG)(ULONG_PTR)PsGetProcessId(Reader),
                                 (ULONGLONG)PsGetProcessCreateTimeQuadPart(Reader));
    return i >= 0 && DlpCaptureRoster.Members[i].SessionId == SessionId && DlpCaptureMemberReferences[i] == Reader;
}
static BOOLEAN DlpCaptureDomainActiveLocked(DLP_CAPTURE_PROCESS_SESSION *Gate, DLP_CAPTURE_DOMAIN_PROOF *Proof, ULONG Epoch)
{
    return Gate != NULL && Proof->Active && Proof->PolicyEpoch == Epoch &&
        Proof->AnchorPid == Gate->AnchorPid && Proof->AnchorCreated == Gate->AnchorCreated &&
        DlpCaptureRosterFind(&DlpCaptureRoster, Proof->AnchorPid, Proof->AnchorCreated) >= 0 &&
        (ULONG)InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) == Epoch &&
        InterlockedCompareExchange(&gDlpData.CaptureMode, 0, 0) == 2 &&
        InterlockedCompareExchange(&gDlpData.CaptureMaintenance, 0, 0) == 0;
}
static BOOLEAN DlpCaptureCoverageLocked(DLP_CAPTURE_PROCESS_SESSION *Gate, DLP_CAPTURE_DOMAIN_PROOF *Proof, ULONG Epoch)
{
    DLP_CAPTURE_PERMIT *permit;
    if (!DlpCaptureDomainActiveLocked(Gate, Proof, Epoch)) return FALSE;
    permit = &DlpCapturePermits[Gate - DlpCaptureProcessTable.Sessions];
    return Gate->Closed && Gate->BaselineSealed && !DlpCaptureRoster.Incomplete &&
        !DlpCaptureProcessTable.SequenceExhausted && !permit->Armed &&
        Proof->GateGeneration == Gate->Generation && Proof->RosterGeneration == Gate->RosterGeneration &&
        Proof->Expires > KeQueryInterruptTime();
}
static DLP_CAPTURE_READER_GRANT *DlpCaptureFindGrantLocked(const DLP_CAPTURE_GRANT_TOKEN *Token)
{
    ULONG i;
    for (i = 0; i < DLP_CAPTURE_GRANTS; ++i) {
        DLP_CAPTURE_READER_GRANT *g = &DlpCaptureGrantBook.Grants[i];
        if (g->Identity.GrantId == Token->GrantId && g->Identity.ReaderPid == Token->ReaderPid &&
            g->Identity.ReaderCreated == Token->ReaderCreated && g->Identity.SessionId == Token->SessionId &&
            g->Identity.PolicyEpoch == Token->PolicyEpoch && g->Identity.GateGeneration == Token->GateGeneration &&
            g->Identity.RosterGeneration == Token->RosterGeneration) return g;
    }
    return NULL;
}
BOOLEAN DlpCaptureActivationReady(_In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch)
{
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    BOOLEAN ready = FALSE;
    ULONG session = PsGetProcessSessionId(Reader);
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return FALSE;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, session);
    if (gate != NULL && !DlpCaptureProcessTable.Stopping && DlpCaptureReaderLiveLocked(Reader, session))
        ready = DlpCaptureDomainActiveLocked(gate, &DlpCaptureProofs[gate - DlpCaptureProcessTable.Sessions], PolicyEpoch);
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return ready;
}
NTSTATUS DlpCaptureGrantAcquire(_In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch, _Out_ DLP_CAPTURE_GRANT_TOKEN *Token)
{
    NTSTATUS status = STATUS_DEVICE_NOT_READY;
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    DLP_CAPTURE_DOMAIN_PROOF *proof;
    ULONG i, session = PsGetProcessSessionId(Reader);
    RtlZeroMemory(Token, sizeof(*Token));
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return status;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, session);
    if (gate == NULL || DlpCaptureProcessTable.Stopping || !DlpCaptureReaderLiveLocked(Reader, session)) goto unlockGrant;
    proof = &DlpCaptureProofs[gate - DlpCaptureProcessTable.Sessions];
    if (!DlpCaptureCoverageLocked(gate, proof, PolicyEpoch)) goto unlockGrant;
    for (i = 0; i < DLP_CAPTURE_GRANTS; ++i) {
        DLP_CAPTURE_READER_GRANT *grant = &DlpCaptureGrantBook.Grants[i];
        if (grant->Identity.GrantId && grant->Identity.ReaderPid == (ULONG)(ULONG_PTR)PsGetProcessId(Reader) &&
            grant->Identity.ReaderCreated == (ULONGLONG)PsGetProcessCreateTimeQuadPart(Reader) &&
            grant->Identity.SessionId == session && grant->Identity.PolicyEpoch == PolicyEpoch &&
            grant->Identity.GateGeneration == gate->Generation && grant->Identity.RosterGeneration == gate->RosterGeneration &&
            grant->ProofId == proof->ProofId && grant->PolicyRevision == proof->PolicyRevision && grant->Expires > KeQueryInterruptTime()) {
            status = DlpCaptureReservationAcquire(&DlpCaptureGrantBook, gate, grant, Token) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
    }
unlockGrant:
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return status;
}
NTSTATUS DlpCaptureGrantCommit(_Inout_ DLP_CAPTURE_GRANT_TOKEN *Token, _In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch)
{
    NTSTATUS status = STATUS_DEVICE_NOT_READY;
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    DLP_CAPTURE_DOMAIN_PROOF *proof;
    DLP_CAPTURE_READER_GRANT *grant;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return status;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, Token->SessionId);
    if (gate == NULL || DlpCaptureProcessTable.Stopping || Token->PolicyEpoch != PolicyEpoch ||
        Token->ReaderPid != (ULONG)(ULONG_PTR)PsGetProcessId(Reader) ||
        Token->ReaderCreated != (ULONGLONG)PsGetProcessCreateTimeQuadPart(Reader) ||
        !DlpCaptureReaderLiveLocked(Reader, Token->SessionId) || DlpCaptureReservationFind(&DlpCaptureGrantBook, Token) < 0) goto unlockCommit;
    proof = &DlpCaptureProofs[gate - DlpCaptureProcessTable.Sessions];
    grant = DlpCaptureFindGrantLocked(Token);
    if (grant != NULL && grant->Expires > KeQueryInterruptTime() && grant->ProofId == proof->ProofId &&
        grant->PolicyRevision == proof->PolicyRevision && DlpCaptureCoverageLocked(gate, proof, PolicyEpoch) &&
        DlpCaptureReservationFinish(&DlpCaptureGrantBook, gate, Token, TRUE)) status = STATUS_SUCCESS;
unlockCommit:
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return status;
}
VOID DlpCaptureGrantCancel(_Inout_ DLP_CAPTURE_GRANT_TOKEN *Token)
{
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, Token->SessionId);
    DlpCaptureReservationFinish(&DlpCaptureGrantBook, gate, Token, FALSE);
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
}

/* These receipts are authenticated service assertions, not kernel-generated
 * evidence that a graphics path is covered. A closed process gate alone must
 * never call this API or produce one of these receipts. */
NTSTATUS DlpCaptureProofControl(_In_ const DLP_CAPTURE_PROOF_REQUEST *Request,
                                _Out_ DLP_CAPTURE_PROOF_ACK *Ack)
{
    NTSTATUS status = STATUS_SUCCESS;
    KIRQL oldIrql;
    DLP_CAPTURE_PROCESS_SESSION *gate;
    DLP_CAPTURE_DOMAIN_PROOF *proof;
    DLP_CAPTURE_READER_GRANT *grant = NULL;
    ULONG i;
    LONG member;
    ULONGLONG now, grantId = 0;
    RtlZeroMemory(Ack, sizeof(*Ack));
    if (!DlpCaptureProofRequestValid(Request)) return STATUS_INVALID_PARAMETER;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return STATUS_DEVICE_NOT_READY;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    gate = DlpCaptureProcessFind(&DlpCaptureProcessTable, Request->SessionId);
    if (!DlpCaptureProcessTable.Registered || !DlpCaptureProcessTable.ControlEnabled || DlpCaptureProcessTable.Stopping) {
        status = STATUS_DEVICE_NOT_READY; goto unlockProof;
    }
    if (Request->Operation == DLP_CAPTURE_PROOF_QUERY) {
        Ack->Magic = DLP_CAPTURE_PROOF_MAGIC; Ack->Protocol = DLP_CAPTURE_PROOF_PROTOCOL;
        Ack->Operation = Request->Operation; Ack->SessionId = Request->SessionId;
        Ack->PolicyEpoch = (ULONG)InterlockedCompareExchange(&gDlpData.Epoch, 0, 0);
        if (gate != NULL) {
            proof = &DlpCaptureProofs[gate - DlpCaptureProcessTable.Sessions];
            Ack->GateGeneration = gate->Generation; Ack->RosterGeneration = gate->RosterGeneration;
            Ack->ProofId = proof->ProofId; Ack->PolicyRevision = proof->PolicyRevision;
            if (DlpCaptureDomainActiveLocked(gate, proof, Ack->PolicyEpoch)) Ack->Flags |= DLP_CAPTURE_PROOF_ACTIVE;
            if (DlpCaptureCoverageLocked(gate, proof, Ack->PolicyEpoch)) Ack->Flags |= DLP_CAPTURE_PROOF_COVERAGE_CURRENT;
            if (gate->Exposed) Ack->Flags |= DLP_CAPTURE_PROOF_EXPOSED;
            if (gate->PendingCommits) Ack->Flags |= DLP_CAPTURE_PROOF_PENDING;
        }
        goto unlockProof;
    }
    if (gate == NULL || gate->Generation != Request->GateGeneration || gate->RosterGeneration != Request->RosterGeneration) {
        status = STATUS_REVISION_MISMATCH; goto unlockProof;
    }
    proof = &DlpCaptureProofs[gate - DlpCaptureProcessTable.Sessions];
    now = KeQueryInterruptTime();
    if (Request->Operation == DLP_CAPTURE_PROOF_ACTIVATE) {
        if (!gate->Closed || !gate->BaselineSealed || DlpCaptureRoster.Incomplete || DlpCaptureProcessTable.SequenceExhausted ||
            DlpCapturePermits[gate - DlpCaptureProcessTable.Sessions].Armed ||
            DlpCaptureRosterFind(&DlpCaptureRoster, gate->AnchorPid, gate->AnchorCreated) < 0 ||
            (ULONG)InterlockedCompareExchange(&gDlpData.Epoch, 0, 0) != Request->PolicyEpoch ||
            InterlockedCompareExchange(&gDlpData.CaptureMode, 0, 0) != 2 ||
            InterlockedCompareExchange(&gDlpData.CaptureMaintenance, 0, 0) != 0) {
            status = STATUS_DEVICE_NOT_READY; goto unlockProof;
        }
        proof->ProofId = Request->ProofId; proof->PolicyRevision = Request->PolicyRevision;
        proof->GateGeneration = gate->Generation; proof->RosterGeneration = gate->RosterGeneration;
        proof->Expires = now + (ULONGLONG)Request->TtlMs * 10000;
        proof->PolicyEpoch = Request->PolicyEpoch; proof->AnchorPid = gate->AnchorPid;
        proof->AnchorCreated = gate->AnchorCreated; proof->Active = 1;
    } else {
        if (!proof->Active || proof->ProofId != Request->ProofId || proof->PolicyRevision != Request->PolicyRevision ||
            proof->PolicyEpoch != Request->PolicyEpoch) { status = STATUS_REVISION_MISMATCH; goto unlockProof; }
        if (Request->Operation == DLP_CAPTURE_PROOF_REVOKE) {
            RtlZeroMemory(proof, sizeof(*proof));
            for (i = 0; i < DLP_CAPTURE_GRANTS; ++i)
                if (DlpCaptureGrantBook.Grants[i].Identity.SessionId == Request->SessionId)
                    RtlZeroMemory(&DlpCaptureGrantBook.Grants[i], sizeof(DlpCaptureGrantBook.Grants[i]));
        } else {
            if (!DlpCaptureCoverageLocked(gate, proof, Request->PolicyEpoch) ||
                proof->GateGeneration != Request->GateGeneration || proof->RosterGeneration != Request->RosterGeneration) {
                status = STATUS_DEVICE_NOT_READY; goto unlockProof;
            }
            member = DlpCaptureRosterFind(&DlpCaptureRoster, Request->ReaderPid, Request->ReaderCreated);
            if (member < 0 || DlpCaptureRoster.Members[member].SessionId != Request->SessionId ||
                DlpCaptureMemberReferences[member] == NULL) { status = STATUS_INVALID_CID; goto unlockProof; }
            for (i = 0; i < DLP_CAPTURE_GRANTS; ++i) {
                DLP_CAPTURE_READER_GRANT *candidate = &DlpCaptureGrantBook.Grants[i];
                if (!candidate->Identity.GrantId || candidate->Expires <= now) { grant = candidate; break; }
            }
            if (grant == NULL || DlpCaptureGrantBook.GrantSequence == ~(ULONGLONG)0) {
                status = STATUS_INSUFFICIENT_RESOURCES; goto unlockProof;
            }
            RtlZeroMemory(grant, sizeof(*grant));
            grantId = ++DlpCaptureGrantBook.GrantSequence;
            grant->Identity.GrantId = grantId; grant->Identity.GateGeneration = gate->Generation;
            grant->Identity.RosterGeneration = gate->RosterGeneration; grant->Identity.PolicyEpoch = Request->PolicyEpoch;
            grant->Identity.SessionId = Request->SessionId; grant->Identity.ReaderPid = Request->ReaderPid;
            grant->Identity.ReaderCreated = Request->ReaderCreated; grant->ProofId = Request->ProofId;
            grant->PolicyRevision = Request->PolicyRevision; grant->Expires = now + (ULONGLONG)Request->TtlMs * 10000;
            if (grant->Expires > proof->Expires) grant->Expires = proof->Expires;
        }
    }
    Ack->Magic = DLP_CAPTURE_PROOF_MAGIC; Ack->Protocol = DLP_CAPTURE_PROOF_PROTOCOL;
    Ack->Operation = Request->Operation; Ack->SessionId = Request->SessionId;
    Ack->GateGeneration = gate->Generation; Ack->RosterGeneration = gate->RosterGeneration;
    Ack->ProofId = Request->ProofId; Ack->PolicyRevision = Request->PolicyRevision;
    Ack->PolicyEpoch = Request->PolicyEpoch; Ack->GrantId = grantId;
    if (DlpCaptureDomainActiveLocked(gate, proof, Request->PolicyEpoch)) Ack->Flags |= DLP_CAPTURE_PROOF_ACTIVE;
    if (gate->Exposed) Ack->Flags |= DLP_CAPTURE_PROOF_EXPOSED;
    if (gate->PendingCommits) Ack->Flags |= DLP_CAPTURE_PROOF_PENDING;
    if (DlpCaptureCoverageLocked(gate, proof, Request->PolicyEpoch)) Ack->Flags |= DLP_CAPTURE_PROOF_COVERAGE_CURRENT;
    if (grantId) Ack->Flags |= DLP_CAPTURE_PROOF_GRANT_CURRENT;
unlockProof:
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
    return status;
}

VOID DlpCaptureInvalidateProofs(VOID)
{
    KIRQL oldIrql;
    if (InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    RtlZeroMemory(DlpCaptureProofs, sizeof(DlpCaptureProofs));
    RtlZeroMemory(DlpCaptureGrantBook.Grants, sizeof(DlpCaptureGrantBook.Grants));
    /* Reservations remain cancellable; exposed sessions remain closed. */
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
}

VOID DlpCaptureProcessMaintenanceOff(VOID)
{
    KIRQL oldIrql;
    ULONG i;
    if (InterlockedCompareExchange(&gDlpData.CaptureMode, 0, 0) != 0 ||
        InterlockedCompareExchange(&gDlpData.CaptureMaintenance, 0, 0) != 1 ||
        InterlockedCompareExchange(&DlpCaptureProcessInitialized, 0, 0) != 2 ||
        !ExAcquireRundownProtection(&DlpCaptureProcessControlRundown)) return;
    KeAcquireSpinLock(&DlpCaptureProcessLock, &oldIrql);
    RtlZeroMemory(DlpCaptureProofs, sizeof(DlpCaptureProofs));
    RtlZeroMemory(DlpCaptureGrantBook.Grants, sizeof(DlpCaptureGrantBook.Grants));
    RtlZeroMemory(DlpCaptureGrantBook.Reservations, sizeof(DlpCaptureGrantBook.Reservations));
    for (i = 0; i < DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
        DlpCaptureProcessTable.Sessions[i].PendingCommits = 0;
        DlpCaptureProcessTable.Sessions[i].Exposed = 0;
    }
    /* Preserve every monotonic counter and closed gate. Explicit authorized
     * Open is still required; stale pre-maintenance tokens cannot replay. */
    KeReleaseSpinLock(&DlpCaptureProcessLock, oldIrql);
    ExReleaseRundownProtection(&DlpCaptureProcessControlRundown);
}
