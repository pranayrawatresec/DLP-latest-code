#ifndef DLP_CAPTURE_PROCESS_H
#define DLP_CAPTURE_PROCESS_H

/* Capture-domain process gate. The CapP ABI reports a launch restriction only.
 * It NEVER certifies existing-process coverage or authorizes document reads.
 * A callback that admitted a process before Close may still be completing
 * startup after Close's ACK. Protocol 1 cannot settle that case. */
#define DLP_CAPTURE_PROCESS_MAGIC 0x50706143u
#define DLP_CAPTURE_PROCESS_PROTOCOL 1u
#define DLP_CAPTURE_PROCESS_SESSIONS 64u
#define DLP_CAPTURE_PROCESS_QUERY 0u
#define DLP_CAPTURE_PROCESS_CLOSE 1u
#define DLP_CAPTURE_PROCESS_OPEN 2u
#define DLP_CAPTURE_PROCESS_REGISTERED 1u
#define DLP_CAPTURE_PROCESS_CLOSED 2u
#define DLP_CAPTURE_PROCESS_SETTLING_UNVERIFIED 4u
#define DLP_CAPTURE_PROCESS_SEQUENCE_EXHAUSTED 8u

typedef struct _DLP_CAPTURE_PROCESS_REQUEST {
    ULONG Magic, Protocol, Operation, SessionId;
    ULONG AnchorPid, Reserved;
    ULONGLONG ExpectedGeneration, AnchorCreated;
} DLP_CAPTURE_PROCESS_REQUEST;

typedef struct _DLP_CAPTURE_PROCESS_ACK {
    ULONG Magic, Protocol, Flags, SessionId;
    ULONGLONG Generation;
    ULONG AnchorPid, ControllerPid;
    ULONGLONG AnchorCreated, ControllerCreated, DeniedCreates, EventSequence;
} DLP_CAPTURE_PROCESS_ACK;

/* Protocol 2 inventories identities and authorizes exactly one creator thread.
 * BASELINE_SEALED is an authenticated service assertion about a complete process
 * snapshot UNION the kernel callback roster. It never proves capture coverage. */
#define DLP_CAPTURE_PROCESS_PROTOCOL_V2 2u
#define DLP_CAPTURE_PROCESS_MEMBERS 2048u
#define DLP_CAPTURE_PROCESS_PAGE 32u
#define DLP_CAPTURE_V2_QUERY 0u
#define DLP_CAPTURE_V2_BASELINE_ADD 1u
#define DLP_CAPTURE_V2_BASELINE_SEAL 2u
#define DLP_CAPTURE_V2_ENUMERATE 3u
#define DLP_CAPTURE_V2_PERMIT_ARM 4u
#define DLP_CAPTURE_V2_PERMIT_CANCEL 5u
#define DLP_CAPTURE_V2_PERMIT_QUERY 6u
#define DLP_CAPTURE_V2_REAP_EXITED 7u
#define DLP_CAPTURE_V2_GATE_CLOSED 1u
#define DLP_CAPTURE_V2_BASELINE_SEALED 2u
#define DLP_CAPTURE_V2_ROSTER_INCOMPLETE 4u
#define DLP_CAPTURE_V2_PERMIT_ARMED 8u
#define DLP_CAPTURE_V2_PERMIT_CONSUMED 16u
#define DLP_CAPTURE_V2_SEQUENCE_EXHAUSTED 32u
#define DLP_CAPTURE_V2_OBSERVED_PENDING 1u
#define DLP_CAPTURE_V2_BASELINE_PENDING 2u
#define DLP_CAPTURE_V2_PERMITTED_PENDING 3u
typedef struct _DLP_CAPTURE_PROCESS_REQUEST_V2 {
    ULONG Magic, Protocol, Operation, SessionId;
    ULONGLONG GateGeneration, RosterGeneration, Nonce;
    ULONG SubjectPid, CreatorPid, CreatorTid, Flags;
    ULONGLONG SubjectCreated, CreatorCreated, ThreadCreated;
    ULONG Cursor, Count, TtlMs, Reserved;
} DLP_CAPTURE_PROCESS_REQUEST_V2;
typedef struct _DLP_CAPTURE_PROCESS_ACK_V2 {
    ULONG Magic, Protocol, Operation, SessionId;
    ULONGLONG GateGeneration, RosterGeneration, EventSequence, Nonce;
    ULONG Flags, TotalMembers, Returned, NextCursor;
    ULONGLONG ControllerCreated, DeniedCreates;
    ULONG ControllerPid, AnchorPid;
    ULONGLONG AnchorCreated;
} DLP_CAPTURE_PROCESS_ACK_V2;
typedef struct _DLP_CAPTURE_PROCESS_MEMBER_V2 {
    ULONG Pid, SessionId, State, CreatorPid;
    ULONGLONG Created, AdmittedSequence, ExitedSequence, PermitNonce;
    ULONG CreatorTid, Reserved;
    ULONGLONG CreatorCreated;
} DLP_CAPTURE_PROCESS_MEMBER_V2;
typedef struct _DLP_CAPTURE_PROCESS_REPLY_V2 {
    DLP_CAPTURE_PROCESS_ACK_V2 Ack;
    DLP_CAPTURE_PROCESS_MEMBER_V2 Members[DLP_CAPTURE_PROCESS_PAGE];
} DLP_CAPTURE_PROCESS_REPLY_V2;
typedef struct _DLP_CAPTURE_GRANT_TOKEN {
    ULONGLONG GrantId, GateGeneration, RosterGeneration;
    ULONG PolicyEpoch, SessionId, ReaderPid, Reserved;
    ULONGLONG ReaderCreated;
    ULONGLONG ReservationId;
} DLP_CAPTURE_GRANT_TOKEN;
#define DLP_CAPTURE_PROOF_MAGIC 0x47706143u
#define DLP_CAPTURE_PROOF_PROTOCOL 1u
#define DLP_CAPTURE_PROOF_ACTIVATE 0u
#define DLP_CAPTURE_PROOF_REGISTER 1u
#define DLP_CAPTURE_PROOF_REVOKE 2u
#define DLP_CAPTURE_PROOF_QUERY 3u
#define DLP_CAPTURE_PROOF_ACTIVE 1u
#define DLP_CAPTURE_PROOF_EXPOSED 2u
#define DLP_CAPTURE_PROOF_PENDING 4u
#define DLP_CAPTURE_PROOF_COVERAGE_CURRENT 8u
#define DLP_CAPTURE_PROOF_GRANT_CURRENT 16u
/* CapG is a separate authenticated service assertion. ACTIVATE requires real
 * fresh-domain/capture proof produced by the coordinator, not a CapP ACK.
 * QUERY has zero input fields except magic/protocol/operation/session and
 * returns the actual kernel policy epoch. Registration alone cannot release
 * bytes: a read must acquire and commit its exact reader reservation. */
typedef struct _DLP_CAPTURE_PROOF_REQUEST {
    ULONG Magic, Protocol, Operation, SessionId;
    ULONGLONG GateGeneration, RosterGeneration, ProofId, PolicyRevision;
    ULONG PolicyEpoch, ReaderPid, TtlMs, Reserved;
    ULONGLONG ReaderCreated;
} DLP_CAPTURE_PROOF_REQUEST;
typedef struct _DLP_CAPTURE_PROOF_ACK {
    ULONG Magic, Protocol, Operation, SessionId;
    ULONGLONG GateGeneration, RosterGeneration, ProofId, PolicyRevision, GrantId;
    ULONG Flags, PolicyEpoch;
} DLP_CAPTURE_PROOF_ACK;

#ifdef _KERNEL_MODE
NTSTATUS DlpCaptureProcessInitialize(VOID);
/* Publish only after every fallible DriverEntry step has succeeded. */
VOID DlpCaptureProcessEnableControl(VOID);
/* Atomically disallows future Close operations; fails without changes while
 * any session is closed. Call before beginning any driver unload teardown. */
NTSTATUS DlpCaptureProcessBeginShutdown(VOID);
/* Call only after a successful BeginShutdown; returns failure on misuse or
 * unregister failure so the caller cannot silently unload a live callback. */
NTSTATUS DlpCaptureProcessShutdown(VOID);
NTSTATUS DlpCaptureProcessControl(_In_ const DLP_CAPTURE_PROCESS_REQUEST *Request,
                                 _Out_ DLP_CAPTURE_PROCESS_ACK *Ack);
NTSTATUS DlpCaptureProcessControlV2(_In_ const DLP_CAPTURE_PROCESS_REQUEST_V2 *Request,
                                   _Out_ DLP_CAPTURE_PROCESS_REPLY_V2 *Reply);
/* Shared token check; callers separately bind the exact live scanner PID. */
BOOLEAN DlpCaptureServiceTokenProcess(_In_ PEPROCESS Process);
BOOLEAN DlpCaptureActivationReady(_In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch);
/* Acquire at PASSIVE_LEVEL; commit at <=APC_LEVEL while the file gate holds
 * CaptureLock shared. Lock order is CaptureLock -> process spinlock only. */
NTSTATUS DlpCaptureGrantAcquire(_In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch, _Out_ DLP_CAPTURE_GRANT_TOKEN *Token);
/* Failure leaves the reservation owned by the caller, which must Cancel. */
NTSTATUS DlpCaptureGrantCommit(_Inout_ DLP_CAPTURE_GRANT_TOKEN *Token, _In_ PEPROCESS Reader, _In_ ULONG PolicyEpoch);
/* Nonpaged, no I/O/wait/object dereference, safe through DISPATCH_LEVEL. */
VOID DlpCaptureGrantCancel(_Inout_ DLP_CAPTURE_GRANT_TOKEN *Token);
NTSTATUS DlpCaptureProofControl(_In_ const DLP_CAPTURE_PROOF_REQUEST *Request, _Out_ DLP_CAPTURE_PROOF_ACK *Ack);
/* Explicit durable Off only, PASSIVE_LEVEL with no policy/filesystem locks. */
VOID DlpCaptureProcessMaintenanceOff(VOID);
/* Nonblocking <=DISPATCH_LEVEL; caller bumps policy epoch to reject old proofs.
 * Never clears closed/exposed/pending holds. */
VOID DlpCaptureInvalidateProofs(VOID);
/* This is a gate-generation check, NOT an admission/containment proof. */
BOOLEAN DlpCaptureProcessGateClosed(_In_ ULONG SessionId, _In_ ULONGLONG Generation);
#endif
#endif
