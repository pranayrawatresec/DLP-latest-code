#ifndef DLP_CAPTURE_PROCESS_STATE_H
#define DLP_CAPTURE_PROCESS_STATE_H
#include "capture_process.h"

/* Nonpaged, bounded state. Production callers hold the component's own
 * spinlock. No function in this header allocates, performs I/O, or waits. */
typedef struct _DLP_CAPTURE_PROCESS_SESSION {
    ULONG SessionId, AnchorPid, ControllerPid, Closed;
    ULONGLONG Generation, AnchorCreated, ControllerCreated, DeniedCreates;
    ULONGLONG RosterGeneration;
    ULONG BaselineSealed;
    ULONG PendingCommits, Exposed;
} DLP_CAPTURE_PROCESS_SESSION;
typedef struct _DLP_CAPTURE_PROCESS_TABLE {
    ULONG Registered, ControlEnabled, Stopping, SequenceExhausted;
    ULONGLONG Generation, EventSequence;
    DLP_CAPTURE_PROCESS_SESSION Sessions[DLP_CAPTURE_PROCESS_SESSIONS];
} DLP_CAPTURE_PROCESS_TABLE;
typedef enum _DLP_CAPTURE_PROCESS_RESULT {
    DlpCaptureProcessOk = 0,
    DlpCaptureProcessInvalid,
    DlpCaptureProcessStale,
    DlpCaptureProcessFull,
    DlpCaptureProcessAnchorInvalid,
    DlpCaptureProcessUnavailable,
    DlpCaptureProcessOverflow,
    DlpCaptureProcessBusy
} DLP_CAPTURE_PROCESS_RESULT;

static __inline BOOLEAN
DlpCaptureProcessRequestValid(const DLP_CAPTURE_PROCESS_REQUEST *Request)
{
    if (Request == NULL || Request->Magic != DLP_CAPTURE_PROCESS_MAGIC ||
        Request->Protocol != DLP_CAPTURE_PROCESS_PROTOCOL || Request->Reserved != 0 ||
        Request->SessionId == 0 || Request->SessionId == 0xffffffffu ||
        Request->Operation > DLP_CAPTURE_PROCESS_OPEN) return FALSE;
    if (Request->Operation == DLP_CAPTURE_PROCESS_QUERY) {
        return Request->AnchorPid == 0 && Request->AnchorCreated == 0 && Request->ExpectedGeneration == 0;
    }
    if (Request->AnchorPid <= 4 || Request->AnchorCreated == 0) return FALSE;
    return Request->Operation != DLP_CAPTURE_PROCESS_OPEN || Request->ExpectedGeneration != 0;
}

static __inline DLP_CAPTURE_PROCESS_SESSION *
DlpCaptureProcessFind(DLP_CAPTURE_PROCESS_TABLE *Table, ULONG SessionId)
{
    ULONG i;
    for (i = 0; i < DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
        if (Table->Sessions[i].SessionId == SessionId) return &Table->Sessions[i];
    }
    return NULL;
}

static __inline VOID
DlpCaptureProcessSnapshot(DLP_CAPTURE_PROCESS_TABLE *Table, ULONG SessionId,
                          DLP_CAPTURE_PROCESS_ACK *Ack)
{
    DLP_CAPTURE_PROCESS_SESSION *entry = DlpCaptureProcessFind(Table, SessionId);
    RtlZeroMemory(Ack, sizeof(*Ack));
    Ack->Magic = DLP_CAPTURE_PROCESS_MAGIC;
    Ack->Protocol = DLP_CAPTURE_PROCESS_PROTOCOL;
    Ack->SessionId = SessionId;
    Ack->EventSequence = Table->EventSequence;
    if (Table->Registered && !Table->Stopping) Ack->Flags |= DLP_CAPTURE_PROCESS_REGISTERED;
    if (Table->SequenceExhausted) Ack->Flags |= DLP_CAPTURE_PROCESS_SEQUENCE_EXHAUSTED;
    if (entry != NULL) {
        if (entry->Closed) Ack->Flags |= DLP_CAPTURE_PROCESS_CLOSED | DLP_CAPTURE_PROCESS_SETTLING_UNVERIFIED;
        Ack->Generation = entry->Generation;
        Ack->AnchorPid = entry->AnchorPid;
        Ack->AnchorCreated = entry->AnchorCreated;
        Ack->ControllerPid = entry->ControllerPid;
        Ack->ControllerCreated = entry->ControllerCreated;
        Ack->DeniedCreates = entry->DeniedCreates;
    }
}

static __inline DLP_CAPTURE_PROCESS_RESULT
DlpCaptureProcessApply(DLP_CAPTURE_PROCESS_TABLE *Table,
                       const DLP_CAPTURE_PROCESS_REQUEST *Request,
                       ULONG ControllerPid, ULONGLONG ControllerCreated,
                       BOOLEAN AnchorValidated, DLP_CAPTURE_PROCESS_ACK *Ack)
{
    DLP_CAPTURE_PROCESS_SESSION *entry;
    ULONG i;
    if (!DlpCaptureProcessRequestValid(Request) || ControllerPid <= 4 || ControllerCreated == 0)
        return DlpCaptureProcessInvalid;
    if (!Table->Registered || !Table->ControlEnabled || Table->Stopping) return DlpCaptureProcessUnavailable;
    entry = DlpCaptureProcessFind(Table, Request->SessionId);
    if (Request->Operation == DLP_CAPTURE_PROCESS_QUERY) {
        DlpCaptureProcessSnapshot(Table, Request->SessionId, Ack);
        return DlpCaptureProcessOk;
    }
    if (Request->ExpectedGeneration != (entry != NULL ? entry->Generation : 0))
        return DlpCaptureProcessStale;
    if (Table->Generation == ~(ULONGLONG)0) return DlpCaptureProcessOverflow;
    if (Request->Operation == DLP_CAPTURE_PROCESS_OPEN) {
        if (entry == NULL || !entry->Closed) return DlpCaptureProcessStale;
        if (entry->PendingCommits || entry->Exposed) return DlpCaptureProcessBusy;
        if (entry == NULL || entry->AnchorPid != Request->AnchorPid ||
            entry->AnchorCreated != Request->AnchorCreated) return DlpCaptureProcessAnchorInvalid;
        ++Table->Generation;
        /* Keep a tombstone and provenance so an old ExpectedGeneration cannot
         * close this session after an intervening authenticated Open. */
        entry->Generation = Table->Generation;
        entry->Closed = 0;
        DlpCaptureProcessSnapshot(Table, Request->SessionId, Ack);
        return DlpCaptureProcessOk;
    }
    if (!AnchorValidated) return DlpCaptureProcessAnchorInvalid;
    if (entry == NULL) {
        for (i = 0; i < DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
            if (Table->Sessions[i].SessionId == 0) { entry = &Table->Sessions[i]; break; }
        }
        if (entry == NULL) return DlpCaptureProcessFull;
    }
    ++Table->Generation;
    entry->SessionId = Request->SessionId;
    entry->Closed = 1;
    entry->AnchorPid = Request->AnchorPid;
    entry->AnchorCreated = Request->AnchorCreated;
    entry->ControllerPid = ControllerPid;
    entry->ControllerCreated = ControllerCreated;
    entry->Generation = Table->Generation;
    entry->BaselineSealed = 0;
    DlpCaptureProcessSnapshot(Table, Request->SessionId, Ack);
    return DlpCaptureProcessOk;
}

static __inline BOOLEAN
DlpCaptureProcessRecordEvent(DLP_CAPTURE_PROCESS_TABLE *Table, ULONG SessionId)
{
    if (SessionId == 0 || SessionId == 0xffffffffu) return FALSE;
    if (Table->EventSequence == ~(ULONGLONG)0) Table->SequenceExhausted = 1;
    else ++Table->EventSequence;
    return TRUE;
}
static __inline BOOLEAN
DlpCaptureProcessObserve(DLP_CAPTURE_PROCESS_TABLE *Table, ULONG SessionId, BOOLEAN Creating)
{
    DLP_CAPTURE_PROCESS_SESSION *entry;
    if (!DlpCaptureProcessRecordEvent(Table, SessionId)) return FALSE;
    entry = DlpCaptureProcessFind(Table, SessionId);
    /* Exit never reopens a session, including an anchor/controller exit. */
    if (!Creating || entry == NULL || !entry->Closed) return FALSE;
    if (entry->DeniedCreates != ~(ULONGLONG)0) ++entry->DeniedCreates;
    return TRUE;
}

static __inline DLP_CAPTURE_PROCESS_RESULT
DlpCaptureProcessStopTable(DLP_CAPTURE_PROCESS_TABLE *Table)
{
    ULONG i;
    for (i = 0; i < DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
        if (Table->Sessions[i].Closed) return DlpCaptureProcessBusy;
    }
    Table->Stopping = 1;
    return DlpCaptureProcessOk;
}
#endif
