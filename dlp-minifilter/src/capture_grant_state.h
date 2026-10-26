#ifndef DLP_CAPTURE_GRANT_STATE_H
#define DLP_CAPTURE_GRANT_STATE_H
#include "capture_process_state.h"
#define DLP_CAPTURE_GRANTS 256u

static __inline BOOLEAN DlpCaptureProofRequestValid(const DLP_CAPTURE_PROOF_REQUEST *Request)
{
    if (Request->Magic != DLP_CAPTURE_PROOF_MAGIC || Request->Protocol != DLP_CAPTURE_PROOF_PROTOCOL ||
        Request->Operation > DLP_CAPTURE_PROOF_QUERY || Request->Reserved || !Request->SessionId ||
        Request->SessionId == 0xffffffffu) return FALSE;
    if (Request->Operation == DLP_CAPTURE_PROOF_QUERY)
        return !Request->GateGeneration && !Request->RosterGeneration && !Request->ProofId && !Request->PolicyRevision &&
            !Request->PolicyEpoch && !Request->ReaderPid && !Request->ReaderCreated && !Request->TtlMs;
    if (!Request->GateGeneration || !Request->RosterGeneration || !Request->ProofId ||
        !Request->PolicyRevision || !Request->PolicyEpoch) return FALSE;
    if (Request->Operation == DLP_CAPTURE_PROOF_REGISTER) {
        if (Request->ReaderPid <= 4 || !Request->ReaderCreated) return FALSE;
    } else if (Request->ReaderPid || Request->ReaderCreated) return FALSE;
    return Request->Operation == DLP_CAPTURE_PROOF_REVOKE ? Request->TtlMs == 0 :
        Request->TtlMs > 0 && Request->TtlMs <= 10000;
}
typedef struct _DLP_CAPTURE_READER_GRANT {
    DLP_CAPTURE_GRANT_TOKEN Identity;
    ULONGLONG ProofId, PolicyRevision, Expires;
} DLP_CAPTURE_READER_GRANT;
typedef struct _DLP_CAPTURE_GRANT_BOOK {
    ULONGLONG GrantSequence, ReservationSequence;
    DLP_CAPTURE_READER_GRANT Grants[DLP_CAPTURE_GRANTS];
    DLP_CAPTURE_GRANT_TOKEN Reservations[DLP_CAPTURE_GRANTS];
} DLP_CAPTURE_GRANT_BOOK;
static __inline LONG
DlpCaptureReservationFind(DLP_CAPTURE_GRANT_BOOK *Book, const DLP_CAPTURE_GRANT_TOKEN *Token)
{
    ULONG i;
    if (Token->ReservationId == 0) return -1;
    for (i = 0; i < DLP_CAPTURE_GRANTS; ++i) {
        DLP_CAPTURE_GRANT_TOKEN *r = &Book->Reservations[i];
        if (r->ReservationId == Token->ReservationId && r->GrantId == Token->GrantId &&
            r->GateGeneration == Token->GateGeneration && r->RosterGeneration == Token->RosterGeneration &&
            r->PolicyEpoch == Token->PolicyEpoch && r->SessionId == Token->SessionId &&
            r->ReaderPid == Token->ReaderPid && r->ReaderCreated == Token->ReaderCreated && Token->Reserved == 0) return (LONG)i;
    }
    return -1;
}
static __inline BOOLEAN
DlpCaptureReservationAcquire(DLP_CAPTURE_GRANT_BOOK *Book, DLP_CAPTURE_PROCESS_SESSION *Session,
                             const DLP_CAPTURE_READER_GRANT *Grant, DLP_CAPTURE_GRANT_TOKEN *Token)
{
    ULONG i;
    if (Book->ReservationSequence == ~(ULONGLONG)0 || Session->PendingCommits == 0xffffffffu) return FALSE;
    for (i = 0; i < DLP_CAPTURE_GRANTS; ++i) {
        if (Book->Reservations[i].ReservationId == 0) {
            *Token = Grant->Identity; Token->ReservationId = ++Book->ReservationSequence;
            Book->Reservations[i] = *Token; ++Session->PendingCommits; return TRUE;
        }
    }
    return FALSE;
}
static __inline BOOLEAN
DlpCaptureReservationFinish(DLP_CAPTURE_GRANT_BOOK *Book, DLP_CAPTURE_PROCESS_SESSION *Session,
                            DLP_CAPTURE_GRANT_TOKEN *Token, BOOLEAN Expose)
{
    LONG i = DlpCaptureReservationFind(Book, Token);
    if (i < 0 || Session == NULL || Session->SessionId != Token->SessionId || Session->PendingCommits == 0) return FALSE;
    if (Expose) Session->Exposed = 1;
    --Session->PendingCommits;
    RtlZeroMemory(&Book->Reservations[i], sizeof(Book->Reservations[i]));
    RtlZeroMemory(Token, sizeof(*Token));
    return TRUE;
}
#endif
