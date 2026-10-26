#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include "../src/capture_process_roster.h"
#include "../src/capture_grant_state.h"

static unsigned Checks;
static DLP_CAPTURE_PROCESS_TABLE Table;
static DLP_CAPTURE_PROCESS_ACK Ack;
static DLP_CAPTURE_PROCESS_REQUEST Request;
static DLP_CAPTURE_ROSTER Roster;

static void RosterChecks(void);
static void GrantChecks(void);

static void Check(int condition, const char *name)
{
    ++Checks;
    if (!condition) { fprintf(stderr, "FAIL: %s\n", name); exit(1); }
}
static void Reset(void)
{
    ZeroMemory(&Table, sizeof(Table));
    ZeroMemory(&Ack, sizeof(Ack));
    ZeroMemory(&Request, sizeof(Request));
    Table.Registered = 1;
    Table.ControlEnabled = 1;
    Request.Magic = DLP_CAPTURE_PROCESS_MAGIC;
    Request.Protocol = DLP_CAPTURE_PROCESS_PROTOCOL;
    Request.Operation = DLP_CAPTURE_PROCESS_CLOSE;
    Request.SessionId = 1;
    Request.AnchorPid = 120;
    Request.AnchorCreated = 987654321;
}
static DLP_CAPTURE_PROCESS_RESULT Apply(BOOLEAN anchor)
{
    return DlpCaptureProcessApply(&Table, &Request, 200, 22222222, anchor, &Ack);
}

int main(void)
{
    ULONGLONG firstGeneration, openedGeneration;
    ULONG i;
    Reset();
    Check(sizeof(Request) == 40, "request ABI 40 bytes");
    Check(sizeof(Ack) == 64, "ack ABI 64 bytes");
    Check(offsetof(DLP_CAPTURE_PROCESS_REQUEST, ExpectedGeneration) == 24, "request generation offset");
    Check(offsetof(DLP_CAPTURE_PROCESS_ACK, EventSequence) == 56, "ack event-sequence offset");
    Check(DlpCaptureProcessRequestValid(&Request), "valid close");
    Request.Reserved = 1; Check(!DlpCaptureProcessRequestValid(&Request), "reserved rejected");
    Reset(); Request.Protocol = 2; Check(!DlpCaptureProcessRequestValid(&Request), "unknown protocol rejected");
    Reset(); Request.SessionId = 0; Check(!DlpCaptureProcessRequestValid(&Request), "session zero rejected");
    Request.SessionId = 0xffffffffu; Check(!DlpCaptureProcessRequestValid(&Request), "invalid session rejected");
    Reset(); Request.AnchorPid = 4; Check(!DlpCaptureProcessRequestValid(&Request), "system identity rejected");
    Reset(); Request.AnchorCreated = 0; Check(!DlpCaptureProcessRequestValid(&Request), "missing process creation time rejected");
    Reset(); Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Check(!DlpCaptureProcessRequestValid(&Request), "open requires generation");
    Reset(); Request.Operation = DLP_CAPTURE_PROCESS_QUERY; Check(!DlpCaptureProcessRequestValid(&Request), "query rejects supplied identity");
    Request.AnchorPid = 0; Request.AnchorCreated = 0;
    Check(Apply(FALSE) == DlpCaptureProcessOk && Ack.Generation == 0, "untracked query is generation zero");
    Check(Ack.Flags == DLP_CAPTURE_PROCESS_REGISTERED, "query does not invent containment");
    Table.Registered = 0; Check(Apply(FALSE) == DlpCaptureProcessUnavailable, "failed callback registration cannot query ready");
    Table.Registered = 1; Table.ControlEnabled = 0;
    Check(Apply(FALSE) == DlpCaptureProcessUnavailable, "startup barrier rejects control before final publication");

    Reset();
    Check(Apply(FALSE) == DlpCaptureProcessAnchorInvalid, "unvalidated anchor never closes");
    Check(Table.Generation == 0, "failed anchor leaves generation unchanged");
    Check(!DlpCaptureProcessObserve(&Table, 1, TRUE), "pre-close create may be admitted");
    Check(Apply(TRUE) == DlpCaptureProcessOk, "validated close succeeds");
    firstGeneration = Ack.Generation;
    Check(firstGeneration != 0 && Ack.EventSequence == 1, "ack records pre-close event without settling claim");
    Check((Ack.Flags & DLP_CAPTURE_PROCESS_SETTLING_UNVERIFIED) != 0, "close explicitly unsettled");
    Check(Ack.AnchorPid == 120 && Ack.AnchorCreated == 987654321, "exact anchor identity retained");
    Check(Ack.ControllerPid == 200 && Ack.ControllerCreated == 22222222, "derived controller identity retained");
    Check(DlpCaptureProcessObserve(&Table, 1, TRUE), "new target-session create denied");
    Check(!DlpCaptureProcessObserve(&Table, 2, TRUE), "other session unaffected");
    Check(!DlpCaptureProcessObserve(&Table, 0, TRUE), "session zero not covered");
    Check(!DlpCaptureProcessObserve(&Table, 1, FALSE), "exit is observed, never denied");
    Check(DlpCaptureProcessFind(&Table, 1)->Closed, "exit does not reopen orphaned session");
    Check(DlpCaptureProcessStopTable(&Table) == DlpCaptureProcessBusy && !Table.Stopping, "unload rejected without weakening active gate");
    Check(Apply(TRUE) == DlpCaptureProcessStale, "replayed close cannot mutate generation");
    Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Request.ExpectedGeneration = firstGeneration;
    Request.AnchorCreated++;
    Check(Apply(FALSE) == DlpCaptureProcessAnchorInvalid, "PID reuse cannot open old gate");
    Request.AnchorCreated--; Request.AnchorPid++;
    Check(Apply(FALSE) == DlpCaptureProcessAnchorInvalid, "wrong PID cannot open gate");
    Request.AnchorPid--;
    Check(DlpCaptureProcessApply(&Table, &Request, 300, 33333333, FALSE, &Ack) == DlpCaptureProcessOk,
          "new authenticated controller can explicitly recover orphan using exact token");
    openedGeneration = Ack.Generation;
    Check(openedGeneration > firstGeneration, "open returns new monotonic generation");
    Check((Ack.Flags & (DLP_CAPTURE_PROCESS_CLOSED | DLP_CAPTURE_PROCESS_SETTLING_UNVERIFIED)) == 0,
          "open flags clear closed/unsettled");
    Check(Ack.AnchorPid == 120 && Ack.ControllerPid == 200 && Ack.ControllerCreated == 22222222,
          "open retains original close provenance");
    Check(Ack.DeniedCreates == 1, "denied count retained in tombstone");
    Check(!DlpCaptureProcessObserve(&Table, 1, TRUE), "explicit open allows subsequent create");
    Request.Operation = DLP_CAPTURE_PROCESS_CLOSE; Request.ExpectedGeneration = 0;
    Check(Apply(TRUE) == DlpCaptureProcessStale, "tombstone rejects initial stale close after open");
    Request.ExpectedGeneration = firstGeneration;
    Check(Apply(TRUE) == DlpCaptureProcessStale, "intervening open invalidates old generation");
    Request.ExpectedGeneration = openedGeneration;
    Check(Apply(TRUE) == DlpCaptureProcessOk && Ack.Generation > openedGeneration, "queried tombstone generation can close again");
    Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Request.ExpectedGeneration = firstGeneration;
    Check(Apply(FALSE) == DlpCaptureProcessStale, "old recovery open cannot reopen newer gate");
    Request.ExpectedGeneration = Ack.Generation;
    Check(Apply(FALSE) == DlpCaptureProcessOk, "fresh generation opens newer gate");
    Check(DlpCaptureProcessStopTable(&Table) == DlpCaptureProcessOk, "all-open state allows shutdown");
    Request.Operation = DLP_CAPTURE_PROCESS_CLOSE; Request.ExpectedGeneration = Ack.Generation;
    Check(Apply(TRUE) == DlpCaptureProcessUnavailable, "atomic shutdown barrier rejects late close");

    Reset();
    for (i = 1; i <= DLP_CAPTURE_PROCESS_SESSIONS; ++i) {
        Request.SessionId = i; Request.Operation = DLP_CAPTURE_PROCESS_CLOSE; Request.ExpectedGeneration = 0;
        Check(Apply(TRUE) == DlpCaptureProcessOk, "bounded session close");
        Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Request.ExpectedGeneration = Ack.Generation;
        Check(Apply(FALSE) == DlpCaptureProcessOk, "bounded session tombstone");
    }
    Request.SessionId = DLP_CAPTURE_PROCESS_SESSIONS + 1; Request.Operation = DLP_CAPTURE_PROCESS_CLOSE; Request.ExpectedGeneration = 0;
    Check(Apply(TRUE) == DlpCaptureProcessFull, "tombstone capacity fails explicitly without eviction");
    Request.SessionId = 1; Request.ExpectedGeneration = DlpCaptureProcessFind(&Table, 1)->Generation;
    Check(Apply(TRUE) == DlpCaptureProcessOk, "existing session still closeable at capacity");
    Check(DlpCaptureProcessObserve(&Table, 1, TRUE), "capacity error did not weaken active gate");
    Table.EventSequence = ~(ULONGLONG)0; DlpCaptureProcessFind(&Table, 1)->DeniedCreates = ~(ULONGLONG)0;
    Check(DlpCaptureProcessObserve(&Table, 1, TRUE), "saturated counters still deny");
    DlpCaptureProcessSnapshot(&Table, 1, &Ack);
    Check(Ack.EventSequence == ~(ULONGLONG)0 && Ack.DeniedCreates == ~(ULONGLONG)0, "counters never wrap");
    Check((Ack.Flags & DLP_CAPTURE_PROCESS_SEQUENCE_EXHAUSTED) != 0, "sequence exhaustion explicit");
    Table.Generation = ~(ULONGLONG)0; Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Request.ExpectedGeneration = Ack.Generation;
    Check(Apply(FALSE) == DlpCaptureProcessOverflow, "generation exhaustion cannot reopen gate");
    Check(DlpCaptureProcessFind(&Table, 1)->Closed, "overflow remains fail closed");

    RosterChecks();
    GrantChecks();
    printf("PASS: %u process-gate protocol/state checks; no live callback or capture coverage claim\n", Checks);
    return 0;
}

static void GrantChecks(void)
{
    static DLP_CAPTURE_GRANT_BOOK book;
    DLP_CAPTURE_READER_GRANT grant;
    DLP_CAPTURE_GRANT_TOKEN token, saved, changed;
    DLP_CAPTURE_PROOF_REQUEST proof;
    DLP_CAPTURE_PROCESS_SESSION *session;
    ULONG i;
    Reset(); ZeroMemory(&book, sizeof(book)); ZeroMemory(&grant, sizeof(grant)); ZeroMemory(&proof, sizeof(proof));
    Check(sizeof(proof) == 72 && sizeof(DLP_CAPTURE_PROOF_ACK) == 64, "proof wire ABI72/64");
    Check(sizeof(token) == 56, "reservation binds unique incarnation");
    proof.Magic = DLP_CAPTURE_PROOF_MAGIC; proof.Protocol = DLP_CAPTURE_PROOF_PROTOCOL;
    proof.Operation = DLP_CAPTURE_PROOF_QUERY; proof.SessionId = 1;
    Check(DlpCaptureProofRequestValid(&proof), "query obtains actual epoch with zero claimed fields");
    proof.PolicyEpoch = 99; Check(!DlpCaptureProofRequestValid(&proof), "query cannot echo fabricated epoch");
    proof.Operation = DLP_CAPTURE_PROOF_ACTIVATE; proof.GateGeneration = 1; proof.RosterGeneration = 2;
    proof.ProofId = 3; proof.PolicyRevision = 4; proof.TtlMs = 10000;
    Check(DlpCaptureProofRequestValid(&proof), "bounded explicit activation proof shape");
    proof.TtlMs++; Check(!DlpCaptureProofRequestValid(&proof), "unbounded proof rejected"); proof.TtlMs = 1000;
    proof.Operation = DLP_CAPTURE_PROOF_REGISTER;
    Check(!DlpCaptureProofRequestValid(&proof), "grant requires exact reader identity");
    proof.ReaderPid = 88; proof.ReaderCreated = 1234;
    Check(DlpCaptureProofRequestValid(&proof), "exact reader grant shape accepted");
    proof.Reserved = 1; Check(!DlpCaptureProofRequestValid(&proof), "unknown proof fields rejected"); proof.Reserved = 0;
    proof.Operation = DLP_CAPTURE_PROOF_REVOKE; proof.ReaderPid = 0; proof.ReaderCreated = 0;
    Check(!DlpCaptureProofRequestValid(&proof), "revoke must have no lifetime"); proof.TtlMs = 0;
    Check(DlpCaptureProofRequestValid(&proof), "revoke bound to explicit prior proof");
    Check(Apply(TRUE) == DlpCaptureProcessOk, "grant test gate closed");
    session = DlpCaptureProcessFind(&Table, 1);
    grant.Identity.GrantId = 5; grant.Identity.GateGeneration = session->Generation;
    grant.Identity.RosterGeneration = 9; grant.Identity.PolicyEpoch = 1; grant.Identity.SessionId = 1;
    grant.Identity.ReaderPid = 88; grant.Identity.ReaderCreated = 1234;
    Check(DlpCaptureReservationAcquire(&book, session, &grant, &token), "read admission reserves pending hold");
    saved = token;
    Request.Operation = DLP_CAPTURE_PROCESS_OPEN; Request.ExpectedGeneration = session->Generation;
    Check(Apply(FALSE) == DlpCaptureProcessBusy && session->Closed, "open refused during grant commit window");
    changed = token; changed.ReaderCreated++;
    Check(!DlpCaptureReservationFinish(&book, session, &changed, TRUE) && session->PendingCommits == 1,
          "PID reuse cannot consume reservation");
    changed = token; changed.Reserved = 1;
    Check(DlpCaptureReservationFind(&book, &changed) < 0, "reserved token fields cannot replay");
    Check(DlpCaptureReservationFinish(&book, session, &token, FALSE) && !session->PendingCommits && !session->Exposed,
          "cancel removes only pending hold");
    Check(!DlpCaptureReservationFinish(&book, session, &saved, TRUE), "cancelled reservation cannot later expose");
    Check(DlpCaptureReservationAcquire(&book, session, &grant, &token) && token.ReservationId != saved.ReservationId,
          "reused slot has unique reservation identity");
    Check(!DlpCaptureReservationFinish(&book, session, &saved, FALSE) && session->PendingCommits == 1,
          "old cancel cannot cancel replacement reservation");
    Check(DlpCaptureReservationFinish(&book, session, &token, TRUE) && session->Exposed && !session->PendingCommits,
          "successful commit creates sticky exposure hold");
    Check(Apply(FALSE) == DlpCaptureProcessBusy && session->Closed, "expired or disconnected proof cannot reopen exposed session");
    for (i = 0; i < DLP_CAPTURE_GRANTS; ++i)
        Check(DlpCaptureReservationAcquire(&book, session, &grant, &token), "bounded parallel reservation capacity");
    Check(!DlpCaptureReservationAcquire(&book, session, &grant, &token) && session->PendingCommits == DLP_CAPTURE_GRANTS,
          "capacity exhaustion denies without losing pending accounting");
    ZeroMemory(book.Reservations, sizeof(book.Reservations)); session->PendingCommits = 0;
    book.ReservationSequence = ~(ULONGLONG)0;
    Check(!DlpCaptureReservationAcquire(&book, session, &grant, &token), "reservation generation never wraps");
}

static void RosterChecks(void)
{
    DLP_CAPTURE_PROCESS_REQUEST_V2 request;
    DLP_CAPTURE_PROCESS_MEMBER_V2 member;
    ULONGLONG before;
    LONG slot;
    ULONG i;
    Check(sizeof(request) == 96, "v2 request ABI96");
    Check(sizeof(DLP_CAPTURE_PROCESS_ACK_V2) == 96, "v2 ack ABI96");
    Check(sizeof(member) == 64, "v2 member ABI64");
    Check(offsetof(DLP_CAPTURE_PROCESS_REQUEST_V2, SubjectCreated) == 56, "v2 exact identity offset");
    Check(offsetof(DLP_CAPTURE_PROCESS_ACK_V2, AnchorCreated) == 88, "v2 anchor offset");
    ZeroMemory(&request, sizeof(request));
    request.Magic = DLP_CAPTURE_PROCESS_MAGIC; request.Protocol = 2; request.SessionId = 1;
    Check(DlpCaptureRequestV2Valid(&request), "v2 empty query accepted");
    request.Flags = 1; Check(!DlpCaptureRequestV2Valid(&request), "v2 unknown flags rejected"); request.Flags = 0;
    request.Operation = DLP_CAPTURE_V2_BASELINE_ADD; request.SubjectPid = 100; request.SubjectCreated = 1234;
    Check(!DlpCaptureRequestV2Valid(&request), "baseline must bind closed gate and roster generations");
    request.GateGeneration = 1; request.RosterGeneration = 2;
    Check(DlpCaptureRequestV2Valid(&request), "baseline exact identity accepted");
    request.SubjectCreated = 0; Check(!DlpCaptureRequestV2Valid(&request), "baseline missing creation time rejected");
    request.SubjectPid = 0; request.Operation = DLP_CAPTURE_V2_PERMIT_ARM;
    request.CreatorPid = 200; request.CreatorTid = 300; request.CreatorCreated = 3456; request.ThreadCreated = 4567;
    request.Nonce = 123456; request.TtlMs = 10000;
    Check(DlpCaptureRequestV2Valid(&request), "bounded exact creator permit shape accepted");
    request.TtlMs++; Check(!DlpCaptureRequestV2Valid(&request), "unbounded permit lifetime rejected"); request.TtlMs = 1;
    request.ThreadCreated = 0; Check(!DlpCaptureRequestV2Valid(&request), "thread reuse identity required"); request.ThreadCreated = 4567;
    request.Nonce = 0; Check(!DlpCaptureRequestV2Valid(&request), "permit nonce required");
    ZeroMemory(&request, sizeof(request)); request.Magic = DLP_CAPTURE_PROCESS_MAGIC; request.Protocol = 2; request.SessionId = 1;
    request.GateGeneration = 1; request.RosterGeneration = 2; request.Operation = DLP_CAPTURE_V2_ENUMERATE; request.Count = 32;
    Check(DlpCaptureRequestV2Valid(&request), "bounded enumeration page accepted");
    request.Count++; Check(!DlpCaptureRequestV2Valid(&request), "oversized page rejected"); request.Count = 1;
    request.Cursor = DLP_CAPTURE_PROCESS_MEMBERS + 1; Check(!DlpCaptureRequestV2Valid(&request), "out of bounds cursor rejected");
    Reset(); ZeroMemory(&Roster, sizeof(Roster)); ZeroMemory(&member, sizeof(member));
    member.Pid = 401; member.SessionId = 1; member.Created = 9876; member.State = DLP_CAPTURE_V2_OBSERVED_PENDING;
    slot = DlpCaptureRosterAdd(&Table, &Roster, &member);
    Check(slot == 0 && Roster.Members[slot].AdmittedSequence == 1, "preclose admitted callback retained before user enumeration");
    Check(Apply(TRUE) == DlpCaptureProcessOk, "close with preclose member pending");
    Check(DlpCaptureRosterChange(&Table, &Roster, 1), "close binds fresh membership generation");
    Check(DlpCaptureRosterFind(&Roster, 401, 9876) == slot, "close cannot omit not-yet-started admitted child");
    before = Roster.Sequence;
    Check(DlpCaptureRosterAdd(&Table, &Roster, &member) == slot && Roster.Sequence == before, "baseline union deduplicates exact callback identity");
    member.Created++;
    Check(DlpCaptureRosterAdd(&Table, &Roster, &member) == 1, "reused PID never aliases prior exact identity");
    Check(DlpCaptureProcessFind(&Table, 1)->RosterGeneration > before, "member addition invalidates old roster generation");
    before = DlpCaptureProcessFind(&Table, 1)->RosterGeneration;
    member.Pid++; member.SessionId = 2;
    Check(DlpCaptureRosterAdd(&Table, &Roster, &member) >= 0 && DlpCaptureProcessFind(&Table, 1)->RosterGeneration == before,
          "other session change does not impersonate target membership change");
    DlpCaptureRosterRemove(&Table, &Roster, (ULONG)slot);
    Check(DlpCaptureRosterFind(&Roster, 401, 9876) < 0 && DlpCaptureProcessFind(&Table, 1)->RosterGeneration > before,
          "exact exit retires member and invalidates membership generation");
    Reset(); ZeroMemory(&Roster, sizeof(Roster)); member.SessionId = 1; member.Created = 1;
    for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i) { member.Pid = 1000 + i; Check(DlpCaptureRosterAdd(&Table, &Roster, &member) >= 0, "bounded callback roster entry"); }
    member.Pid++;
    Check(DlpCaptureRosterAdd(&Table, &Roster, &member) < 0 && Roster.Incomplete, "overflow explicitly poisons completeness");
    DlpCaptureRosterRemove(&Table, &Roster, 0);
    Check(DlpCaptureRosterAdd(&Table, &Roster, &member) == 0 && Roster.Incomplete, "reused capacity never silently clears lost-history flag");
    Roster.Sequence = ~(ULONGLONG)0;
    Check(!DlpCaptureRosterChange(&Table, &Roster, 1) && Roster.Incomplete && Roster.Sequence == ~(ULONGLONG)0,
          "membership generation never wraps into reusable proof");
}
