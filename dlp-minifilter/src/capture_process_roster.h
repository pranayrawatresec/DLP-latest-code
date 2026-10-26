#ifndef DLP_CAPTURE_PROCESS_ROSTER_H
#define DLP_CAPTURE_PROCESS_ROSTER_H
#include "capture_process_state.h"

/* Caller holds process lock. Referenced objects live in the kernel companion,
 * never on the wire. Overflow is sticky until a fresh driver lifetime; it must
 * not silently turn an incomplete baseline into a containment claim. */
typedef struct _DLP_CAPTURE_ROSTER {
    ULONGLONG Sequence;
    ULONG Incomplete;
    DLP_CAPTURE_PROCESS_MEMBER_V2 Members[DLP_CAPTURE_PROCESS_MEMBERS];
} DLP_CAPTURE_ROSTER;
static __inline BOOLEAN
DlpCaptureRosterChange(DLP_CAPTURE_PROCESS_TABLE *Table, DLP_CAPTURE_ROSTER *Roster, ULONG SessionId)
{
    DLP_CAPTURE_PROCESS_SESSION *session;
    if (Roster->Sequence == ~(ULONGLONG)0) { Roster->Incomplete = 1; return FALSE; }
    ++Roster->Sequence;
    session = DlpCaptureProcessFind(Table, SessionId);
    if (session != NULL) session->RosterGeneration = Roster->Sequence;
    return TRUE;
}
static __inline LONG
DlpCaptureRosterFind(DLP_CAPTURE_ROSTER *Roster, ULONG Pid, ULONGLONG Created)
{
    ULONG i;
    for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i)
        if (Roster->Members[i].State && Roster->Members[i].Pid == Pid && Roster->Members[i].Created == Created) return (LONG)i;
    return -1;
}
static __inline LONG
DlpCaptureRosterAdd(DLP_CAPTURE_PROCESS_TABLE *Table, DLP_CAPTURE_ROSTER *Roster,
                    const DLP_CAPTURE_PROCESS_MEMBER_V2 *Member)
{
    ULONG i;
    LONG existing = DlpCaptureRosterFind(Roster, Member->Pid, Member->Created);
    if (existing >= 0) return existing;
    for (i = 0; i < DLP_CAPTURE_PROCESS_MEMBERS; ++i) {
        if (Roster->Members[i].State == 0) {
            if (!DlpCaptureRosterChange(Table, Roster, Member->SessionId)) return -1;
            Roster->Members[i] = *Member;
            Roster->Members[i].AdmittedSequence = Roster->Sequence;
            return (LONG)i;
        }
    }
    Roster->Incomplete = 1;
    return -1;
}
static __inline VOID
DlpCaptureRosterRemove(DLP_CAPTURE_PROCESS_TABLE *Table, DLP_CAPTURE_ROSTER *Roster, ULONG Index)
{
    if (Index < DLP_CAPTURE_PROCESS_MEMBERS && Roster->Members[Index].State) {
        DlpCaptureRosterChange(Table, Roster, Roster->Members[Index].SessionId);
        RtlZeroMemory(&Roster->Members[Index], sizeof(Roster->Members[Index]));
    }
}
static __inline BOOLEAN
DlpCaptureRequestV2Valid(const DLP_CAPTURE_PROCESS_REQUEST_V2 *R)
{
    if (R == NULL || R->Magic != DLP_CAPTURE_PROCESS_MAGIC || R->Protocol != DLP_CAPTURE_PROCESS_PROTOCOL_V2 ||
        R->SessionId == 0 || R->SessionId == 0xffffffffu || R->Operation > DLP_CAPTURE_V2_REAP_EXITED || R->Flags || R->Reserved)
        return FALSE;
    if (R->Operation == DLP_CAPTURE_V2_QUERY)
        return R->GateGeneration == 0 && R->RosterGeneration == 0 && R->Nonce == 0 && R->SubjectPid == 0 &&
            R->SubjectCreated == 0 && R->CreatorPid == 0 && R->CreatorTid == 0 && R->CreatorCreated == 0 &&
            R->ThreadCreated == 0 && R->Cursor == 0 && R->Count == 0 && R->TtlMs == 0;
    if (R->GateGeneration == 0 || R->RosterGeneration == 0) return FALSE;
    if (R->Operation == DLP_CAPTURE_V2_BASELINE_ADD || R->Operation == DLP_CAPTURE_V2_REAP_EXITED) {
        if (R->SubjectPid <= 4 || R->SubjectCreated == 0) return FALSE;
    } else if (R->SubjectPid || R->SubjectCreated) return FALSE;
    if (R->Operation == DLP_CAPTURE_V2_PERMIT_ARM) {
        if (R->CreatorPid <= 4 || R->CreatorTid <= 4 || R->CreatorCreated == 0 || R->ThreadCreated == 0 ||
            R->TtlMs == 0 || R->TtlMs > 10000 || R->Nonce == 0) return FALSE;
    } else if (R->CreatorPid || R->CreatorTid || R->CreatorCreated || R->ThreadCreated || R->TtlMs) return FALSE;
    if (R->Operation == DLP_CAPTURE_V2_ENUMERATE) {
        if (R->Count == 0 || R->Count > DLP_CAPTURE_PROCESS_PAGE || R->Cursor > DLP_CAPTURE_PROCESS_MEMBERS) return FALSE;
    } else if (R->Cursor || R->Count) return FALSE;
    if (R->Operation == DLP_CAPTURE_V2_PERMIT_CANCEL || R->Operation == DLP_CAPTURE_V2_PERMIT_QUERY) {
        if (R->Nonce == 0) return FALSE;
    } else if (R->Operation != DLP_CAPTURE_V2_PERMIT_ARM && R->Nonce) return FALSE;
    return TRUE;
}
#endif
