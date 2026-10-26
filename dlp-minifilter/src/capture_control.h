#ifndef DLP_CAPTURE_CONTROL_H
#define DLP_CAPTURE_CONTROL_H
#define DLP_CAPTURE_CONFIG_VERSION 0x43706143u
/* 3: sensitivity-scoped capture. Protection follows the classification
 * (fingerprint or ML), as every other channel does, instead of a list of
 * directories. Protocol 2 agents paired with this driver are rejected by the
 * ACK, because a path-scoped agent would silently protect nothing here.
 * 4: adds UnknownAction. A machine-wide scope has to say what happens to a
 * file the agent could not classify; the directory scope never needed to,
 * because "unclassified" there was bounded by the configured folders. Same
 * reason DLP_REMOTE_UPDATE carries one. An older agent is rejected by the ACK
 * rather than defaulted, because either default silently changes what a whole
 * machine does. */
#define DLP_CAPTURE_PROTOCOL 4u
#define DLP_CAPTURE_ROOTS 16u
#define DLP_CAPTURE_ROOT_CHARS 260u
#define DLP_REASON_CAPTURE_OBSERVE 8u
#define DLP_REASON_CAPTURE_READ 9u
#define DLP_REASON_CAPTURE_CACHED 10u
/* The bounded capture backend admits existing read-only documents. These are
 * NT create options/dispositions, not the Win32 OPEN_EXISTING numeric value. */
static __inline BOOLEAN DlpCaptureReadOnlyOpenValid(ULONG Access, ULONG Options, ULONG Share)
{
    const ULONG mutations = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
        GENERIC_ALL | MAXIMUM_ALLOWED;
    return (Access & (FILE_READ_DATA | GENERIC_READ)) != 0 &&
        (Access & (mutations | FILE_EXECUTE)) == 0 &&
        (Options >> 24) == 1u && /* FILE_OPEN */
        (Options & (0x1000u | 0x2000u | 0x00200000u)) == 0 &&
        (Share & FILE_SHARE_READ) != 0;
}
/* A classification is separate from permission to disclose its bytes. A
 * sensitive classification never becomes a clean cache entry merely because
 * capture protection was temporarily available to one reader. */
static __inline BOOLEAN DlpCaptureCleanReusable(LONG Verdict, LONG ClassifiedClean,
    LONG Version, LONG CurrentVersion, LONG Epoch, LONG CurrentEpoch,
    LONG WritesInFlight, LONG WritableMapped, LONG PolicyBusy,
    LONG64 Generation, LONG64 CurrentGeneration, LONG InspectionBusy)
{
    /* DLP_EXFIL_ALLOW == 2. Keep this header independently testable. */
    return Verdict == 2 && ClassifiedClean == 1 && Version == CurrentVersion &&
        Epoch == CurrentEpoch && WritesInFlight == 0 && WritableMapped == 0 && PolicyBusy == 0 &&
        Generation == CurrentGeneration && InspectionBusy == 0;
}
/* A committed immutable stream has already passed CREATE disclosure admission.
 * This only validates its byte/classification identity; a fresh ordinary read
 * of sensitive content still needs a separate kernel containment grant. */
static __inline BOOLEAN DlpCaptureSnapshotReusable(LONG Immutable, LONG Verdict,
    LONG ClassifiedClean, LONG Positive, LONG Version, LONG CurrentVersion,
    LONG Epoch, LONG CurrentEpoch, LONG WritesInFlight, LONG WritableMapped,
    LONG PolicyBusy, LONG64 Generation, LONG64 CurrentGeneration, LONG InspectionBusy)
{
    /* Cache population is not a semantic policy change. Once CREATE pins a
     * terminal complete verdict, unrelated cache publications/eviction cannot
     * reinterpret these unchanged bytes. Epoch still freezes all semantics. */
    (void)Generation; (void)CurrentGeneration; (void)InspectionBusy;
    return Immutable == 2 && Version == CurrentVersion && Epoch == CurrentEpoch &&
        WritesInFlight == 0 && WritableMapped == 0 && PolicyBusy == 0 &&
        ((Verdict == 2 && ClassifiedClean == 1) || (Verdict == 1 && Positive == 1));
}
/* Scope selects WHICH files capture protection covers. SENSITIVITY is the
 * product behaviour: every file is in scope and the classification decides,
 * matching the USB, clipboard and network channels. DIRECTORIES is retained
 * only so an existing deployment can keep its narrower scope during upgrade. */
#define DLP_CAPTURE_SCOPE_SENSITIVITY 0u
#define DLP_CAPTURE_SCOPE_DIRECTORIES 1u
/* What a file the agent could not classify does under the sensitivity scope.
 * BLOCK is the fail-closed reading and is what the directory scope has always
 * done; under a machine-wide scope it also denies every unclassifiable read on
 * the box, so it is the admin's call, exactly as denyUnclassified already is
 * for the read-deny channel. A positively classified file is never affected:
 * its bytes are released only once the reader's windows are excluded. */
#define DLP_CAPTURE_UNKNOWN_BLOCK 0u
#define DLP_CAPTURE_UNKNOWN_ALLOW 1u
typedef struct _DLP_CAPTURE_CONFIG {
    ULONG Version, Protocol, Mode, RootCount, Scope, UnknownAction;
    WCHAR Roots[DLP_CAPTURE_ROOTS][DLP_CAPTURE_ROOT_CHARS];
} DLP_CAPTURE_CONFIG;
typedef struct _DLP_CAPTURE_ACK { ULONG Version, Protocol, Mode, RootCount, Scope, UnknownAction; } DLP_CAPTURE_ACK;
/* Under the sensitivity scope the ONLY thing that can protect a reader is the
 * agent, because it is what excludes the reader's windows from capture. With no
 * agent connected -- the whole boot window before the service starts, or after
 * it stops -- gating reads protects nothing and denies the files Windows needs
 * to start, because nothing can classify them. A persisted Enforce policy must
 * not be able to turn that into an unbootable machine, so there is no gate then.
 * The directory scope is unchanged: its folders stay sealed until proven. */
static __inline BOOLEAN DlpCaptureAgentAbsent(ULONG Scope, LONG ServicePid)
{
    return Scope == DLP_CAPTURE_SCOPE_SENSITIVITY && ServicePid == 0;
}
/* Enforce is the only mode that denies. Kept inline so the rule is testable
 * without the driver, like DlpRemoteShouldDeny. */
static __inline BOOLEAN DlpCaptureShouldDenyUnknown(ULONG Mode, ULONG UnknownAction)
{
    return Mode == 2 && UnknownAction == DLP_CAPTURE_UNKNOWN_BLOCK;
}
static __inline BOOLEAN DlpCaptureConfigValid(const DLP_CAPTURE_CONFIG *config) {
    ULONG i,j;
    if(config->Version!=DLP_CAPTURE_CONFIG_VERSION || config->Protocol!=DLP_CAPTURE_PROTOCOL || config->Mode>2 || config->RootCount>DLP_CAPTURE_ROOTS) return FALSE;
    if(config->Scope>DLP_CAPTURE_SCOPE_DIRECTORIES) return FALSE;
    if(config->UnknownAction>DLP_CAPTURE_UNKNOWN_ALLOW) return FALSE;
    /* The directory scope keeps its existing fail-closed behaviour exactly, so
     * it may not carry a selection, and neither may capture off. */
    if(config->Scope==DLP_CAPTURE_SCOPE_DIRECTORIES && config->UnknownAction!=DLP_CAPTURE_UNKNOWN_BLOCK) return FALSE;
    /* Roots are meaningful only for the directory scope, and required there.
     * Capture off carries neither a scope selection nor roots. */
    if(config->Mode==0) { if(config->RootCount!=0 || config->Scope!=DLP_CAPTURE_SCOPE_SENSITIVITY || config->UnknownAction!=DLP_CAPTURE_UNKNOWN_BLOCK) return FALSE; }
    else if(config->Scope==DLP_CAPTURE_SCOPE_SENSITIVITY) { if(config->RootCount!=0) return FALSE; }
    else if(config->RootCount==0) return FALSE;
    for(i=0;i<config->RootCount;++i){
        if(config->Roots[i][0]!=L'\\')return FALSE;
        for(j=0;j<DLP_CAPTURE_ROOT_CHARS && config->Roots[i][j]!=0;++j){if(config->Roots[i][j]==L':' || config->Roots[i][j]==L'/')return FALSE;}
        if(j<10 || j==DLP_CAPTURE_ROOT_CHARS || config->Roots[i][j-1]==L'\\')return FALSE;
    }return TRUE;
}
#endif
