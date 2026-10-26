#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include "../src/remote_control.h"

static DLP_REMOTE_UPDATE update;
static DLP_REMOTE_UPDATE decoded;
static DLP_REMOTE_UPDATE_V1 legacy;
static DLP_REMOTE_UPDATE_V2 legacy2;
static ULONG checks;
static void check(int ok, const char *message)
{
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static void reset(void)
{
    ZeroMemory(&update, sizeof(update));
    update.Version = DLP_REMOTE_VERSION;
    update.Protocol = DLP_REMOTE_PROTOCOL;
    update.Operation = DLP_REMOTE_REPLACE;
    update.Mode = DLP_REMOTE_ENFORCE;
    update.Generation = 1;
    update.SessionCount = 1;
    update.Sessions[0].SessionId = 2;
    update.Sessions[0].LogonId = 125;
    update.RootCount = 1;
    wcscpy_s(update.Roots[0], DLP_REMOTE_ROOT_CHARS, L"\\Device\\HarddiskVolume3\\Protected");
}
int main(void)
{
    ULONG i;
    const WCHAR *base = L"\\Device\\HarddiskVolume3\\Protected";
    const WCHAR *file = L"\\Device\\HarddiskVolume3\\Protected\\report.pdf";
    const WCHAR *ads = L"\\Device\\HarddiskVolume3\\Protected:secret";
    const WCHAR *sibling = L"\\Device\\HarddiskVolume3\\Protected-public";
    reset();
    check(DlpRemoteUpdateValid(&update), "bounded scoped remote snapshot accepted");
    update.Mode = DLP_REMOTE_AUDIT;
    check(DlpRemoteUpdateValid(&update), "audit uses same validated scope");
    update.Mode = DLP_REMOTE_OFF;
    check(!DlpRemoteUpdateValid(&update), "off cannot hide outstanding entries");
    update.RootCount = update.SessionCount = 0;
    check(DlpRemoteUpdateValid(&update), "explicit empty off replacement valid");
    reset(); update.Generation = 0;
    check(!DlpRemoteUpdateValid(&update), "zero generation rejected");
    reset(); update.Protocol = 4;
    check(!DlpRemoteUpdateValid(&update), "unnegotiated protocol rejected");
    reset(); update.Version = 0;
    check(!DlpRemoteUpdateValid(&update), "incorrect magic rejected");
    reset(); update.Operation = DLP_REMOTE_QUERY;
    check(!DlpRemoteUpdateValid(&update), "query cannot mutate state");
    reset(); update.Mode = 3;
    check(!DlpRemoteUpdateValid(&update), "unknown mode rejected");
    reset(); update.RootCount = 0;
    check(!DlpRemoteUpdateValid(&update), "active mode needs an explicit protected root");
    update.Scope = DLP_REMOTE_SCOPE_ALL_FILES;
    check(DlpRemoteUpdateValid(&update), "all-files mode requires no directory list");
    update.UnknownAction = DLP_REMOTE_UNKNOWN_AUDIT;
    check(DlpRemoteUpdateValid(&update), "all-files unknown audit is explicit and valid");
    update.RootCount = 1;
    check(!DlpRemoteUpdateValid(&update), "all-files cannot contain a contradictory root list");
    update.RootCount = 0;
    update.Mode = DLP_REMOTE_OFF;
    check(!DlpRemoteUpdateValid(&update), "all-files off cannot retain restricted sessions");
    update.SessionCount = 0;
    check(DlpRemoteUpdateValid(&update), "all-files off can clear protection");
    reset(); update.Scope = 2;
    check(!DlpRemoteUpdateValid(&update), "unknown scope enum rejected");
    reset(); update.UnknownAction = 2;
    check(!DlpRemoteUpdateValid(&update), "unknown failure-action enum rejected");
    reset(); update.SessionCount = 65;
    check(!DlpRemoteUpdateValid(&update), "session overflow rejected without truncation");
    reset(); update.RootCount = 17;
    check(!DlpRemoteUpdateValid(&update), "root overflow rejected without truncation");
    reset(); update.Sessions[0].SessionId = 0;
    check(!DlpRemoteUpdateValid(&update), "session zero never becomes blanket service restriction");
    reset(); update.Sessions[0].Reserved = 1;
    check(!DlpRemoteUpdateValid(&update), "reserved session bits rejected");
    reset(); update.SessionCount = 2; update.Sessions[1] = update.Sessions[0];
    check(!DlpRemoteUpdateValid(&update), "duplicate session IDs rejected");
    check(!DlpRemoteRootValid(L"\\"), "whole-machine root rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3"), "whole-volume root rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\"), "trailing volume slash rejected");
    check(!DlpRemoteRootValid(L"C:\\Protected"), "DOS paths require agent normalization");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\..\\Protected"), "parent traversal rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\.\\Protected"), "dot alias rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\\\Protected"), "empty segment rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\Protected\\*"), "wildcards rejected");
    check(!DlpRemoteRootValid(L"\\Device\\HarddiskVolume3\\Protected:stream"), "ADS policy-root ambiguity rejected");
    check(DlpRemoteRootValid(L"\\device\\HarddiskVolume3\\Protected"), "case-insensitive device namespace accepted");
    reset(); for (i = 0; i < DLP_REMOTE_ROOT_CHARS; ++i) update.Roots[0][i] = L'x';
    check(!DlpRemoteUpdateValid(&update), "unterminated root rejected");
    check(DlpRemotePrefixBoundary((USHORT)(wcslen(base)*2), file, (USHORT)(wcslen(file)*2)), "child path boundary included");
    check(DlpRemotePrefixBoundary((USHORT)(wcslen(base)*2), ads, (USHORT)(wcslen(ads)*2)), "root ADS boundary included");
    check(!DlpRemotePrefixBoundary((USHORT)(wcslen(base)*2), sibling, (USHORT)(wcslen(sibling)*2)), "similarly named sibling excluded");
    check(!DlpRemotePrefixBoundary((USHORT)(wcslen(file)*2), base, (USHORT)(wcslen(base)*2)), "short path cannot index beyond buffer");
    reset();
    check(DlpRemoteSessionMatches(&update.Sessions[0], 2), "restriction covers all requestor logons on the visible session");
    update.Sessions[0].LogonId = 126;
    check(DlpRemoteSessionMatches(&update.Sessions[0], 2), "different inventory logon cannot authorize a RunAs process on the same desktop");
    check(!DlpRemoteSessionMatches(&update.Sessions[0], 3), "another session unaffected");
    check(DlpRemoteSessionMatches(&update.Sessions[0], 2), "retained session entry remains restrictive until a safe replacement");
    update.Sessions[0].LogonId = 0;
    check(DlpRemoteSessionMatches(&update.Sessions[0], 2), "unknown inventory identity remains restrictive for this session");
    check(!DlpRemoteSessionMatches(&update.Sessions[0], 0), "restriction never covers service session");
    reset(); update.ProcessCount = 1;
    update.Processes[0].ProcessId = 456;
    update.Processes[0].Created = 0x123456789abcdef0ULL;
    check(DlpRemoteUpdateValid(&update), "specific service process coexists with desktop and directory scope");
    check(DlpRemoteRequestorMatches(&update, 0, 456, update.Processes[0].Created), "identified service is covered in session zero");
    check(DlpRemoteRequestorMatches(&update, 2, 789, 1), "ordinary viewer on restricted desktop remains covered");
    check(!DlpRemoteRequestorMatches(&update, 0, 789, 1), "unrelated service remains outside remote policy");
    check(!DlpRemoteRequestorMatches(&update, 3, 789, 1), "unrelated desktop remains outside remote policy");
    check(!DlpRemoteRequestorMatches(&update, 0, 456, update.Processes[0].Created + 1), "PID reuse cannot restrict a new unrelated service");
    check(!DlpRemoteRequestorMatches(&update, 0, 456, 0), "missing requestor creation time never matches process identity");
    check(!DlpRemoteProcessMatches(&update.Processes[0], 4, update.Processes[0].Created), "System is never a process identity target");
    update.RootCount = update.SessionCount = 0; update.Scope = DLP_REMOTE_SCOPE_ALL_FILES;
    check(DlpRemoteUpdateValid(&update), "service-only all-files snapshot is valid");
    update.Mode = DLP_REMOTE_OFF;
    check(!DlpRemoteUpdateValid(&update), "Off cannot retain process entries");
    check(!DlpRemoteRequestorMatches(&update, 0, 456, update.Processes[0].Created), "Off never matches even a stale process entry");
    update.ProcessCount = 0;
    check(DlpRemoteUpdateValid(&update), "explicit Off clears processes and sessions");
    reset(); update.ProcessCount = DLP_REMOTE_MAX_PROCESSES + 1;
    check(!DlpRemoteUpdateValid(&update), "process overflow rejected rather than truncated");
    reset(); update.Reserved = 1;
    check(!DlpRemoteUpdateValid(&update), "reserved header rejected");
    reset(); update.ProcessCount = 1; update.Processes[0].ProcessId = 456;
    check(!DlpRemoteUpdateValid(&update), "missing creation time rejected");
    update.Processes[0].Created = 1;
    update.Processes[0].ProcessId = 4;
    check(!DlpRemoteUpdateValid(&update), "System process restriction rejected");
    update.Processes[0].ProcessId = 0;
    check(!DlpRemoteUpdateValid(&update), "idle process restriction rejected");
    update.Processes[0].ProcessId = 0xffffffffu;
    check(!DlpRemoteUpdateValid(&update), "sentinel PID rejected");
    update.Processes[0].ProcessId = 456; update.Processes[0].Reserved = 1;
    check(!DlpRemoteUpdateValid(&update), "reserved process bits rejected");
    update.Processes[0].Reserved = 0; update.ProcessCount = 2; update.Processes[1] = update.Processes[0];
    check(!DlpRemoteUpdateValid(&update), "duplicate process IDs rejected");
    update.Processes[1].Created++;
    check(!DlpRemoteUpdateValid(&update), "two incarnations of one PID in same snapshot rejected");
    update.Processes[1].ProcessId++;
    check(DlpRemoteUpdateValid(&update), "two distinct service identities accepted");
    update.ProcessCount = DLP_REMOTE_MAX_PROCESSES;
    for (i = 0; i < DLP_REMOTE_MAX_PROCESSES; ++i) {
        update.Processes[i].ProcessId = i + 20;
        update.Processes[i].Created = i + 1;
    }
    check(DlpRemoteUpdateValid(&update), "full bounded process capacity accepted");
    check(DlpRemoteRequestorMatches(&update, 0, 147, 128), "last process slot participates in service matching");
    check(DlpRemoteGenerationNew(2, 1), "new generation accepted");
    check(!DlpRemoteGenerationNew(1, 1), "replayed generation rejected");
    check(!DlpRemoteGenerationNew(1, 2), "reordered generation rejected");
    check(!DlpRemoteGenerationNew(0, ~0ULL), "generation wrap cannot reset protection");
    check(DlpRemoteGroupGrants(4), "enabled service group grants control");
    check(!DlpRemoteGroupGrants(0), "disabled group cannot grant control");
    check(!DlpRemoteGroupGrants(4|16), "deny-only service SID cannot grant control");
    check(!DlpRemoteAuditEmit(0,2,TRUE), "fresh guard positive does not duplicate a remote ring event");
    check(!DlpRemoteAuditEmit(2,2,FALSE), "later reads of the already reported open do not duplicate it");
    check(DlpRemoteAuditEmit(0,2,FALSE), "UNKNOWN and cache-only remote denies still reach the audit ring");
    check(DlpRemoteAuditEmit(2,1,FALSE), "legacy and remote audit channels remain independent");
    check(DlpRemoteCleanReusable(2,1,4,4,7,7,0,0,0), "complete unchanged clean scan reusable");
    check(!DlpRemoteCleanReusable(2,0,4,4,7,7,0,0,0), "legacy out-of-scope ALLOW does not prove clean");
    check(!DlpRemoteCleanReusable(0,1,4,4,7,7,0,0,0), "UNKNOWN never becomes clean");
    check(!DlpRemoteCleanReusable(1,1,4,4,7,7,0,0,0), "sensitive never becomes clean");
    check(!DlpRemoteCleanReusable(2,1,4,5,7,7,0,0,0), "changed content invalidates clean");
    check(!DlpRemoteCleanReusable(2,1,4,4,7,8,0,0,0), "new content policy invalidates clean");
    check(!DlpRemoteCleanReusable(2,1,4,4,7,7,1,0,0), "active write invalidates clean");
    check(!DlpRemoteCleanReusable(2,1,4,4,7,7,0,1,0), "writable mapping invalidates clean");
    check(!DlpRemoteCleanReusable(2,1,4,4,7,7,0,0,1), "in-flight policy publication invalidates clean");

    /* Exercise the exact wire normalization used by the port handler, with
     * first/last array entries so overlapping v1-to-v2 relocation is covered. */
    reset();
    ZeroMemory(&legacy, sizeof(legacy));
    legacy.Version = DLP_REMOTE_VERSION;
    legacy.Protocol = DLP_REMOTE_PROTOCOL_V1;
    legacy.Operation = DLP_REMOTE_REPLACE;
    legacy.Mode = DLP_REMOTE_ENFORCE;
    legacy.Generation = 0x123456789abcdef0ULL;
    legacy.SessionCount = 1;
    legacy.RootCount = 1;
    legacy.Sessions[0] = update.Sessions[0];
    legacy.Sessions[63].SessionId = 0x12345678;
    legacy.Sessions[63].LogonId = 0xfedcba9876543210ULL;
    wcscpy_s(legacy.Roots[0], DLP_REMOTE_ROOT_CHARS, update.Roots[0]);
    legacy.Roots[15][511] = L'Z';
    ZeroMemory(&decoded, sizeof(decoded));
    CopyMemory(&decoded, &legacy, sizeof(legacy));
    check(DlpRemoteNormalize(&decoded, sizeof(legacy)), "exact v1 wire frame upgraded");
    check(decoded.Protocol == DLP_REMOTE_PROTOCOL && decoded.Scope == DLP_REMOTE_SCOPE_DIRECTORIES &&
        decoded.UnknownAction == DLP_REMOTE_UNKNOWN_BLOCK, "legacy frame retains selected/block semantics");
    check(decoded.Generation == legacy.Generation && decoded.SessionCount == legacy.SessionCount &&
        decoded.RootCount == legacy.RootCount, "v1 header preserved on upgrade");
    check(memcmp(decoded.Sessions, legacy.Sessions, sizeof(legacy.Sessions)) == 0 &&
        memcmp(decoded.Roots, legacy.Roots, sizeof(legacy.Roots)) == 0, "v1 complete array payload relocated without corruption");
    check(DlpRemoteUpdateValid(&decoded), "normalized v1 update follows v3 validation");
    check(decoded.ProcessCount == 0 && decoded.Reserved == 0, "v1 never invents service restriction");
    CopyMemory(&decoded, &legacy, sizeof(legacy));
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded)), "v1 protocol with v2 wire length rejected");
    decoded = update;
    check(!DlpRemoteNormalize(&decoded, sizeof(legacy)), "v2 protocol with v1 wire length rejected");
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded) - 1), "truncated v2 frame rejected");
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded) + 8), "extended v2 frame rejected");
    check(DlpRemoteNormalize(&decoded, sizeof(decoded)), "exact v2 wire frame accepted");
    decoded.Version = 0;
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded)), "wrong wire magic rejected");
    decoded = update; decoded.Protocol = 4;
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded)), "future wire protocol never guessed");
    ZeroMemory(&legacy2, sizeof(legacy2));
    legacy2.Version = DLP_REMOTE_VERSION;
    legacy2.Protocol = DLP_REMOTE_PROTOCOL_V2;
    legacy2.Operation = DLP_REMOTE_REPLACE;
    legacy2.Mode = DLP_REMOTE_ENFORCE;
    legacy2.Generation = 42;
    legacy2.Scope = DLP_REMOTE_SCOPE_ALL_FILES;
    legacy2.UnknownAction = DLP_REMOTE_UNKNOWN_AUDIT;
    legacy2.SessionCount = 1;
    legacy2.Sessions[0].SessionId = 8;
    legacy2.Sessions[63].LogonId = 0xfedcba9876543210ULL;
    legacy2.Roots[15][511] = L'Z';
    FillMemory(&decoded, sizeof(decoded), 0xa5);
    CopyMemory(&decoded, &legacy2, sizeof(legacy2));
    check(DlpRemoteNormalize(&decoded, sizeof(legacy2)), "exact v2 frame upgraded");
    check(decoded.Protocol == DLP_REMOTE_PROTOCOL && decoded.Scope == DLP_REMOTE_SCOPE_ALL_FILES &&
        decoded.UnknownAction == DLP_REMOTE_UNKNOWN_AUDIT, "v2 scope and unknown handling preserved");
    check(memcmp(decoded.Sessions, legacy2.Sessions, sizeof(legacy2.Sessions)) == 0 &&
        memcmp(decoded.Roots, legacy2.Roots, sizeof(legacy2.Roots)) == 0, "v2 full arrays relocate without overlap corruption");
    check(decoded.ProcessCount == 0 && decoded.Reserved == 0 && decoded.Processes[127].Created == 0,
        "legacy normalization clears process count and entire new array");
    check(DlpRemoteUpdateValid(&decoded), "normalized v2 policy valid");
    CopyMemory(&decoded, &legacy2, sizeof(legacy2));
    check(!DlpRemoteNormalize(&decoded, sizeof(decoded)), "v2 header with v3 length rejected");
    check(!DlpRemoteLegacyProcessesRepresentable(DLP_REMOTE_PROTOCOL_V1, 1) &&
        !DlpRemoteLegacyProcessesRepresentable(DLP_REMOTE_PROTOCOL_V2, 1), "old contracts cannot hide process restrictions");
    check(DlpRemoteLegacyProcessesRepresentable(DLP_REMOTE_PROTOCOL, 128), "v3 represents full process snapshot");
    check(DlpRemoteLegacyProcessesRepresentable(DLP_REMOTE_PROTOCOL_V2, 0), "old contract may report empty process restrictions");
    check(DlpRemoteV1Representable(DLP_REMOTE_ENFORCE, DLP_REMOTE_SCOPE_DIRECTORIES, DLP_REMOTE_UNKNOWN_BLOCK),
        "old agents may query selected/block state");
    check(!DlpRemoteV1Representable(DLP_REMOTE_ENFORCE, DLP_REMOTE_SCOPE_ALL_FILES, DLP_REMOTE_UNKNOWN_BLOCK),
        "old ACK cannot misrepresent all-files scope");
    check(!DlpRemoteV1Representable(DLP_REMOTE_ENFORCE, DLP_REMOTE_SCOPE_DIRECTORIES, DLP_REMOTE_UNKNOWN_AUDIT),
        "old ACK cannot misrepresent unresolved-content policy");
    check(!DlpRemoteV1Representable(DLP_REMOTE_AUDIT, DLP_REMOTE_SCOPE_ALL_FILES, DLP_REMOTE_UNKNOWN_AUDIT),
        "old ACK cannot misrepresent active v2 audit scope");
    check(DlpRemoteV1Representable(DLP_REMOTE_OFF, DLP_REMOTE_SCOPE_ALL_FILES, DLP_REMOTE_UNKNOWN_AUDIT),
        "old agents can truthfully query Off after a v2 policy is disabled");
    check(DlpRemoteShouldDeny(DLP_REMOTE_ENFORCE, DLP_REMOTE_UNKNOWN_BLOCK, TRUE),
        "enforce strict denies sensitive");
    check(DlpRemoteShouldDeny(DLP_REMOTE_ENFORCE, DLP_REMOTE_UNKNOWN_BLOCK, FALSE),
        "enforce strict denies unresolved");
    check(DlpRemoteShouldDeny(DLP_REMOTE_ENFORCE, DLP_REMOTE_UNKNOWN_AUDIT, TRUE),
        "enforce audit-unknown still denies sensitive");
    check(!DlpRemoteShouldDeny(DLP_REMOTE_ENFORCE, DLP_REMOTE_UNKNOWN_AUDIT, FALSE),
        "enforce audit-unknown reports unresolved without adding a denial");
    check(!DlpRemoteShouldDeny(DLP_REMOTE_AUDIT, DLP_REMOTE_UNKNOWN_BLOCK, TRUE) &&
        !DlpRemoteShouldDeny(DLP_REMOTE_AUDIT, DLP_REMOTE_UNKNOWN_BLOCK, FALSE) &&
        !DlpRemoteShouldDeny(DLP_REMOTE_AUDIT, DLP_REMOTE_UNKNOWN_AUDIT, TRUE) &&
        !DlpRemoteShouldDeny(DLP_REMOTE_AUDIT, DLP_REMOTE_UNKNOWN_AUDIT, FALSE),
        "audit never adds a remote denial for either failure policy");
    check(!DlpRemoteShouldDeny(DLP_REMOTE_OFF, DLP_REMOTE_UNKNOWN_BLOCK, TRUE) &&
        !DlpRemoteShouldDeny(DLP_REMOTE_OFF, DLP_REMOTE_UNKNOWN_BLOCK, FALSE),
        "off never adds a remote denial");
    printf("PASS: %lu remote contract, scope, identity, generation and clean-cache checks\n", checks);
    return 0;
}
