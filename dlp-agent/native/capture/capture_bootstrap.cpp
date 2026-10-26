#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "capture_startup.h"
#include "capture_admission.h"
#include "capture_policy_reader.h"
#include "../vendor/detours/detours.h"

#ifndef DLP_CAPTURE_STARTUP
#error Bootstrap must be compiled with the controlled-start hook core.
#endif
extern "C" DWORD WINAPI DlpCaptureStart(void*);
#ifdef DLP_CAPTURE_TEST
extern "C" void WINAPI DlpCaptureTestPolicy(DWORD,DWORD);
#endif
extern "C" DWORD WINAPI DlpCapturePrepareEntry(void*);
extern "C" DWORD WINAPI DlpCaptureEarlyGuards(DWORD);
static CaptureStartupRequest request{};
static CaptureStartupReport report{sizeof(report),DLP_CAPTURE_STARTUP_VERSION};
static int (WINAPI* application_entry)();

// Readable export data permits inspection without executing an uninitialized
// DLL. A production launcher rejects test/fixture flavor before process launch.
#ifdef DLP_CAPTURE_TEST
extern "C" __declspec(dllexport) const DWORD DlpCaptureStartupFlavor=2;
#elif defined(DLP_CAPTURE_SHARED_FIXTURE)
extern "C" __declspec(dllexport) const DWORD DlpCaptureStartupFlavor=3;
#else
extern "C" __declspec(dllexport) const DWORD DlpCaptureStartupFlavor=1;
#endif
extern "C" __declspec(dllexport) void WINAPI DlpCaptureStartupMarker() {}
#ifdef _WIN64
#pragma comment(linker,"/export:DlpCaptureStartupMarker,@1")
#else
#pragma comment(linker,"/export:DlpCaptureStartupMarker=_DlpCaptureStartupMarker@0,@1")
#endif
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureQueryStartup(void* value) {
    if(!value)return 0;
    __try {
        auto output=static_cast<CaptureStartupReport*>(value);
        if(output->size!=sizeof(report)||output->version!=DLP_CAPTURE_STARTUP_VERSION)return 0;
        *output=report;
    } __except(EXCEPTION_EXECUTE_HANDLER) {return 0;}
    return report.application_entry_released;
}
#ifndef DLP_CAPTURE_TEST
static HANDLE Handle(uint64_t value){return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(value));}
static void Publish(CaptureStartupReport* shared) {
    memcpy(shared,&report,sizeof(report));MemoryBarrier();SetEvent(Handle(request.ready_event));
}
#endif
// Outside loader lock only. Failed startup reports are diagnostics; their
// nonzero initialization_error can never satisfy the admission handshake.
[[noreturn]] static void EntryFailure(DWORD stage) {
    report.initialization_error=stage;report.observed_at_ms=GetTickCount64();
#ifndef DLP_CAPTURE_TEST
    auto shared=static_cast<CaptureStartupReport*>(MapViewOfFile(Handle(request.report_mapping),FILE_MAP_WRITE,0,0,sizeof(report)));
    if(shared){Publish(shared);UnmapViewOfFile(shared);}
#endif
    ExitProcess(DLP_CAPTURE_STARTUP_FAILURE_EXIT);
}
static int WINAPI GuardedEntry() {
    report.entry_reached=1;report.pid=GetCurrentProcessId();
    report.required_paths=request.required_paths;report.nonce=request.nonce;
    report.evidence_flavor=DlpCaptureStartupFlavor;
    FILETIME created{},exited{},kernel{},user{};DWORD session=0;
    if(!ProcessIdToSessionId(report.pid,&session)||!GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user))
        EntryFailure(1); // process identity
    report.session=session;
    report.creation_time=(static_cast<uint64_t>(created.dwHighDateTime)<<32)|created.dwLowDateTime;
    if(!DlpCaptureStart(nullptr))EntryFailure(2); // runtime guard initialization
#ifdef DLP_CAPTURE_TEST
    DlpCaptureTestPolicy(request.policy_source,request.policy_source==2);
#else
    CapturePolicyReader policy;CaptureSnapshot snapshot{};
    DWORD error=policy.Open();
    if(error!=ERROR_SUCCESS)EntryFailure(3); // authenticated policy mapping
    if(!policy.Read(snapshot)||!DlpSessionExplicitlyRestricted(snapshot,report.session)||
       snapshot.policy_revision!=request.policy_revision)EntryFailure(4); // initial policy
#endif
    report.entry_guards=DlpCapturePrepareEntry(nullptr);
    if((report.entry_guards&request.required_paths)!=request.required_paths)EntryFailure(5); // missing entry guards
    report.module_admission_closed=0;report.domain_ready=0;
#ifdef DLP_CAPTURE_TEST
    DlpCaptureTestPolicy(request.policy_source,request.policy_source==2);
    report.application_entry_released=1;
#else
    if(!policy.Read(snapshot)||!DlpSessionExplicitlyRestricted(snapshot,report.session)||
       snapshot.policy_revision!=request.policy_revision)EntryFailure(6); // policy after discovery
    report.authenticated_policy=1;report.policy_sequence=snapshot.sequence;
    report.policy_mode=snapshot.mode;report.policy_heartbeat=snapshot.heartbeat;report.observed_at_ms=GetTickCount64();
    report.policy_revision=snapshot.policy_revision;report.observer_ready=1;report.session_restricted=1;
    auto shared=static_cast<CaptureStartupReport*>(MapViewOfFile(Handle(request.report_mapping),FILE_MAP_WRITE,0,0,sizeof(report)));
    if(!shared)EntryFailure(7); // private report mapping
    Publish(shared);
    if(WaitForSingleObject(Handle(request.release_event),DLP_CAPTURE_STARTUP_TIMEOUT_MS)!=WAIT_OBJECT_0)
        EntryFailure(8); // coordinator release wait
    // Parent acknowledges this exact observed policy. A changed snapshot is a
    // failed attempt, never permission to continue under a different policy.
    CaptureSnapshot current{};
    if(!policy.Read(current)||current.policy_revision!=snapshot.policy_revision||!DlpSessionExplicitlyRestricted(current,report.session))
        EntryFailure(9); // release policy
    report.policy_sequence=current.sequence;report.policy_heartbeat=current.heartbeat;
    report.observed_at_ms=GetTickCount64();
    report.application_entry_released=1;Publish(shared);
    UnmapViewOfFile(shared);CloseHandle(Handle(request.report_mapping));
    CloseHandle(Handle(request.ready_event));CloseHandle(Handle(request.release_event));
#endif
    return application_entry();
}
BOOL CaptureStartupAttach(DWORD reason) {
    if(reason!=DLL_PROCESS_ATTACH||DetourIsHelperProcess())return TRUE;
    DWORD bytes=0;
    auto input=static_cast<CaptureStartupRequest*>(DetourFindPayloadEx(DLP_CAPTURE_STARTUP_GUID,&bytes));
    // Existing late injection continues to initialize through DlpCaptureStart.
    if(!input)return TRUE;
    if(bytes!=sizeof(request)||input->size!=sizeof(request)||input->version!=DLP_CAPTURE_STARTUP_VERSION||
       !input->required_paths||(input->required_paths&~DLP_CAPTURE_PATH_ALL))return FALSE;
#ifdef DLP_CAPTURE_TEST
    if(input->policy_source!=0&&input->policy_source!=2)return FALSE;
#else
    if(input->policy_source!=DLP_CAPTURE_STARTUP_SHARED_POLICY||!input->report_mapping||
       !input->ready_event||!input->release_event||!input->nonce||!input->policy_revision)return FALSE;
#endif
    if(!DetourRestoreAfterWith())return FALSE;
    request=*input;
#ifdef DLP_CAPTURE_TEST
    report.pre_entry_guarded=DlpCaptureEarlyGuards(request.policy_source);
#else
    // No policy authentication/IPC/COM/D3D work under loader lock. Unknown means
    // deny until GuardedEntry authenticates the fixed SYSTEM-owned mapping.
    report.pre_entry_guarded=DlpCaptureEarlyGuards(2);
#endif
    report.providers_pinned=report.pre_entry_guarded;
    if((report.pre_entry_guarded&request.required_paths)!=request.required_paths)return FALSE;
    application_entry=reinterpret_cast<decltype(application_entry)>(DetourGetEntryPoint(nullptr));
    if(!application_entry||DetourTransactionBegin()!=NO_ERROR)return FALSE;
    if(DetourUpdateThread(GetCurrentThread())!=NO_ERROR||
       DetourAttach(reinterpret_cast<PVOID*>(&application_entry),GuardedEntry)!=NO_ERROR) {
        DetourTransactionAbort();return FALSE;
    }
    return DetourTransactionCommit()==NO_ERROR;
}
