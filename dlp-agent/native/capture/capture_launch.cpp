#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "capture_startup.h"
#include "capture_admission.h"
#include "capture_policy_reader.h"
#include "../vendor/detours/detours.h"

static std::wstring Quote(const wchar_t* value) {
    std::wstring result=L"\"";size_t slashes=0;
    for(;*value;++value){if(*value==L'\\'){++slashes;continue;}
        result.append(slashes*(*value==L'"'?2:1),L'\\');slashes=0;
        if(*value==L'"')result+=L'\\';result+=*value;}
    result.append(slashes*2,L'\\');return result+L'"';
}
static DWORD Failure(const char* stage,DWORD error) {
    fprintf(stderr,"{\"schema\":2,\"event\":\"startup_failed\",\"stage\":\"%s\",\"win32_error\":%lu,\"domain_ready\":false}\n",stage,error);
    return error?error:ERROR_GEN_FAILURE;
}
static bool Identity(HANDLE process,DWORD pid,uint64_t created,DWORD session) {
    FILETIME c{},e{},k{},u{};DWORD actual_session=MAXDWORD;
    return WaitForSingleObject(process,0)==WAIT_TIMEOUT&&GetProcessTimes(process,&c,&e,&k,&u)&&
        ((static_cast<uint64_t>(c.dwHighDateTime)<<32)|c.dwLowDateTime)==created&&
        ProcessIdToSessionId(pid,&actual_session)&&actual_session==session;
}
static uint64_t FileTimeValue(const FILETIME& time) {
    return (static_cast<uint64_t>(time.dwHighDateTime)<<32)|time.dwLowDateTime;
}
static bool TokenData(HANDLE token,TOKEN_INFORMATION_CLASS kind,std::vector<BYTE>& data) {
    DWORD bytes=0;GetTokenInformation(token,kind,nullptr,0,&bytes);
    if(!bytes)return false;data.resize(bytes);
    return GetTokenInformation(token,kind,data.data(),bytes,&bytes)!=FALSE;
}
// A caller with an arbitrary SYSTEM token is insufficient. The service SID
// binds this privileged route to the installed DLPAgent service identity.
static bool ServiceIdentity() {
    HANDLE token=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;
    std::vector<BYTE> user,groups;bool valid=TokenData(token,TokenUser,user)&&TokenData(token,TokenGroups,groups);
    CloseHandle(token);
    if(!valid||!IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,WinLocalSystemSid))return false;
    DWORD sid_bytes=0,domain_chars=0;SID_NAME_USE use{};
    LookupAccountNameW(nullptr,L"NT SERVICE\\DLPAgent",nullptr,&sid_bytes,nullptr,&domain_chars,&use);
    if(!sid_bytes)return false;std::vector<BYTE> sid(sid_bytes);std::vector<wchar_t> domain(domain_chars);
    if(!LookupAccountNameW(nullptr,L"NT SERVICE\\DLPAgent",sid.data(),&sid_bytes,domain.data(),&domain_chars,&use))return false;
    const auto* memberships=reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    for(DWORD i=0;i<memberships->GroupCount;++i) {
        const auto& group=memberships->Groups[i];
        if((group.Attributes&SE_GROUP_ENABLED)&&!(group.Attributes&SE_GROUP_USE_FOR_DENY_ONLY)&&EqualSid(group.Sid,sid.data()))return true;
    }
    return false;
}
struct InteractiveUser {
    HANDLE token=nullptr;LPVOID environment=nullptr;std::vector<BYTE> user;
    ~InteractiveUser(){if(environment)DestroyEnvironmentBlock(environment);if(token)CloseHandle(token);}
    bool Prepare(DWORD session) {
        LPWSTR state_buffer=nullptr;DWORD state_bytes=0;
        if(!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,session,WTSConnectState,&state_buffer,&state_bytes))return false;
        bool active=state_bytes==sizeof(WTS_CONNECTSTATE_CLASS)&&*reinterpret_cast<WTS_CONNECTSTATE_CLASS*>(state_buffer)==WTSActive;
        WTSFreeMemory(state_buffer);if(!active){SetLastError(ERROR_CTX_WINSTATION_NOT_FOUND);return false;}
        HANDLE source=nullptr;if(!WTSQueryUserToken(session,&source))return false;
        bool copied=DuplicateTokenEx(source,MAXIMUM_ALLOWED,nullptr,SecurityImpersonation,TokenPrimary,&token)!=FALSE;
        DWORD error=GetLastError();CloseHandle(source);if(!copied){SetLastError(error);return false;}
        DWORD token_session=MAXDWORD,bytes=0;
        if(!TokenData(token,TokenUser,user)||!GetTokenInformation(token,TokenSessionId,&token_session,sizeof(token_session),&bytes))return false;
        if(token_session!=session||IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,WinLocalSystemSid)){SetLastError(ERROR_ACCESS_DENIED);return false;}
        return CreateEnvironmentBlock(&environment,token,FALSE)!=FALSE;
    }
    bool Matches(HANDLE child,DWORD session) const {
        HANDLE child_token=nullptr;if(!OpenProcessToken(child,TOKEN_QUERY,&child_token))return false;
        std::vector<BYTE> child_user;DWORD child_session=MAXDWORD,bytes=0;
        bool valid=TokenData(child_token,TokenUser,child_user)&&GetTokenInformation(child_token,TokenSessionId,&child_session,sizeof(child_session),&bytes);
        CloseHandle(child_token);if(!valid)return false;
        PSID actual=reinterpret_cast<TOKEN_USER*>(child_user.data())->User.Sid;
        return child_session==session&&!IsWellKnownSid(actual,WinLocalSystemSid)&&EqualSid(actual,reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid);
    }
};
// Detours invokes this synchronously on the caller's thread. The kernel permit
// is bound to that exact process/thread identity, never a session-wide opening.
static HANDLE interactive_token=nullptr;
static DWORD interactive_creator_thread=0;
static bool interactive_create_used=false;
static BOOL WINAPI CreateInteractiveProcess(LPCWSTR application,LPWSTR command,LPSECURITY_ATTRIBUTES process_security,
    LPSECURITY_ATTRIBUTES thread_security,BOOL inherit,DWORD flags,LPVOID environment,LPCWSTR directory,
    LPSTARTUPINFOW startup,LPPROCESS_INFORMATION child) {
    if(!interactive_token||inherit||interactive_create_used||GetCurrentThreadId()!=interactive_creator_thread){SetLastError(ERROR_ACCESS_DENIED);return FALSE;}
    interactive_create_used=true;
    return CreateProcessAsUserW(interactive_token,application,command,process_security,thread_security,FALSE,flags,environment,directory,startup,child);
}
struct ApplicationJob {
    HANDLE handle=nullptr;
    ~ApplicationJob(){if(handle)CloseHandle(handle);}
    bool Create() {
        handle=CreateJobObjectW(nullptr,nullptr);if(!handle)return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        return SetInformationJobObject(handle,JobObjectExtendedLimitInformation,&limits,sizeof(limits))!=FALSE;
    }
    bool KeepReleasedApplication() {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        return SetInformationJobObject(handle,JobObjectExtendedLimitInformation,&limits,sizeof(limits))!=FALSE;
    }
};
struct StartupChannel {
    HANDLE mapping=nullptr,ready=nullptr,release=nullptr;
    CaptureStartupReport* shared=nullptr;uint64_t nonce=0;
    DWORD last_wait=WAIT_FAILED;
    ~StartupChannel(){if(shared)UnmapViewOfFile(shared);if(mapping)CloseHandle(mapping);if(ready)CloseHandle(ready);if(release)CloseHandle(release);}
    bool Create() {
        if(BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&nonce),sizeof(nonce),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)return false;
        nonce&=0x7fffffffffffffffull;if(!nonce)return false;
        mapping=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,sizeof(CaptureStartupReport),nullptr);
        ready=CreateEventW(nullptr,FALSE,FALSE,nullptr);release=CreateEventW(nullptr,FALSE,FALSE,nullptr);
        if(!mapping||!ready||!release)return false;
        shared=static_cast<CaptureStartupReport*>(MapViewOfFile(mapping,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(CaptureStartupReport)));
        return shared!=nullptr;
    }
    bool CopyHandles(HANDLE child,CaptureStartupRequest& request) {
        HANDLE target=nullptr;
        if(!DuplicateHandle(GetCurrentProcess(),mapping,child,&target,0,FALSE,DUPLICATE_SAME_ACCESS))return false;
        request.report_mapping=static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target));
        if(!DuplicateHandle(GetCurrentProcess(),ready,child,&target,0,FALSE,DUPLICATE_SAME_ACCESS))return false;
        request.ready_event=static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target));
        if(!DuplicateHandle(GetCurrentProcess(),release,child,&target,0,FALSE,DUPLICATE_SAME_ACCESS))return false;
        request.release_event=static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target));request.nonce=nonce;return true;
    }
    bool Wait(HANDLE child,CaptureStartupReport& report) {
        HANDLE handles[]={ready,child};
        last_wait=WaitForMultipleObjects(2,handles,FALSE,DLP_CAPTURE_STARTUP_TIMEOUT_MS);
        if(last_wait!=WAIT_OBJECT_0)return false;
        MemoryBarrier();memcpy(&report,shared,sizeof(report));return true;
    }
    void FailureDetails(HANDLE child,const char* phase) const {
        CaptureStartupReport state{};MemoryBarrier();memcpy(&state,shared,sizeof(state));
        DWORD exit_code=0;BOOL exit_known=GetExitCodeProcess(child,&exit_code);
        fprintf(stderr,"{\"schema\":2,\"event\":\"startup_diagnostic\",\"phase\":\"%s\",\"wait_result\":%lu,\"child_exit_known\":%s,\"child_exit_code\":%lu,\"report_size\":%u,\"report_version\":%u,\"initialization_stage\":%u,\"entry_reached\":%u,\"entry_guards\":%u,\"pre_entry_guarded\":%u,\"providers_pinned\":%u,\"required_paths\":%u,\"pid\":%u,\"session\":%u,\"creation_time\":%llu,\"policy_revision\":%llu,\"policy_sequence\":%u,\"observed_at_ms\":%llu,\"authenticated_policy\":%u,\"application_entry_released\":%u,\"domain_ready\":false}\n",
            phase,last_wait,exit_known?"true":"false",exit_code,state.size,state.version,state.initialization_error,state.entry_reached,
            state.entry_guards,state.pre_entry_guarded,state.providers_pinned,state.required_paths,state.pid,state.session,state.creation_time,
            state.policy_revision,state.policy_sequence,state.observed_at_ms,state.authenticated_policy,state.application_entry_released);fflush(stderr);
    }
};
// Only NUL is inherited by the application. In particular, its TLS callbacks
// cannot consume the coordinator's stdin protocol through an inherited handle.
struct ChildIo {
    HANDLE null_file=INVALID_HANDLE_VALUE;
    HANDLE startup_job=nullptr;
    LPPROC_THREAD_ATTRIBUTE_LIST attributes=nullptr;bool initialized=false;
    ~ChildIo(){if(initialized)DeleteProcThreadAttributeList(attributes);if(attributes)HeapFree(GetProcessHeap(),0,attributes);if(null_file!=INVALID_HANDLE_VALUE)CloseHandle(null_file);}
    bool Prepare(STARTUPINFOEXW& startup,bool inherit_io,HANDLE job) {
        if(inherit_io) {
            SECURITY_ATTRIBUTES inheritable{sizeof(inheritable),nullptr,TRUE};
            null_file=CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&inheritable,OPEN_EXISTING,0,nullptr);
            if(null_file==INVALID_HANDLE_VALUE)return false;
        }
        DWORD count=inherit_io?2:1;SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,count,0,&bytes);
        attributes=static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(),0,bytes));if(!attributes)return false;
        if(!InitializeProcThreadAttributeList(attributes,count,0,&bytes))return false;initialized=true;
        // Keep the attribute value alive through CreateProcess. Membership is
        // atomic with create, unlike assigning the job to the child afterward.
        startup_job=job;
        if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&startup_job,sizeof(startup_job),nullptr,nullptr))return false;
        if(inherit_io) {
            if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,&null_file,sizeof(null_file),nullptr,nullptr))return false;
            startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput=startup.StartupInfo.hStdOutput=startup.StartupInfo.hStdError=null_file;
        }
        startup.StartupInfo.cb=sizeof(startup);
        startup.lpAttributeList=attributes;return true;
    }
};
static bool ReportValid(const CaptureStartupReport& r,const CaptureStartupRequest& request,DWORD flavor,
    const PROCESS_INFORMATION& child,uint64_t created,DWORD session,bool released,CapturePolicyReader& policy) {
    CaptureSnapshot snapshot{};ULONGLONG now=GetTickCount64();
    return Identity(child.hProcess,child.dwProcessId,created,session)&&
        r.size==sizeof(r)&&r.version==DLP_CAPTURE_STARTUP_VERSION&&r.evidence_flavor==flavor&&
        r.pid==child.dwProcessId&&r.creation_time==created&&r.session==session&&r.nonce==request.nonce&&
        r.required_paths==request.required_paths&&r.entry_reached==1&&r.application_entry_released==(released?1u:0u)&&
        !r.initialization_error&&!r.domain_ready&&!r.module_admission_closed&&!r.reserved&&
        (r.pre_entry_guarded&request.required_paths)==request.required_paths&&
        (r.entry_guards&request.required_paths)==request.required_paths&&
        (r.providers_pinned&request.required_paths)==request.required_paths&&
        r.authenticated_policy==1&&r.policy_mode==2&&r.observer_ready==1&&r.session_restricted==1&&
        r.policy_revision==request.policy_revision&&r.policy_heartbeat&&now>=r.observed_at_ms&&now-r.observed_at_ms<=5000&&
        policy.Read(snapshot)&&snapshot.policy_revision==request.policy_revision&&DlpSessionExplicitlyRestricted(snapshot,session);
}
static void PrintReport(const CaptureStartupReport& r,const char* event) {
    printf("{\"schema\":2,\"event\":\"%s\",\"evidence_flavor\":%u,\"pid\":%u,\"creation_time\":%llu,\"session\":%u,\"required_paths\":%u,\"pre_entry_guarded\":%u,\"entry_guards\":%u,\"providers_pinned\":%u,\"policy_sequence\":%u,\"policy_mode\":%u,\"policy_revision\":%llu,\"policy_heartbeat\":%llu,\"observed_at_ms\":%llu,\"nonce\":%llu,\"authenticated_policy\":true,\"observer_ready\":true,\"session_restricted\":true,\"application_entry_released\":%s,\"module_admission_closed\":false,\"domain_ready\":false}\n",
        event,r.evidence_flavor,r.pid,r.creation_time,r.session,r.required_paths,r.pre_entry_guarded,r.entry_guards,r.providers_pinned,
        r.policy_sequence,r.policy_mode,r.policy_revision,r.policy_heartbeat,r.observed_at_ms,r.nonce,r.application_entry_released?"true":"false");fflush(stdout);
}
static bool CoordinatorCommand(const char* command,uint64_t nonce) {
    HANDLE input=GetStdHandle(STD_INPUT_HANDLE);char line[96]{};DWORD used=0;
    ULONGLONG deadline=GetTickCount64()+DLP_CAPTURE_STARTUP_TIMEOUT_MS;
    while(GetTickCount64()<deadline) {
        DWORD available=0;if(!PeekNamedPipe(input,nullptr,0,nullptr,&available,nullptr))return false;
        if(!available){Sleep(10);continue;}
        char next=0;DWORD count=0;if(!ReadFile(input,&next,1,&count,nullptr)||count!=1)return false;
        if(next=='\n'){line[used]=0;char expected[96]{};sprintf_s(expected,"%s %llu",command,nonce);return strcmp(line,expected)==0;}
        if(next=='\r')continue;if(used+1>=sizeof(line))return false;line[used++]=next;
    }
    return false;
}
int wmain(int argc,wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    bool service_mode=argc>1&&wcscmp(argv[1],L"--session")==0;int offset=service_mode?2:0;
    if(argc<5+offset){fprintf(stderr,"capture-launch.exe [--session ID] <hook.dll> <shared|off|enforce> <paths 1..15> <exe> [arguments]\n");return ERROR_BAD_ARGUMENTS;}
    bool shared_mode=wcscmp(argv[2+offset],L"shared")==0;
    DWORD mode=shared_mode?DLP_CAPTURE_STARTUP_SHARED_POLICY:(wcscmp(argv[2+offset],L"enforce")==0?2:0);
    if((!mode&&wcscmp(argv[2+offset],L"off")!=0)||(service_mode&&!shared_mode))return ERROR_BAD_ARGUMENTS;
    wchar_t* end=nullptr;unsigned long paths=wcstoul(argv[3+offset],&end,10);
    if(!end||*end||!paths||(paths&~DLP_CAPTURE_PATH_ALL))return ERROR_BAD_ARGUMENTS;
    DWORD session=0;CapturePolicyReader policy;CaptureSnapshot initial{};InteractiveUser interactive;
    if(service_mode) {
        session=wcstoul(argv[2],&end,10);
        if(!end||end==argv[2]||*end||session==0||session==MAXDWORD)return ERROR_BAD_ARGUMENTS;
        if(!ServiceIdentity())return static_cast<int>(Failure("service-identity",ERROR_ACCESS_DENIED));
        if(!interactive.Prepare(session))return static_cast<int>(Failure("interactive-user-token",GetLastError()));
    }
    wchar_t dll[MAX_PATH]{},exe[MAX_PATH]{};DWORD length=GetFullPathNameW(argv[1+offset],MAX_PATH,dll,nullptr);
    if(!length||length>=MAX_PATH)return static_cast<int>(Failure("dll-path",ERROR_BAD_PATHNAME));
    if(GetFileAttributesW(dll)==INVALID_FILE_ATTRIBUTES)return static_cast<int>(Failure("dll-file",GetLastError()));
    HMODULE image=LoadLibraryExW(dll,nullptr,DONT_RESOLVE_DLL_REFERENCES);
    if(!image)return static_cast<int>(Failure("bootstrap-image",GetLastError()));
    FARPROC marker=GetProcAddress(image,"DlpCaptureStartupMarker"),query=GetProcAddress(image,"DlpCaptureQueryStartup");
    auto flavor_pointer=reinterpret_cast<const DWORD*>(GetProcAddress(image,"DlpCaptureStartupFlavor"));
#ifndef _WIN64
    if(!query)query=GetProcAddress(image,"_DlpCaptureQueryStartup@4");
    if(!flavor_pointer)flavor_pointer=reinterpret_cast<const DWORD*>(GetProcAddress(image,"_DlpCaptureStartupFlavor"));
#endif
    DWORD flavor=flavor_pointer?*flavor_pointer:0;
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    constexpr DWORD production_flavor=3;
#else
    constexpr DWORD production_flavor=1;
#endif
    bool bootstrap=marker&&query&&GetProcAddress(image,MAKEINTRESOURCEA(1))==marker&&flavor==(shared_mode?production_flavor:2u);
    FreeLibrary(image);if(!bootstrap)return static_cast<int>(Failure("bootstrap-contract",ERROR_PROC_NOT_FOUND));
    if(shared_mode) {
        if(!service_mode&&(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||session==0))return static_cast<int>(Failure("interactive-launch-context-required",ERROR_NOT_SUPPORTED));
        DWORD error=policy.Open();if(error!=ERROR_SUCCESS)return static_cast<int>(Failure("authenticated-policy",error));
        if(!policy.Read(initial)||!DlpSessionExplicitlyRestricted(initial,session))return static_cast<int>(Failure("restricted-policy-required",ERROR_ACCESS_DENIED));
    }
    length=GetFullPathNameW(argv[4+offset],MAX_PATH,exe,nullptr);
    if(!length||length>=MAX_PATH)return static_cast<int>(Failure("exe-path",ERROR_BAD_PATHNAME));
    DWORD binary=0;if(!GetBinaryTypeW(exe,&binary))return static_cast<int>(Failure("exe-file",GetLastError()));
#ifdef _WIN64
    constexpr DWORD expected=SCS_64BIT_BINARY;
#else
    constexpr DWORD expected=SCS_32BIT_BINARY;
#endif
    if(binary!=expected)return static_cast<int>(Failure("architecture",ERROR_BAD_EXE_FORMAT));
    char import[MAX_PATH]{};BOOL substituted=FALSE;
    if(!WideCharToMultiByte(CP_ACP,WC_NO_BEST_FIT_CHARS,dll,-1,import,MAX_PATH,nullptr,&substituted)||substituted)return static_cast<int>(Failure("dll-import-encoding",ERROR_NO_UNICODE_TRANSLATION));
    std::wstring command=Quote(exe);for(int i=5+offset;i<argc;++i){command+=L' ';command+=Quote(argv[i]);}
    std::vector<wchar_t> mutable_command(command.begin(),command.end());mutable_command.push_back(0);
    STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(STARTUPINFOW);ChildIo io;StartupChannel channel;ApplicationJob job;
    DWORD flags=CREATE_SUSPENDED;
    if(shared_mode){if(!channel.Create()||!job.Create()||!io.Prepare(startup,!service_mode,job.handle))return static_cast<int>(Failure("startup-channel",GetLastError()));
        flags|=EXTENDED_STARTUPINFO_PRESENT;}
    if(service_mode) {
        // Windows does not permit inherited handles across sessions. Private IPC
        // is duplicated after creation; console applications receive no window.
        startup.StartupInfo.lpDesktop=const_cast<LPWSTR>(L"winsta0\\default");flags|=CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW;
        FILETIME created{},thread_created{},exited{},kernel{},user{};
        if(!GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user)||!GetThreadTimes(GetCurrentThread(),&thread_created,&exited,&kernel,&user))return static_cast<int>(Failure("creator-identity",GetLastError()));
        printf("{\"schema\":2,\"event\":\"creator_prepared\",\"creator_pid\":%lu,\"creator_created\":%llu,\"creator_tid\":%lu,\"thread_created\":%llu,\"session\":%lu,\"nonce\":%llu,\"domain_ready\":false}\n",
            GetCurrentProcessId(),FileTimeValue(created),GetCurrentThreadId(),FileTimeValue(thread_created),session,channel.nonce);fflush(stdout);
        if(!CoordinatorCommand("create",channel.nonce))return static_cast<int>(Failure("creator-permit",ERROR_CANCELLED));
        CaptureSnapshot current{};
        if(!policy.Read(current)||current.policy_revision!=initial.policy_revision||!DlpSessionExplicitlyRestricted(current,session))return static_cast<int>(Failure("creator-policy-changed",ERROR_ACCESS_DENIED));
        interactive_token=interactive.token;
        interactive_creator_thread=GetCurrentThreadId();interactive_create_used=false;
    }
    PROCESS_INFORMATION child{};
    BOOL launched=DetourCreateProcessWithDllExW(exe,mutable_command.data(),nullptr,nullptr,shared_mode&&!service_mode?TRUE:FALSE,flags,
        service_mode?interactive.environment:nullptr,nullptr,&startup.StartupInfo,&child,import,service_mode?CreateInteractiveProcess:nullptr);
    DWORD create_error=GetLastError();interactive_token=nullptr;interactive_creator_thread=0;
    if(!launched)return static_cast<int>(Failure("create",create_error));
    CaptureStartupRequest request{sizeof(request),DLP_CAPTURE_STARTUP_VERSION,paths,mode};request.policy_revision=initial.policy_revision;
    DWORD failure=0;FILETIME created{},exited{},kernel{},user{};uint64_t creation=0;
    if(shared_mode) {
        if(!GetProcessTimes(child.hProcess,&created,&exited,&kernel,&user)||!channel.CopyHandles(child.hProcess,request))failure=GetLastError();
        creation=(static_cast<uint64_t>(created.dwHighDateTime)<<32)|created.dwLowDateTime;
        if(service_mode&&!interactive.Matches(child.hProcess,session))failure=ERROR_ACCESS_DENIED;
    }
    if(!failure&&!DetourCopyPayloadToProcess(child.hProcess,DLP_CAPTURE_STARTUP_GUID,&request,sizeof(request)))failure=GetLastError();
    if(!failure&&ResumeThread(child.hThread)==static_cast<DWORD>(-1))failure=GetLastError();CloseHandle(child.hThread);
    if(!failure&&shared_mode) {
        CaptureStartupReport report{};
        if(!channel.Wait(child.hProcess,report)||!ReportValid(report,request,flavor,child,creation,session,false,policy)){
            channel.FailureDetails(child.hProcess,"preparation");failure=ERROR_INVALID_DATA;}
        else {
            PrintReport(report,"startup_prepared");
            if(!CoordinatorCommand("release",request.nonce))failure=ERROR_CANCELLED;
            else if(!ReportValid(report,request,flavor,child,creation,session,false,policy)||!SetEvent(channel.release))failure=ERROR_INVALID_DATA;
            else if(!channel.Wait(child.hProcess,report)||!ReportValid(report,request,flavor,child,creation,session,true,policy)){
                channel.FailureDetails(child.hProcess,"release");failure=ERROR_INVALID_DATA;}
            else if(!job.KeepReleasedApplication())failure=GetLastError();
            else PrintReport(report,"startup_released");
        }
    }
    if(failure){TerminateProcess(child.hProcess,failure);WaitForSingleObject(child.hProcess,5000);CloseHandle(child.hProcess);return static_cast<int>(Failure("startup-handshake",failure));}
    if(shared_mode){CloseHandle(child.hProcess);return 0;}
    DWORD wait=WaitForSingleObject(child.hProcess,30000),code=ERROR_GEN_FAILURE;
    if(wait==WAIT_OBJECT_0){if(!GetExitCodeProcess(child.hProcess,&code))code=GetLastError();}
    else {code=wait==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError();TerminateProcess(child.hProcess,code);WaitForSingleObject(child.hProcess,5000);}
    CloseHandle(child.hProcess);printf("{\"diagnostic_child_exit\":%lu,\"domain_ready\":false}\n",code);return static_cast<int>(code);
}
