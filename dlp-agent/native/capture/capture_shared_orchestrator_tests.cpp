// Isolated VM test runner. This is never a production payload or admission source.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wtsapi32.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "capture_policy_reader.h"

static std::wstring Quote(const std::wstring& value) {
    std::wstring result=L"\"";size_t slashes=0;
    for(wchar_t ch:value){if(ch==L'\\'){++slashes;continue;}
        result.append(slashes*(ch==L'"'?2:1),L'\\');slashes=0;
        if(ch==L'"')result+=L'\\';result+=ch;}
    result.append(slashes*2,L'\\');return result+L'"';
}
static DWORD Failure(const char* stage,DWORD error) {
    fprintf(stderr,"{\"fixture_orchestrator\":true,\"ok\":false,\"stage\":\"%s\",\"win32_error\":%lu,\"domain_ready\":false}\n",stage,error);
    return error?error:ERROR_GEN_FAILURE;
}
static bool ReadUser(HANDLE token,std::vector<BYTE>& buffer) {
    DWORD bytes=0;GetTokenInformation(token,TokenUser,nullptr,0,&bytes);
    if(!bytes)return false;buffer.resize(bytes);return GetTokenInformation(token,TokenUser,buffer.data(),bytes,&bytes)!=FALSE;
}
static bool SystemIdentity() {
    HANDLE token=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return false;
    std::vector<BYTE> user;bool ok=ReadUser(token,user)&&IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,WinLocalSystemSid);
    CloseHandle(token);return ok;
}
struct OwnedProcess {
    PROCESS_INFORMATION process{};
    ~OwnedProcess(){if(process.hThread)CloseHandle(process.hThread);if(process.hProcess){
        if(WaitForSingleObject(process.hProcess,0)==WAIT_TIMEOUT){TerminateProcess(process.hProcess,ERROR_CANCELLED);WaitForSingleObject(process.hProcess,5000);}
        CloseHandle(process.hProcess);}}
};
struct TestUser {
    HANDLE token=nullptr;LPVOID environment=nullptr;std::vector<BYTE> identity;
    ~TestUser(){if(environment)DestroyEnvironmentBlock(environment);if(token)CloseHandle(token);}
    bool Prepare(DWORD session) {
        LPWSTR state=nullptr;DWORD bytes=0;
        if(!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,session,WTSConnectState,&state,&bytes))return false;
        bool active=bytes==sizeof(WTS_CONNECTSTATE_CLASS)&&*reinterpret_cast<WTS_CONNECTSTATE_CLASS*>(state)==WTSActive;
        WTSFreeMemory(state);if(!active){SetLastError(ERROR_CTX_WINSTATION_NOT_FOUND);return false;}
        HANDLE source=nullptr;if(!WTSQueryUserToken(session,&source))return false;
        bool copied=DuplicateTokenEx(source,MAXIMUM_ALLOWED,nullptr,SecurityImpersonation,TokenPrimary,&token)!=FALSE;
        DWORD error=GetLastError();CloseHandle(source);if(!copied){SetLastError(error);return false;}
        DWORD token_session=MAXDWORD;
        if(!ReadUser(token,identity)||!GetTokenInformation(token,TokenSessionId,&token_session,sizeof(token_session),&bytes))return false;
        if(token_session!=session||IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(identity.data())->User.Sid,WinLocalSystemSid)){SetLastError(ERROR_ACCESS_DENIED);return false;}
        return CreateEnvironmentBlock(&environment,token,FALSE)!=FALSE;
    }
    bool Matches(HANDLE process,DWORD session) const {
        HANDLE actual=nullptr;if(!OpenProcessToken(process,TOKEN_QUERY,&actual))return false;
        DWORD actual_session=MAXDWORD,bytes=0;std::vector<BYTE> user;
        bool same=ReadUser(actual,user)&&GetTokenInformation(actual,TokenSessionId,&actual_session,sizeof(actual_session),&bytes)&&
            actual_session==session&&EqualSid(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid,reinterpret_cast<const TOKEN_USER*>(identity.data())->User.Sid);
        CloseHandle(actual);return same;
    }
};
struct ChildJob {
    HANDLE job=nullptr;
    LPPROC_THREAD_ATTRIBUTE_LIST attributes=nullptr;bool initialized=false;
    ~ChildJob(){if(initialized)DeleteProcThreadAttributeList(attributes);if(attributes)HeapFree(GetProcessHeap(),0,attributes);if(job)CloseHandle(job);}
    bool Prepare(STARTUPINFOEXW& startup) {
        job=CreateJobObjectW(nullptr,nullptr);if(!job)return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))return false;
        SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,1,0,&bytes);
        attributes=static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(),0,bytes));if(!attributes)return false;
        if(!InitializeProcThreadAttributeList(attributes,1,0,&bytes))return false;initialized=true;
        if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),nullptr,nullptr))return false;
        startup.StartupInfo.cb=sizeof(startup);startup.lpAttributeList=attributes;return true;
    }
};
int wmain(int argc,wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(argc!=3){fprintf(stderr,"capture-shared-orchestrator-test.exe <active session> <existing user-writable result directory>\n");return ERROR_BAD_ARGUMENTS;}
    wchar_t* end=nullptr;DWORD session=wcstoul(argv[1],&end,10);
    if(!end||end==argv[1]||*end||!session||session==MAXDWORD)return ERROR_BAD_ARGUMENTS;
    if(!SystemIdentity())return static_cast<int>(Failure("system-required",ERROR_ACCESS_DENIED));
    wchar_t self[MAX_PATH]{},results[MAX_PATH]{},system[MAX_PATH]{};
    DWORD length=GetModuleFileNameW(nullptr,self,MAX_PATH);
    if(!length||length>=MAX_PATH)return static_cast<int>(Failure("self-path",ERROR_BAD_PATHNAME));
    std::wstring directory(self);size_t slash=directory.find_last_of(L"\\/");if(slash==std::wstring::npos)return ERROR_BAD_PATHNAME;directory.resize(slash);
    length=GetFullPathNameW(argv[2],MAX_PATH,results,nullptr);
    DWORD attributes=GetFileAttributesW(results);
    if(!length||length>=MAX_PATH||attributes==INVALID_FILE_ATTRIBUTES||!(attributes&FILE_ATTRIBUTE_DIRECTORY))return static_cast<int>(Failure("result-directory",ERROR_PATH_NOT_FOUND));
    length=GetSystemDirectoryW(system,MAX_PATH);if(!length||length>=MAX_PATH)return static_cast<int>(Failure("powershell-directory",ERROR_BAD_PATHNAME));
    std::wstring powershell=std::wstring(system)+L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    std::wstring publisher=directory+L"\\capture-shared-publisher-test.exe";
    std::wstring script=directory+L"\\invoke-shared-user-test.ps1";
    if(GetFileAttributesW(script.c_str())==INVALID_FILE_ATTRIBUTES)return static_cast<int>(Failure("user-script",ERROR_FILE_NOT_FOUND));
    TestUser user;if(!user.Prepare(session))return static_cast<int>(Failure("user-token",GetLastError()));
    // Do not join somebody else's fixture mapping, even if its owner is SYSTEM.
    HANDLE existing=OpenFileMappingW(FILE_MAP_READ,FALSE,DLP_CAPTURE_MAPPING);
    if(existing){CloseHandle(existing);return static_cast<int>(Failure("fixture-already-running",ERROR_ALREADY_EXISTS));}
    if(GetLastError()!=ERROR_FILE_NOT_FOUND)return static_cast<int>(Failure("fixture-map-access",GetLastError()));
    OwnedProcess publication;STARTUPINFOW startup{};startup.cb=sizeof(startup);
    std::wstring command=Quote(publisher)+L" "+std::to_wstring(session)+L" 120";
    if(!CreateProcessW(publisher.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,directory.c_str(),&startup,&publication.process))return static_cast<int>(Failure("publisher-create",GetLastError()));
    CapturePolicyReader policy;CaptureSnapshot snapshot{};ULONGLONG deadline=GetTickCount64()+5000;bool opened=false,ready=false;
    while(GetTickCount64()<deadline&&WaitForSingleObject(publication.process.hProcess,0)==WAIT_TIMEOUT) {
        if(!opened)opened=policy.Open()==ERROR_SUCCESS;
        if(opened&&policy.Read(snapshot)&&snapshot.policy_revision==42&&DlpSessionExplicitlyRestricted(snapshot,session)){ready=true;break;}
        Sleep(25);
    }
    if(!ready)return static_cast<int>(Failure("fixture-policy-ready",ERROR_INVALID_DATA));
#ifdef _WIN64
    constexpr wchar_t architecture[]=L"x64";
#else
    constexpr wchar_t architecture[]=L"x86";
#endif
    command=Quote(powershell)+L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "+Quote(script)+
        L" -Architecture "+architecture+L" -BinaryDirectory "+Quote(directory)+L" -ResultDirectory "+Quote(results)+L" -ExpectedSession "+std::to_wstring(session);
    OwnedProcess test;ChildJob job;STARTUPINFOEXW user_startup{};
    if(!job.Prepare(user_startup))return static_cast<int>(Failure("user-test-job",GetLastError()));
    user_startup.StartupInfo.lpDesktop=const_cast<LPWSTR>(L"winsta0\\default");
    if(!CreateProcessAsUserW(user.token,powershell.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,
        user.environment,directory.c_str(),&user_startup.StartupInfo,&test.process))return static_cast<int>(Failure("user-test-create",GetLastError()));
    if(!user.Matches(test.process.hProcess,session))return static_cast<int>(Failure("user-test-identity",ERROR_ACCESS_DENIED));
    // Atomic creation-time membership binds this job to the user's session.
    // It contains this test tree only; cleanup cannot hit existing apps.
    if(ResumeThread(test.process.hThread)==static_cast<DWORD>(-1))return static_cast<int>(Failure("user-test-resume",GetLastError()));
    HANDLE watched[]={test.process.hProcess,publication.process.hProcess};
    DWORD wait=WaitForMultipleObjects(2,watched,FALSE,90000),code=ERROR_TIMEOUT;
    if(wait==WAIT_OBJECT_0){if(!GetExitCodeProcess(test.process.hProcess,&code))code=GetLastError();}
    else if(wait==WAIT_OBJECT_0+1)code=ERROR_BROKEN_PIPE;
    else if(wait!=WAIT_TIMEOUT)code=GetLastError();
    printf("{\"fixture_orchestrator\":true,\"ok\":%s,\"user_session\":%lu,\"user_test_pid\":%lu,\"exit_code\":%lu,\"domain_ready\":false}\n",code==0?"true":"false",session,test.process.dwProcessId,code);
    return static_cast<int>(code);
}
