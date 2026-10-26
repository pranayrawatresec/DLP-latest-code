#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include "capture_policy.h"
#include "capture_security.h"
#ifndef DLP_CAPTURE_SHARED_FIXTURE
#error This publisher must never target the installed policy mapping.
#endif
int wmain(int argc,wchar_t** argv) {
    if(argc!=3&&argc!=4)return ERROR_BAD_ARGUMENTS;
    DWORD session=wcstoul(argv[1],nullptr,10),seconds=wcstoul(argv[2],nullptr,10);
    if(!session||seconds<5||seconds>300)return ERROR_BAD_ARGUMENTS;
    HANDLE token=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return ERROR_ACCESS_DENIED;
    alignas(TOKEN_USER) BYTE user[256]{};DWORD used=0;BYTE sid[SECURITY_MAX_SID_SIZE];DWORD size=sizeof(sid);
    bool system=GetTokenInformation(token,TokenUser,user,sizeof(user),&used)&&
        CreateWellKnownSid(WinLocalSystemSid,nullptr,sid,&size)&&EqualSid(reinterpret_cast<TOKEN_USER*>(user)->User.Sid,sid);
    CloseHandle(token);if(!system){fprintf(stderr,"Isolated publisher requires LocalSystem.\n");return ERROR_ACCESS_DENIED;}
    PSECURITY_DESCRIPTOR security=nullptr;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(DlpCaptureMapSecurity,SDDL_REVISION_1,&security,nullptr))return static_cast<int>(GetLastError());
    SECURITY_ATTRIBUTES attributes{sizeof(attributes),security,FALSE};
    HANDLE mapping=CreateFileMappingW(INVALID_HANDLE_VALUE,&attributes,PAGE_READWRITE,0,sizeof(CaptureSnapshot),DLP_CAPTURE_MAPPING);
    DWORD error=GetLastError();LocalFree(security);
    if(!mapping)return static_cast<int>(error);
    if(error==ERROR_ALREADY_EXISTS){CloseHandle(mapping);return ERROR_ALREADY_EXISTS;}
    auto shared=static_cast<CaptureSnapshot*>(MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,sizeof(CaptureSnapshot)));
    if(!shared){error=GetLastError();CloseHandle(mapping);return static_cast<int>(error);}
    DWORD mode=2,ready=1,target=session;
    if(argc==4){if(wcscmp(argv[3],L"off")==0)mode=0;else if(wcscmp(argv[3],L"unready")==0)ready=0;
        else if(wcscmp(argv[3],L"wrong-session")==0)target=session+1;else {UnmapViewOfFile(shared);CloseHandle(mapping);return ERROR_BAD_ARGUMENTS;}}
    ULONGLONG deadline=GetTickCount64()+seconds*1000ull;bool first=true;
    while(GetTickCount64()<deadline) {
        LONG odd=InterlockedIncrement(reinterpret_cast<volatile LONG*>(&shared->sequence));
        shared->magic=DLP_CAPTURE_MAGIC;shared->version=DLP_CAPTURE_VERSION;shared->mode=mode;
        shared->heartbeat=GetTickCount64();shared->policy_revision=42;shared->observer_ready=ready;
        shared->count=1;shared->sessions[0]=target;MemoryBarrier();
        InterlockedExchange(reinterpret_cast<volatile LONG*>(&shared->sequence),odd+1);
        if(first){printf("{\"publisher_ready\":true,\"session\":%lu,\"policy_revision\":42,\"duration_seconds\":%lu}\n",target,seconds);fflush(stdout);first=false;}
        Sleep(200);
    }
    // Preserve final Enforce state: expiry remains fail-closed for readers.
    UnmapViewOfFile(shared);CloseHandle(mapping);return 0;
}
