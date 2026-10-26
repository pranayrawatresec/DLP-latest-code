#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <fcntl.h>
#include <io.h>
#include "capture_policy.h"
#include "capture_security.h"
// Only the installed LocalSystem agent starts this publisher. A public read-only
// policy map avoids IPC/waits/ML in capture callbacks. Standard users cannot write.
int wmain(){
    HANDLE token=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return 2;
    alignas(TOKEN_USER) BYTE buffer[256];DWORD used=0;bool system=false;
    if(GetTokenInformation(token,TokenUser,buffer,sizeof(buffer),&used)){
        BYTE sid[SECURITY_MAX_SID_SIZE];DWORD size=sizeof(sid);
        system=CreateWellKnownSid(WinLocalSystemSid,nullptr,sid,&size)&&EqualSid(reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid,sid);
    }CloseHandle(token);if(!system){fwprintf(stderr,L"capture publisher requires LocalSystem\n");return 2;}
    PSECURITY_DESCRIPTOR sd=nullptr;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(DlpCaptureMapSecurity,SDDL_REVISION_1,&sd,nullptr))return 3;
    SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    HANDLE map=CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,sizeof(CaptureSnapshot),DLP_CAPTURE_MAPPING);
    DWORD error=GetLastError();
    // A stale map still held by injected processes is reused only if SYSTEM owns
    // it; opening with ALL_ACCESS already rejects ordinary-user object squatting.
    if(!map){LocalFree(sd);return 4;}
    if(error==ERROR_ALREADY_EXISTS){PSID owner=nullptr;PSECURITY_DESCRIPTOR existing=nullptr;
        BYTE sid[SECURITY_MAX_SID_SIZE];DWORD size=sizeof(sid);
        if(GetSecurityInfo(map,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION,&owner,nullptr,nullptr,nullptr,&existing)!=ERROR_SUCCESS ||
            !CreateWellKnownSid(WinLocalSystemSid,nullptr,sid,&size)||!EqualSid(owner,sid)){if(existing)LocalFree(existing);LocalFree(sd);CloseHandle(map);return 4;}
        LocalFree(existing);
    }
    DWORD permissions=DlpApplyCaptureReaderDacl(map,sd);LocalFree(sd);
    if(permissions!=ERROR_SUCCESS){CloseHandle(map);return 4;}
    auto shared=static_cast<CaptureSnapshot*>(MapViewOfFile(map,FILE_MAP_WRITE,0,0,sizeof(CaptureSnapshot)));if(!shared){CloseHandle(map);return 5;}
    _setmode(_fileno(stdin),_O_BINARY);_setmode(_fileno(stdout),_O_BINARY);CaptureSnapshot next{};
    while(fread(&next,1,sizeof(next),stdin)==sizeof(next)){
        if(next.magic!=DLP_CAPTURE_MAGIC||next.version!=DLP_CAPTURE_VERSION||next.mode>2||next.count>DLP_CAPTURE_MAX_SESSIONS||!next.policy_revision)break;
        LONG odd=InterlockedIncrement(reinterpret_cast<volatile LONG*>(&shared->sequence));if(!(odd&1))odd=InterlockedIncrement(reinterpret_cast<volatile LONG*>(&shared->sequence));
        shared->magic=next.magic;shared->version=next.version;shared->mode=next.mode;
        shared->observer_ready=next.observer_ready;shared->count=next.count;
        shared->policy_revision=next.policy_revision;
        memcpy(shared->sessions,next.sessions,sizeof(next.sessions));shared->heartbeat=GetTickCount64();
        MemoryBarrier();InterlockedExchange(reinterpret_cast<volatile LONG*>(&shared->sequence),odd+1);
        if(fwrite("READY\n",1,6,stdout)!=6||fflush(stdout)!=0)break;
    }
    // Do not publish Off on an unexpected exit. Cached Enforce expires to deny.
    UnmapViewOfFile(shared);CloseHandle(map);return feof(stdin)?0:6;
}
