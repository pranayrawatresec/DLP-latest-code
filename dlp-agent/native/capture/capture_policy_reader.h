#pragma once
#include <windows.h>
#include <aclapi.h>
#include "capture_policy.h"

inline bool DlpReadCaptureSnapshot(const CaptureSnapshot* shared,CaptureSnapshot& result) {
    if(!shared)return false;
    for(unsigned retry=0;retry<3;++retry) {
        LONG before=*reinterpret_cast<const volatile LONG*>(&shared->sequence);
        if(before&1)continue;
        MemoryBarrier();memcpy(&result,shared,sizeof(result));MemoryBarrier();
        LONG after=*reinterpret_cast<const volatile LONG*>(&shared->sequence);
        if(before==after&&result.sequence==static_cast<uint32_t>(after))return true;
    }
    return false;
}
inline bool DlpHealthyCaptureSnapshot(const CaptureSnapshot& snapshot,ULONGLONG now) {
    return snapshot.magic==DLP_CAPTURE_MAGIC&&snapshot.version==DLP_CAPTURE_VERSION&&
        snapshot.mode<=2&&snapshot.count<=DLP_CAPTURE_MAX_SESSIONS&&!(snapshot.sequence&1)&&
        snapshot.heartbeat&&now>=snapshot.heartbeat&&now-snapshot.heartbeat<=5000&&
        (snapshot.mode!=2||snapshot.observer_ready!=0);
}
inline bool DlpSessionExplicitlyRestricted(const CaptureSnapshot& snapshot,DWORD session) {
    if(snapshot.mode!=2||!snapshot.observer_ready||!snapshot.policy_revision||snapshot.count>DLP_CAPTURE_MAX_SESSIONS)return false;
    for(uint32_t i=0;i<snapshot.count;++i)if(snapshot.sessions[i]==session)return true;
    return false;
}
// Owner authentication and mapping occur outside loader lock. Keeping the
// handle alive also prevents name replacement while a startup is verified.
inline DWORD DlpOpenTrustedCapturePolicy(HANDLE& mapping,const CaptureSnapshot*& shared) {
    mapping=OpenFileMappingW(FILE_MAP_READ|READ_CONTROL,FALSE,DLP_CAPTURE_MAPPING);
    if(!mapping)return GetLastError();
    PSID owner=nullptr;PSECURITY_DESCRIPTOR security=nullptr;
    DWORD error=GetSecurityInfo(mapping,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION,&owner,nullptr,nullptr,nullptr,&security);
    BYTE system_sid[SECURITY_MAX_SID_SIZE];DWORD size=sizeof(system_sid);
    bool trusted=error==ERROR_SUCCESS&&owner&&CreateWellKnownSid(WinLocalSystemSid,nullptr,system_sid,&size)&&EqualSid(owner,system_sid);
    if(security)LocalFree(security);
    if(!trusted){CloseHandle(mapping);mapping=nullptr;return error==ERROR_SUCCESS?ERROR_INVALID_OWNER:error;}
    shared=static_cast<const CaptureSnapshot*>(MapViewOfFile(mapping,FILE_MAP_READ,0,0,sizeof(CaptureSnapshot)));
    if(!shared){error=GetLastError();CloseHandle(mapping);mapping=nullptr;return error;}
    return ERROR_SUCCESS;
}
class CapturePolicyReader {
public:
    HANDLE mapping=nullptr;
    const CaptureSnapshot* shared=nullptr;
    ~CapturePolicyReader(){if(shared)UnmapViewOfFile(shared);if(mapping)CloseHandle(mapping);}
    DWORD Open(){return DlpOpenTrustedCapturePolicy(mapping,shared);}
    bool Read(CaptureSnapshot& value) const {return DlpReadCaptureSnapshot(shared,value)&&DlpHealthyCaptureSnapshot(value,GetTickCount64());}
};
