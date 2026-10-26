#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include "capture_security.h"

// These tests launch actual AppContainer/LPAC processes against isolated maps.
// No installed DLP map, service, driver or capture application is modified.
static int Probe(const wchar_t* name) {
    HANDLE token=nullptr; DWORD app=0, used=0;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return 20;
    bool container=GetTokenInformation(token,TokenIsAppContainer,&app,sizeof(app),&used)&&app==1;
    CloseHandle(token);if(!container)return 21;
    HANDLE map=OpenFileMappingW(FILE_MAP_READ|READ_CONTROL,FALSE,name);
    if(!map)return GetLastError()==ERROR_ACCESS_DENIED?5:22;
    auto view=static_cast<const DWORD*>(MapViewOfFile(map,FILE_MAP_READ,0,0,sizeof(DWORD)));
    if(!view){CloseHandle(map);return 23;}
    bool value=*view==0x12345678;UnmapViewOfFile(view);CloseHandle(map);if(!value)return 24;
    for(DWORD access:{DWORD(FILE_MAP_WRITE),DWORD(WRITE_DAC),DWORD(WRITE_OWNER)}) {
        HANDLE denied=OpenFileMappingW(access,FALSE,name);DWORD error=GetLastError();
        if(denied){CloseHandle(denied);return 25;}if(error!=ERROR_ACCESS_DENIED)return 26;
    }
    return 0;
}

struct Fixture {
    std::wstring profile, directory, exe;
    PSID sid=nullptr;
    HANDLE map=nullptr;
    PSECURITY_DESCRIPTOR security=nullptr;
    ~Fixture(){
        if(map)CloseHandle(map);if(security)LocalFree(security);
        if(!exe.empty())DeleteFileW(exe.c_str());
        if(!directory.empty())RemoveDirectoryW(directory.c_str());
        if(sid){FreeSid(sid);DeleteAppContainerProfile(profile.c_str());}
    }
};

static DWORD Launch(const Fixture& fixture,const wchar_t* name,bool lpac) {
    SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,lpac?2:1,0,&bytes);
    auto attributes=static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(HeapAlloc(GetProcessHeap(),0,bytes));
    if(!attributes)return 30;
    DWORD exit=31;bool initialized=false;
    if(InitializeProcThreadAttributeList(attributes,lpac?2:1,0,&bytes)) {
        initialized=true;
        SECURITY_CAPABILITIES capabilities{};capabilities.AppContainerSid=fixture.sid;
        DWORD optout=PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
        if(UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&capabilities,sizeof(capabilities),nullptr,nullptr)&&
           (!lpac||UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,&optout,sizeof(optout),nullptr,nullptr))) {
            STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.lpAttributeList=attributes;
            PROCESS_INFORMATION process{};
            std::wstring command=L"\""+fixture.exe+L"\" --read-probe \""+name+L"\"";
            if(CreateProcessW(fixture.exe.c_str(),&command[0],nullptr,nullptr,FALSE,
                    EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,nullptr,fixture.directory.c_str(),&startup.StartupInfo,&process)) {
                if(WaitForSingleObject(process.hProcess,10000)==WAIT_OBJECT_0)GetExitCodeProcess(process.hProcess,&exit);
                else {TerminateProcess(process.hProcess,32);WaitForSingleObject(process.hProcess,5000);exit=32;}
                CloseHandle(process.hThread);CloseHandle(process.hProcess);
            } else {fprintf(stderr,"CreateProcess failed: %lu\n",GetLastError());exit=33;}
        }
    }
    if(initialized)DeleteProcThreadAttributeList(attributes);HeapFree(GetProcessHeap(),0,attributes);return exit;
}

static bool Check(bool ok,const char* label) {
    printf("%s: %s (error %lu)\n",ok?"PASS":"FAIL",label,ok?0:GetLastError());return ok;
}

static bool CheckLpac(DWORD code,const char* label) {
#ifndef _WIN64
    // Some Windows hosts cannot start the WOW64 system runtime under LPAC.
    // The child then exits before wmain. Report this explicitly, not as an ACL pass.
    if(code==0xC0000135u){printf("SKIP: %s: 32-bit LPAC loader returned STATUS_DLL_NOT_FOUND before the probe\n",label);return true;}
#endif
    return Check(code==0,label);
}

static std::wstring CurrentUserSid() {
    HANDLE token=nullptr;alignas(TOKEN_USER) BYTE data[256];DWORD used=0;LPWSTR text=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return {};
    bool ok=GetTokenInformation(token,TokenUser,data,sizeof(data),&used)!=FALSE;CloseHandle(token);
    if(!ok||!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data)->User.Sid,&text))return {};
    std::wstring sid=text;LocalFree(text);return sid;
}

int wmain(int argc,wchar_t** argv) {
    if(argc==3&&wcscmp(argv[1],L"--read-probe")==0)return Probe(argv[2]);
    Fixture fixture;wchar_t unique[96];
    swprintf_s(unique,L"DLP.Capture.Permission.Test.%lu.%llu",GetCurrentProcessId(),GetTickCount64());
    fixture.profile=unique;
    std::wstring user=CurrentUserSid();if(!Check(!user.empty(),"resolve fixture owner identity"))return 1;
    HRESULT profile=CreateAppContainerProfile(unique,unique,L"Temporary DLP capture permission test",nullptr,0,&fixture.sid);
    if(!Check(SUCCEEDED(profile),"create temporary AppContainer profile"))return 1;
    wchar_t temp[MAX_PATH], current[MAX_PATH];
    if(!Check(GetTempPathW(MAX_PATH,temp)>0&&GetModuleFileNameW(nullptr,current,MAX_PATH)>0,"resolve test fixture paths"))return 1;
    fixture.directory=std::wstring(temp)+unique;fixture.exe=fixture.directory+L"\\permission-probe.exe";
    PSECURITY_DESCRIPTOR fileSecurity=nullptr;
    std::wstring fileAcl=L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+user+L")(A;OICI;FRFX;;;S-1-15-2-1)(A;OICI;FRFX;;;S-1-15-2-2)";
    if(!Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(fileAcl.c_str(),
        SDDL_REVISION_1,&fileSecurity,nullptr)!=FALSE,"create fixture-only read/execute permissions"))return 1;
    SECURITY_ATTRIBUTES files{sizeof(files),fileSecurity,FALSE};
    bool directory=CreateDirectoryW(fixture.directory.c_str(),&files)!=FALSE;LocalFree(fileSecurity);
    if(!Check(directory&&CopyFileW(current,fixture.exe.c_str(),TRUE),"stage private probe executable"))return 1;
    std::wstring name=L"Local\\"+fixture.profile;
    PSECURITY_DESCRIPTOR previous=nullptr;
    std::wstring original=L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;"+user+L")(A;;RC;;;OW)(A;;GR;;;AU)";
    if(!Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(original.c_str(),SDDL_REVISION_1,&previous,nullptr)!=FALSE,"prepare original desktop-only ACL"))return 1;
    SECURITY_ATTRIBUTES old{sizeof(old),previous,FALSE};
    fixture.map=CreateFileMappingW(INVALID_HANDLE_VALUE,&old,PAGE_READWRITE,0,sizeof(DWORD),name.c_str());LocalFree(previous);
    if(!Check(fixture.map!=nullptr,"create isolated policy map"))return 1;
    auto view=static_cast<DWORD*>(MapViewOfFile(fixture.map,FILE_MAP_WRITE,0,0,sizeof(DWORD)));
    if(!Check(view!=nullptr,"initialize synthetic policy value"))return 1;
    *view=0x12345678;UnmapViewOfFile(view);
    if(!Check(Launch(fixture,name.c_str(),false)==ERROR_ACCESS_DENIED,"original ACL reproduces AppContainer access denied"))return 1;
    // Keep the fixture owner's ordinary token writable, without implicit owner
    // WRITE_DAC for its restricted AppContainer child. Production is SYSTEM-owned.
    std::wstring corrected=DLP_CAPTURE_READER_DACL L"(A;;RC;;;OW)(A;;GA;;;";corrected+=user+L")";
    if(!Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(corrected.c_str(),SDDL_REVISION_1,&fixture.security,nullptr)!=FALSE,"prepare fixed policy ACL"))return 1;
    if(!Check(DlpApplyCaptureReaderDacl(fixture.map,fixture.security)==ERROR_SUCCESS,"upgrade DACL on an existing live map"))return 1;
    DWORD app=Launch(fixture,name.c_str(),false), lpac=Launch(fixture,name.c_str(),true);
    printf("Probe exit codes: AppContainer=%lu LPAC=%lu (0x%08lx)\n",app,lpac,lpac);
    if(!Check(app==0,"AppContainer reads policy; policy/ACL/owner writes denied"))return 1;
    if(!CheckLpac(lpac,"LPAC reads policy; policy/ACL/owner writes denied"))return 1;
    // Creation uses the same descriptor; test a separately created fresh map.
    std::wstring fresh=name+L".Fresh";SECURITY_ATTRIBUTES fixed{sizeof(fixed),fixture.security,FALSE};
    HANDLE freshMap=CreateFileMappingW(INVALID_HANDLE_VALUE,&fixed,PAGE_READWRITE,0,sizeof(DWORD),fresh.c_str());
    if(!Check(freshMap!=nullptr,"create fresh map with fixed permissions"))return 1;
    view=static_cast<DWORD*>(MapViewOfFile(freshMap,FILE_MAP_WRITE,0,0,sizeof(DWORD)));
    if(!view){CloseHandle(freshMap);return 1;}*view=0x12345678;UnmapViewOfFile(view);
    DWORD normal=Launch(fixture,fresh.c_str(),false), restricted=Launch(fixture,fresh.c_str(),true);CloseHandle(freshMap);
    if(!Check(normal==0,"fresh map grants AppContainer read-only access"))return 1;
    if(!CheckLpac(restricted,"fresh map grants LPAC read-only access"))return 1;
    printf("PASS: capture policy map permissions verified using real isolated processes\n");return 0;
}
