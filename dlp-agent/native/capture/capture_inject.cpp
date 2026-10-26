#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include "capture_admission.h"
#include "../vendor/detours/detours.h"
static bool Identity(HANDLE process,ULONGLONG created) {
    FILETIME c{},e{},k{},u{};
    return WaitForSingleObject(process,0)==WAIT_TIMEOUT&&GetProcessTimes(process,&c,&e,&k,&u)&&
        ((static_cast<ULONGLONG>(c.dwHighDateTime)<<32)|c.dwLowDateTime)==created;
}
static BYTE* ModuleBase(DWORD pid,const wchar_t* path) {
    HANDLE modules=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
    MODULEENTRY32W entry{sizeof(entry)};BYTE* base=nullptr;
    if(modules!=INVALID_HANDLE_VALUE){if(Module32FirstW(modules,&entry))do{
        if(_wcsicmp(entry.szExePath,path)==0){base=entry.modBaseAddr;break;}
    }while(Module32NextW(modules,&entry));CloseHandle(modules);}
    return base;
}
// An old DLL may still occupy this path in an already running process after an
// upgrade, where the same export has a different RVA. Executing a disk image's
// RVA in that process would run arbitrary code, so the loaded PE identity and
// the bytes at the target address must both match before any remote call.
enum class ExportCheck { Ok, ModuleImage, MissingExport, ImageMismatch };
static ExportCheck VerifiedExportOffset(HANDLE process,const wchar_t* dll,const char* name,
    const char* decorated,BYTE* remote_module,uintptr_t& offset) {
    HMODULE local=LoadLibraryExW(dll,nullptr,DONT_RESOLVE_DLL_REFERENCES);
    if(!local)return ExportCheck::ModuleImage;
    auto target=GetProcAddress(local,name);
#ifndef _WIN64
    if(!target&&decorated)target=GetProcAddress(local,decorated);
#else
    (void)decorated;
#endif
    if(!target){FreeLibrary(local);return ExportCheck::MissingExport;}
    offset=reinterpret_cast<uintptr_t>(target)-reinterpret_cast<uintptr_t>(local);
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(local);
    auto nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(local)+dos->e_lfanew);
    IMAGE_NT_HEADERS loaded{};BYTE loaded_code[32]{};SIZE_T read_headers=0,read_code=0;
    bool same_image=dos->e_magic==IMAGE_DOS_SIGNATURE&&nt->Signature==IMAGE_NT_SIGNATURE&&
        ReadProcessMemory(process,remote_module+dos->e_lfanew,&loaded,sizeof(loaded),&read_headers)&&read_headers==sizeof(loaded)&&
        loaded.Signature==nt->Signature&&loaded.FileHeader.Machine==nt->FileHeader.Machine&&
        loaded.FileHeader.TimeDateStamp==nt->FileHeader.TimeDateStamp&&
        loaded.OptionalHeader.SizeOfImage==nt->OptionalHeader.SizeOfImage&&
        loaded.OptionalHeader.AddressOfEntryPoint==nt->OptionalHeader.AddressOfEntryPoint&&
        offset<nt->OptionalHeader.SizeOfImage-sizeof(loaded_code)&&
        ReadProcessMemory(process,remote_module+offset,loaded_code,sizeof(loaded_code),&read_code)&&read_code==sizeof(loaded_code)&&
        memcmp(loaded_code,reinterpret_cast<const void*>(target),sizeof(loaded_code))==0;
    FreeLibrary(local);
    if(!same_image){offset=0;return ExportCheck::ImageMismatch;}
    return ExportCheck::Ok;
}
static int QueryError(const char* stage,DWORD error,bool indeterminate=false) {
    printf("{\"schema\":2,\"query_ok\":false,\"stage\":\"%s\",\"win32_error\":%lu,\"indeterminate\":%s,\"local_calls_drained\":false,\"module_admission_closed\":false,\"domain_ready\":false}\n",stage,error,indeterminate?"true":"false");
    return 20;
}
static bool Unsigned(const wchar_t* text,ULONGLONG& value) {
    if(!text||!*text)return false;
    for(const wchar_t* p=text;*p;++p)if(*p<L'0'||*p>L'9')return false;
    errno=0;wchar_t* end=nullptr;value=_wcstoui64(text,&end,10);
    return errno!=ERANGE&&end&&!*end;
}
static int QueryDrain(int argc,wchar_t** argv) {
    if(argc!=6)return QueryError("arguments",ERROR_BAD_ARGUMENTS);
    ULONGLONG pid_value=0,created=0,paths=0;
    if(!Unsigned(argv[2],pid_value)||!pid_value||pid_value>MAXDWORD||
       !Unsigned(argv[3],created)||!created||!Unsigned(argv[5],paths)||!paths||
       (paths&~static_cast<ULONGLONG>(DLP_CAPTURE_PATH_ALL)))return QueryError("arguments",ERROR_BAD_ARGUMENTS);
    DWORD pid=static_cast<DWORD>(pid_value);wchar_t dll[MAX_PATH]{};
    DWORD length=GetFullPathNameW(argv[4],MAX_PATH,dll,nullptr);
    if(!length||length>=MAX_PATH)return QueryError("module-path",ERROR_BAD_PATHNAME);
    HANDLE process=OpenProcess(PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION|PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|SYNCHRONIZE,FALSE,pid);
    if(!process)return QueryError("open-process",GetLastError());
    struct Process { HANDLE handle; ~Process(){CloseHandle(handle);} } owner{process};
    if(!Identity(process,created))return QueryError("process-identity",ERROR_INVALID_PARAMETER);
    BOOL target_wow=FALSE,self_wow=FALSE;
    if(!IsWow64Process(process,&target_wow)||!IsWow64Process(GetCurrentProcess(),&self_wow))return QueryError("architecture-query",GetLastError());
    if(target_wow!=self_wow)return QueryError("architecture",ERROR_BAD_EXE_FORMAT);
    DWORD session=0;if(!ProcessIdToSessionId(pid,&session))return QueryError("session",GetLastError());
    BYTE* remote_module=ModuleBase(pid,dll);
    if(!remote_module)return QueryError("module-not-loaded",ERROR_MOD_NOT_FOUND);
    uintptr_t offset=0;
    switch(VerifiedExportOffset(process,dll,"DlpCaptureQueryDrain","_DlpCaptureQueryDrain@4",remote_module,offset)) {
    case ExportCheck::ModuleImage:   return QueryError("module-image",GetLastError());
    case ExportCheck::MissingExport: return QueryError("query-export",ERROR_PROC_NOT_FOUND);
    case ExportCheck::ImageMismatch: return QueryError("loaded-image-mismatch",ERROR_REVISION_MISMATCH);
    case ExportCheck::Ok:            break;
    }
    CaptureDrainQuery request{};request.size=sizeof(request);request.version=DLP_CAPTURE_DRAIN_VERSION;request.required_paths=static_cast<uint32_t>(paths);
    void* remote=VirtualAllocEx(process,nullptr,sizeof(request),MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!remote)return QueryError("query-allocation",GetLastError());
    SIZE_T written=0;
    if(!WriteProcessMemory(process,remote,&request,sizeof(request),&written)||written!=sizeof(request)) {
        DWORD error=GetLastError();VirtualFreeEx(process,remote,0,MEM_RELEASE);return QueryError("query-write",error);
    }
    if(!Identity(process,created)||ModuleBase(pid,dll)!=remote_module) {
        VirtualFreeEx(process,remote,0,MEM_RELEASE);return QueryError("identity-before-query",ERROR_INVALID_PARAMETER);
    }
    HANDLE thread=CreateRemoteThread(process,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_module+offset),remote,0,nullptr);
    if(!thread){DWORD error=GetLastError();VirtualFreeEx(process,remote,0,MEM_RELEASE);return QueryError("query-thread",error);}
    DWORD wait=WaitForSingleObject(thread,2000),result=0;
    if(wait!=WAIT_OBJECT_0) {
        DWORD error=wait==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError();CloseHandle(thread);
        // The thread may still dereference its buffer; retaining 96 bytes in
        // this target is safer than a use-after-free. The reply is indeterminate.
        return QueryError("query-wait",error,true);
    }
    BOOL exit_ok=GetExitCodeThread(thread,&result);DWORD exit_error=GetLastError();CloseHandle(thread);
    CaptureDrainQuery reply{};SIZE_T read=0;
    BOOL read_ok=ReadProcessMemory(process,remote,&reply,sizeof(reply),&read);DWORD read_error=GetLastError();
    VirtualFreeEx(process,remote,0,MEM_RELEASE);
    if(!exit_ok)return QueryError("query-exit",exit_error,true);
    if(!read_ok||read!=sizeof(reply))return QueryError("query-read",read_error,true);
    if(!Identity(process,created)||ModuleBase(pid,dll)!=remote_module)return QueryError("identity-after-query",ERROR_INVALID_PARAMETER,true);
    if(reply.size!=sizeof(reply)||reply.version!=DLP_CAPTURE_DRAIN_VERSION||reply.pid!=pid||reply.session!=session||
       reply.required_paths!=paths||reply.local_calls_drained>1||result!=reply.local_calls_drained||
       reply.module_admission_closed||reply.domain_ready||reply.failure>CaptureDrainCounterFault||
       (reply.local_calls_drained&&(reply.failure!=CaptureDrainOk||reply.in_flight||!reply.policy_heartbeat||!reply.policy_revision||
        (reply.installed_paths&reply.required_paths)!=reply.required_paths)))
        return QueryError("invalid-query-reply",ERROR_INVALID_DATA,true);
    printf("{\"schema\":2,\"query_ok\":true,\"pid\":%lu,\"creation_time\":%llu,\"session\":%u,\"required_paths\":%u,\"installed_paths\":%u,\"failure\":%u,\"local_calls_drained\":%s,\"policy_sequence\":%u,\"policy_heartbeat\":%llu,\"policy_revision\":%llu,\"observed_at_ms\":%llu,\"in_flight\":%u,\"entered\":%llu,\"finished\":%llu,\"rejected\":%llu,\"module_admission_closed\":false,\"domain_ready\":false}\n",
        pid,created,reply.session,reply.required_paths,reply.installed_paths,reply.failure,reply.local_calls_drained?"true":"false",
        reply.policy_sequence,reply.policy_heartbeat,reply.policy_revision,reply.observed_at_ms,reply.in_flight,reply.entered,reply.finished,reply.rejected);
    return 0;
}
static int ProtectError(const char* stage,DWORD error,bool indeterminate=false) {
    printf("{\"schema\":1,\"protect_ok\":false,\"stage\":\"%s\",\"win32_error\":%lu,\"indeterminate\":%s,\"windows_seen\":0,\"windows_protected\":0,\"windows_unverified\":0}\n",
        stage,error,indeterminate?"true":"false");
    return 20;
}
// Asks the already-loaded module to exclude its own process's visible top-level
// windows from capture, and reports only what read back as excluded. Exit 0
// means every such window is confirmed excluded right now. It says nothing
// about windows created afterwards.
static int ProtectWindows(int argc,wchar_t** argv) {
    if(argc!=5)return ProtectError("arguments",ERROR_BAD_ARGUMENTS);
    ULONGLONG pid_value=0,created=0;
    if(!Unsigned(argv[2],pid_value)||!pid_value||pid_value>MAXDWORD||!Unsigned(argv[3],created)||!created)
        return ProtectError("arguments",ERROR_BAD_ARGUMENTS);
    DWORD pid=static_cast<DWORD>(pid_value);wchar_t dll[MAX_PATH]{};
    DWORD length=GetFullPathNameW(argv[4],MAX_PATH,dll,nullptr);
    if(!length||length>=MAX_PATH)return ProtectError("module-path",ERROR_BAD_PATHNAME);
    HANDLE process=OpenProcess(PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION|PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|SYNCHRONIZE,FALSE,pid);
    if(!process)return ProtectError("open-process",GetLastError());
    struct Process { HANDLE handle; ~Process(){CloseHandle(handle);} } owner{process};
    if(!Identity(process,created))return ProtectError("process-identity",ERROR_INVALID_PARAMETER);
    BOOL target_wow=FALSE,self_wow=FALSE;
    if(!IsWow64Process(process,&target_wow)||!IsWow64Process(GetCurrentProcess(),&self_wow))return ProtectError("architecture-query",GetLastError());
    if(target_wow!=self_wow)return ProtectError("architecture",ERROR_BAD_EXE_FORMAT);
    DWORD session=0;if(!ProcessIdToSessionId(pid,&session))return ProtectError("session",GetLastError());
    BYTE* remote_module=ModuleBase(pid,dll);
    if(!remote_module)return ProtectError("module-not-loaded",ERROR_MOD_NOT_FOUND);
    uintptr_t offset=0;
    switch(VerifiedExportOffset(process,dll,"DlpCaptureProtectWindows","_DlpCaptureProtectWindows@4",remote_module,offset)) {
    case ExportCheck::ModuleImage:   return ProtectError("module-image",GetLastError());
    case ExportCheck::MissingExport: return ProtectError("protect-export",ERROR_PROC_NOT_FOUND);
    case ExportCheck::ImageMismatch: return ProtectError("loaded-image-mismatch",ERROR_REVISION_MISMATCH);
    case ExportCheck::Ok:            break;
    }
    CaptureProtectRequest request{};request.size=sizeof(request);request.version=DLP_CAPTURE_PROTECT_VERSION;request.pid=pid;
    void* remote=VirtualAllocEx(process,nullptr,sizeof(request),MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    if(!remote)return ProtectError("allocation",GetLastError());
    SIZE_T written=0;
    if(!WriteProcessMemory(process,remote,&request,sizeof(request),&written)||written!=sizeof(request)) {
        DWORD error=GetLastError();VirtualFreeEx(process,remote,0,MEM_RELEASE);return ProtectError("write",error);
    }
    if(!Identity(process,created)||ModuleBase(pid,dll)!=remote_module) {
        VirtualFreeEx(process,remote,0,MEM_RELEASE);return ProtectError("identity-before-call",ERROR_INVALID_PARAMETER);
    }
    HANDLE thread=CreateRemoteThread(process,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_module+offset),remote,0,nullptr);
    if(!thread){DWORD error=GetLastError();VirtualFreeEx(process,remote,0,MEM_RELEASE);return ProtectError("thread",error);}
    DWORD wait=WaitForSingleObject(thread,5000),result=0;
    if(wait!=WAIT_OBJECT_0) {
        DWORD error=wait==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError();CloseHandle(thread);
        // The thread may still dereference its buffer, so retaining 40 bytes in
        // this target is safer than a use-after-free. The outcome is unknown.
        return ProtectError("wait",error,true);
    }
    BOOL exit_ok=GetExitCodeThread(thread,&result);DWORD exit_error=GetLastError();CloseHandle(thread);
    CaptureProtectRequest reply{};SIZE_T read=0;
    BOOL read_ok=ReadProcessMemory(process,remote,&reply,sizeof(reply),&read);DWORD read_error=GetLastError();
    VirtualFreeEx(process,remote,0,MEM_RELEASE);
    if(!exit_ok)return ProtectError("exit",exit_error,true);
    if(!read_ok||read!=sizeof(reply))return ProtectError("read",read_error,true);
    if(!Identity(process,created)||ModuleBase(pid,dll)!=remote_module)return ProtectError("identity-after-call",ERROR_INVALID_PARAMETER,true);
    if(reply.size!=sizeof(reply)||reply.version!=DLP_CAPTURE_PROTECT_VERSION||reply.pid!=pid||reply.session!=session||
       reply.windows_protected>reply.windows_seen||(result!=0&&result!=1)||
       reply.holding>1||
       (result==1&&(reply.failure!=CaptureProtectOk||!reply.holding||reply.windows_unverified||
        reply.windows_protected!=reply.windows_seen)))
        return ProtectError("invalid-reply",ERROR_INVALID_DATA,true);
    printf("{\"schema\":1,\"protect_ok\":%s,\"pid\":%lu,\"creation_time\":%llu,\"session\":%u,\"failure\":%u,\"windows_seen\":%u,\"windows_protected\":%u,\"windows_unverified\":%u,\"win32_error\":%lu,\"holding\":%s}\n",
        result==1?"true":"false",pid,created,reply.session,reply.failure,reply.windows_seen,
        reply.windows_protected,reply.windows_unverified,reply.win32_error,reply.holding?"true":"false");
    return result==1?0:21;
}
// Called with exact PID + creation time; never execute a caller-supplied command.
// A matching architecture helper owns all target addresses (including WOW64).
int wmain(int argc,wchar_t** argv){
    if(argc>1&&wcscmp(argv[1],L"--drain")==0)return QueryDrain(argc,argv);
    if(argc>1&&wcscmp(argv[1],L"--protect")==0)return ProtectWindows(argc,argv);
    if(argc!=4)return 2;
    ULONGLONG parsed_pid=0,created=0;
    if(!Unsigned(argv[1],parsed_pid)||!parsed_pid||parsed_pid>MAXDWORD||!Unsigned(argv[2],created)||!created)return 2;
    DWORD pid=static_cast<DWORD>(parsed_pid);wchar_t dll[MAX_PATH]{};
    DWORD path_length=GetFullPathNameW(argv[3],MAX_PATH,dll,nullptr);
    if(!path_length||path_length>=MAX_PATH||GetFileAttributesW(dll)==INVALID_FILE_ATTRIBUTES)return 3;
    HANDLE process=OpenProcess(PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION|PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|SYNCHRONIZE,FALSE,pid);
    if(!process)return 4;
    if(!Identity(process,created)){CloseHandle(process);return 5;}
    BOOL target_wow=FALSE,self_wow=FALSE;
    if(!IsWow64Process(process,&target_wow)||!IsWow64Process(GetCurrentProcess(),&self_wow)||target_wow!=self_wow){CloseHandle(process);return 14;}
    // Locate the module independently: GetExitCodeThread cannot return an x64 HMODULE.
    HMODULE local=LoadLibraryExW(dll,nullptr,DONT_RESOLVE_DLL_REFERENCES);
    if(!local){CloseHandle(process);return 6;}
    auto start=GetProcAddress(local,"DlpCaptureStart");
#ifndef _WIN64
    if(!start)start=GetProcAddress(local,"_DlpCaptureStart@4");
#endif
    if(!start){FreeLibrary(local);CloseHandle(process);return 6;}
    uintptr_t offset=reinterpret_cast<uintptr_t>(start)-reinterpret_cast<uintptr_t>(local);
    const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(local);
    DWORD nt_offset=static_cast<DWORD>(dos->e_lfanew);
    IMAGE_NT_HEADERS expected=*reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(local)+nt_offset);
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE||expected.Signature!=IMAGE_NT_SIGNATURE||offset>=expected.OptionalHeader.SizeOfImage){FreeLibrary(local);CloseHandle(process);return 6;}
    FreeLibrary(local);
    SIZE_T bytes=(wcslen(dll)+1)*sizeof(wchar_t);void* remote=VirtualAllocEx(process,nullptr,bytes,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!remote){CloseHandle(process);return 7;}
    SIZE_T written=0;HANDLE load=nullptr;
    if(WriteProcessMemory(process,remote,dll,bytes,&written)&&written==bytes){
        // Resolve LoadLibraryW in the target's kernel32 using the module's own
        // architecture and symbol offset, not an x64 pointer passed to x86.
        HMODULE kernel=GetModuleHandleW(L"kernel32.dll");auto loader=GetProcAddress(kernel,"LoadLibraryW");
        HMODULE containing=nullptr;
        if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,reinterpret_cast<LPCWSTR>(loader),&containing)){VirtualFreeEx(process,remote,0,MEM_RELEASE);CloseHandle(process);return 8;}
        wchar_t name[MAX_PATH]{};if(!GetModuleFileNameW(containing,name,MAX_PATH)){VirtualFreeEx(process,remote,0,MEM_RELEASE);CloseHandle(process);return 8;}
        const wchar_t* base=wcsrchr(name,L'\\');base=base?base+1:name;
        HANDLE modules=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);MODULEENTRY32W entry{sizeof(entry)};BYTE* module_base=nullptr;
        if(modules!=INVALID_HANDLE_VALUE){if(Module32FirstW(modules,&entry))do{if(_wcsicmp(entry.szModule,base)==0){module_base=entry.modBaseAddr;break;}}while(Module32NextW(modules,&entry));CloseHandle(modules);}
        if(module_base){auto address=reinterpret_cast<LPTHREAD_START_ROUTINE>(module_base+(reinterpret_cast<uintptr_t>(loader)-reinterpret_cast<uintptr_t>(containing)));load=CreateRemoteThread(process,nullptr,0,address,remote,0,nullptr);}
    }
    if(!load){VirtualFreeEx(process,remote,0,MEM_RELEASE);CloseHandle(process);return 8;}
    DWORD wait=WaitForSingleObject(load,5000);CloseHandle(load);
    // The load thread may still use its argument on timeout: never free it early.
    if(wait!=WAIT_OBJECT_0){CloseHandle(process);return 9;}
    VirtualFreeEx(process,remote,0,MEM_RELEASE);
    HANDLE modules=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);MODULEENTRY32W entry{sizeof(entry)};BYTE* module_base=nullptr;
    if(modules!=INVALID_HANDLE_VALUE){if(Module32FirstW(modules,&entry))do{if(_wcsicmp(entry.szExePath,dll)==0){module_base=entry.modBaseAddr;break;}}while(Module32NextW(modules,&entry));CloseHandle(modules);}
    if(!module_base){CloseHandle(process);return 10;}
    // An old DLL may still occupy this path in an existing process after an
    // upgrade. Its exports can have different RVAs. Refuse to execute a disk
    // image's RVA in that process unless the loaded PE identity matches.
    IMAGE_NT_HEADERS loaded{};SIZE_T read=0;
    bool compatible=ReadProcessMemory(process,module_base+nt_offset,&loaded,sizeof(loaded),&read)&&read==sizeof(loaded)&&
        loaded.Signature==expected.Signature&&loaded.FileHeader.Machine==expected.FileHeader.Machine&&
        loaded.FileHeader.TimeDateStamp==expected.FileHeader.TimeDateStamp&&
        loaded.OptionalHeader.SizeOfImage==expected.OptionalHeader.SizeOfImage&&
        loaded.OptionalHeader.AddressOfEntryPoint==expected.OptionalHeader.AddressOfEntryPoint;
    if(!compatible){CloseHandle(process);return 15;}
    if(!Identity(process,created)||ModuleBase(pid,dll)!=module_base){CloseHandle(process);return 5;}
    HANDLE init=CreateRemoteThread(process,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(module_base+offset),nullptr,0,nullptr);
    if(!init){CloseHandle(process);return 11;}
    wait=WaitForSingleObject(init,5000);DWORD initialized=0;if(wait==WAIT_OBJECT_0)GetExitCodeThread(init,&initialized);CloseHandle(init);
    bool same_identity=Identity(process,created);CloseHandle(process);
    if(!same_identity)return 5;
    if(wait!=WAIT_OBJECT_0)return 12;return initialized==1?0:13;
}
