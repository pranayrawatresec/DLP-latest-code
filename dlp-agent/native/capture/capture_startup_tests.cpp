#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxgi1_5.h>
#include <d3d11.h>
#include <roapi.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <wrl/client.h>
#include <stdio.h>
#include <stdlib.h>
#include "capture_startup.h"
#include "capture_admission.h"
using Microsoft::WRL::ComPtr;
namespace WGC=ABI::Windows::Graphics::Capture;
namespace DX=ABI::Windows::Graphics::DirectX;
namespace D3D=ABI::Windows::Graphics::DirectX::Direct3D11;
extern "C" __declspec(dllimport) DWORD WINAPI DlpStartupImportObserved();
static volatile LONG tls_ran,tls_gdi_denied,tls_factory_denied,tls_wgc_denied;
static BOOL tls_print_result;
static DWORD tls_print_error;
static void NTAPI TlsProbe(PVOID,DWORD reason,PVOID) {
    if(reason!=DLL_PROCESS_ATTACH)return;
    // A hidden fixture has no sensitive pixels. The first capture is attempted
    // from executable TLS, before CRT/main and before heavy bootstrap discovery.
    HWND window=CreateWindowExW(0,L"STATIC",L"Synthetic startup fixture",WS_POPUP,0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    HDC source=GetDC(window),memory=CreateCompatibleDC(source);
    HBITMAP bitmap=CreateCompatibleBitmap(source,8,8);HGDIOBJ previous=SelectObject(memory,bitmap);
    SetLastError(0);BOOL result=BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY);
    tls_gdi_denied=!result&&GetLastError()==ERROR_ACCESS_DENIED;
    SetLastError(0);tls_print_result=PrintWindow(window,memory,0);tls_print_error=GetLastError();
    SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);DestroyWindow(window);
    IDXGIFactory1* factory=nullptr;HRESULT hr=CreateDXGIFactory1(__uuidof(IDXGIFactory1),reinterpret_cast<void**>(&factory));
    tls_factory_denied=hr==E_ACCESSDENIED&&!factory;if(factory)factory->Release();
    HSTRING name=nullptr;const wchar_t* type=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    if(SUCCEEDED(WindowsCreateString(type,static_cast<UINT32>(wcslen(type)),&name))) {
        IUnknown* activation=nullptr;hr=RoGetActivationFactory(name,__uuidof(IUnknown),reinterpret_cast<void**>(&activation));
        tls_wgc_denied=hr==E_ACCESSDENIED&&!activation;if(activation)activation->Release();WindowsDeleteString(name);
    }
    tls_ran=1;
}
#ifdef _WIN64
#pragma comment(linker,"/INCLUDE:_tls_used")
#pragma comment(linker,"/INCLUDE:dlp_startup_tls")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK dlp_startup_tls=TlsProbe;
#pragma const_seg()
#else
#pragma comment(linker,"/INCLUDE:__tls_used")
#pragma comment(linker,"/INCLUDE:_dlp_startup_tls")
#pragma data_seg(".CRT$XLB")
extern "C" PIMAGE_TLS_CALLBACK dlp_startup_tls=TlsProbe;
#pragma data_seg()
#endif
#ifdef DLP_CAPTURE_SHARED_FIXTURE
// The installed legacy agent can inject its production DLL into this private
// fixture. A private policy name does not prevent two hook implementations from
// patching the same exports. Observe only modules already loaded in this owned
// process; this helper never loads or instruments another process.
static bool ObserveInstalledCapture(const char* phase) {
    DWORD previous_error=GetLastError();HMODULE installed=nullptr;
    if(!GetModuleHandleExW(0,L"dlp-capture.dll",&installed)) {
        printf("module observation: phase=%s installed_capture_present=false pid=%lu\n",phase,GetCurrentProcessId());
        fflush(stdout);SetLastError(previous_error);return false;
    }
    wchar_t path[32768]{};char encoded[32768]{};
    DWORD length=GetModuleFileNameW(installed,path,static_cast<DWORD>(_countof(path)));
    bool complete=length!=0&&length<_countof(path);
    if(complete&&!WideCharToMultiByte(CP_UTF8,0,path,-1,encoded,static_cast<int>(sizeof(encoded)),nullptr,nullptr))complete=false;
    auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(installed);
    WORD machine=0;DWORD timestamp=0,image_size=0;
    if(dos->e_magic==IMAGE_DOS_SIGNATURE&&dos->e_lfanew>0&&dos->e_lfanew<0x100000) {
        auto pe=reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const BYTE*>(installed)+dos->e_lfanew);
        if(pe->Signature==IMAGE_NT_SIGNATURE) {
            machine=pe->FileHeader.Machine;timestamp=pe->FileHeader.TimeDateStamp;image_size=pe->OptionalHeader.SizeOfImage;
        }
    }
    printf("module observation: phase=%s installed_capture_present=true pid=%lu machine=%u pe_timestamp=%lu image_size=%lu path_complete=%s path=%s\n",
        phase,GetCurrentProcessId(),static_cast<unsigned>(machine),timestamp,image_size,complete?"true":"false",complete?encoded:"<unavailable>");
    fflush(stdout);FreeLibrary(installed);SetLastError(previous_error);return true;
}
#endif
static unsigned checks;
static void Check(bool ok,const char* label){++checks;if(!ok){
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    // The controlled application's stderr is deliberately NUL. Its stdout is
    // the owned fixture log opened at entry, so preserve failed assertions there.
    DWORD error=GetLastError();ObserveInstalledCapture("assertion-failure");
    fprintf(stdout,"FAIL %s (last error %lu)\n",label,error);fflush(stdout);
#else
    fprintf(stderr,"FAIL %s (last error %lu)\n",label,GetLastError());
#endif
    exit(1);}}
static FARPROC Export(HMODULE dll,const char* plain,const char* decorated) {
    FARPROC value=GetProcAddress(dll,plain);
#ifndef _WIN64
    if(!value)value=GetProcAddress(dll,decorated);
#else
    (void)decorated;
#endif
    return value;
}
int wmain(int argc,wchar_t** argv) {
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    if(argc!=3)return ERROR_BAD_ARGUMENTS;
    FILE* log=nullptr;if(_wfreopen_s(&log,argv[2],L"w",stdout)!=0||!log)return ERROR_OPEN_FAILED;
    ObserveInstalledCapture("entry");
    // Give the installed one-second polling injector a bounded observation
    // window. A loaded legacy DLL is evidence of co-residence, not by itself
    // proof that it caused any particular assertion failure.
    Sleep(2500);ObserveInstalledCapture("before-assertions");
#else
    if(argc!=2)return ERROR_BAD_ARGUMENTS;
#endif
    bool enforce=wcscmp(argv[1],L"enforce")==0||wcscmp(argv[1],L"enforce-hold")==0;
#ifndef DLP_CAPTURE_SHARED_FIXTURE
    bool hold=wcscmp(argv[1],L"enforce-hold")==0||wcscmp(argv[1],L"off-hold")==0;
#endif
    bool baseline=wcscmp(argv[1],L"baseline")==0;
    Check(tls_ran==1,"TLS probe ran before main");
    if(baseline){Check(!tls_gdi_denied&&!tls_factory_denied&&!tls_wgc_denied,"uncontrolled TLS has no capture guard");Check(DlpStartupImportObserved()==1,"uncontrolled imported initializer has no capture guard");printf("PASS baseline: %u checks\n",checks);return 0;}
    Check(DlpStartupImportObserved()==(enforce?31u:1u),"imported DLL initializer first GDI/PrintWindow/DXGI/WGC operations respect policy");
    Check((tls_gdi_denied!=0)==enforce,"first TLS GDI operation respects early policy");
    Check((tls_factory_denied!=0)==enforce,"first TLS DXGI factory respects early policy");
    Check((tls_wgc_denied!=0)==enforce,"first TLS WGC activation respects early policy");
    Check(enforce?(!tls_print_result&&tls_print_error==ERROR_ACCESS_DENIED):tls_print_error!=ERROR_ACCESS_DENIED,"first TLS PrintWindow respects early policy");
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    HMODULE module=GetModuleHandleW(L"dlp-capture-shared-fixture.dll");
#else
    HMODULE module=GetModuleHandleW(L"dlp-capture-startup-test.dll");
#endif
    Check(module!=nullptr,"bootstrap loaded before entry");
    auto query=reinterpret_cast<DWORD(WINAPI*)(void*)>(Export(module,"DlpCaptureQueryStartup","_DlpCaptureQueryStartup@4"));
    auto drain=reinterpret_cast<DWORD(WINAPI*)(void*)>(Export(module,"DlpCaptureQueryDrain","_DlpCaptureQueryDrain@4"));
    Check(query&&drain,"diagnostic query exports");
    CaptureStartupReport report{sizeof(report),DLP_CAPTURE_STARTUP_VERSION};
    Check(query(&report)==1&&!report.initialization_error,"entry preparation completed");
    Check(report.pre_entry_guarded==DLP_CAPTURE_PATH_ALL&&report.entry_guards==DLP_CAPTURE_PATH_ALL,"selected early guards and entry implementations discovered");
    Check(!report.domain_ready&&!report.module_admission_closed,"diagnostic never claims session or module admission");
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    Check(report.evidence_flavor==3&&report.authenticated_policy==1&&report.policy_revision==42&&
        report.observer_ready==1&&report.session_restricted==1&&report.policy_mode==2,"genuine SYSTEM policy with immutable revision authenticated");
#else
    Check(report.evidence_flavor==2&&!report.authenticated_policy,"test evidence never claims production policy authentication");
#endif
    CaptureDrainQuery state{};state.size=sizeof(state);state.version=DLP_CAPTURE_DRAIN_VERSION;
    state.required_paths=DLP_CAPTURE_PATH_GDI|DLP_CAPTURE_PATH_PRINT|DLP_CAPTURE_PATH_WGC;
    DWORD drained=drain(&state);
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    printf("drain observation: result=%lu failure=%u in_flight=%u entered=%llu finished=%llu installed_paths=%u revision=%llu\n",
        drained,state.failure,state.in_flight,state.entered,state.finished,state.installed_paths,state.policy_revision);fflush(stdout);
#endif
    Check((drained!=0)==enforce,"local drain agrees with blocking policy");
    Check(!state.domain_ready&&!state.module_admission_closed,"local drain is not domain proof");
    HWND window=CreateWindowExW(0,L"STATIC",L"Synthetic entry fixture",WS_POPUP,0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    Check(window!=nullptr,"entry synthetic window");HDC source=GetDC(window),memory=CreateCompatibleDC(source);
    HBITMAP bitmap=CreateCompatibleBitmap(source,8,8);HGDIOBJ previous=SelectObject(memory,bitmap);
    SetLastError(0);BOOL copied=BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY);
    Check(enforce?(!copied&&GetLastError()==ERROR_ACCESS_DENIED):copied!=FALSE,"first entry BitBlt");
    HMODULE gdi=LoadLibraryExW(L"gdi32.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto resolved=reinterpret_cast<decltype(&BitBlt)>(gdi?GetProcAddress(gdi,"BitBlt"):nullptr);
    Check(resolved!=nullptr,"later dynamically resolved provider export");SetLastError(0);
    BOOL dynamic_copy=resolved(memory,0,0,8,8,source,0,0,SRCCOPY);
    Check(enforce?(!dynamic_copy&&GetLastError()==ERROR_ACCESS_DENIED):dynamic_copy!=FALSE,"later export resolution uses the same guard");
    FreeLibrary(gdi);
    SetLastError(0);BOOL printed=PrintWindow(window,memory,0);
    DWORD print_error=GetLastError();
    Check(enforce?(!printed&&print_error==ERROR_ACCESS_DENIED):(printed==tls_print_result&&print_error==tls_print_error),"first entry PrintWindow preserves native Off result");
    ComPtr<IDXGIFactory1> factory;Check(SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))),"entry DXGI factory works after lightweight startup phase");
    bool found=false;
    for(UINT a=0;a<32&&!found;++a){ComPtr<IDXGIAdapter1> adapter;if(factory->EnumAdapters1(a,&adapter)==DXGI_ERROR_NOT_FOUND)break;
        if(!adapter)continue;ComPtr<IDXGIOutput> output;if(FAILED(adapter->EnumOutputs(0,&output)))continue;
        ComPtr<IDXGIOutput1> one;if(FAILED(output.As(&one)))continue;found=true;
        ComPtr<ID3D11Device> source_device;
        Check(SUCCEEDED(D3D11CreateDevice(adapter.Get(),D3D_DRIVER_TYPE_UNKNOWN,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,&source_device,nullptr,nullptr)),"real desktop adapter device");
        ComPtr<IDXGIOutputDuplication> duplication;HRESULT hr=one->DuplicateOutput(source_device.Get(),&duplication);
        Check(enforce?(hr==E_ACCESSDENIED&&!duplication):hr!=E_ACCESSDENIED,"first entry DuplicateOutput with a valid desktop device");}
    Check(found,"DXGI desktop output exists for this acceptance fixture");
    Check(SUCCEEDED(RoInitialize(RO_INIT_MULTITHREADED)),"entry WinRT initialization");
    HSTRING name=nullptr;const wchar_t* type=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    Check(SUCCEEDED(WindowsCreateString(type,static_cast<UINT32>(wcslen(type)),&name)),"entry WGC class");
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics2> pool_factory;
    Check(SUCCEEDED(RoGetActivationFactory(name,IID_PPV_ARGS(&pool_factory))),"entry WGC factory guarded");WindowsDeleteString(name);
    ComPtr<ID3D11Device> device;Check(SUCCEEDED(D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,&device,nullptr,nullptr)),"WARP device");
    ComPtr<IDXGIDevice> dx;Check(SUCCEEDED(device.As(&dx)),"DXGI device");ComPtr<IInspectable> wrapper;
    Check(SUCCEEDED(CreateDirect3D11DeviceFromDXGIDevice(dx.Get(),&wrapper)),"WinRT wrapper");
    ComPtr<D3D::IDirect3DDevice> winrt;Check(SUCCEEDED(wrapper.As(&winrt)),"WinRT device");
    ABI::Windows::Graphics::SizeInt32 size{8,8};ComPtr<WGC::IDirect3D11CaptureFramePool> pool;
    HRESULT hr=pool_factory->CreateFreeThreaded(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&pool);
    Check(enforce?(hr==E_ACCESSDENIED&&!pool):(SUCCEEDED(hr)&&pool),"first entry WGC CreateFreeThreaded");
    if(pool){ComPtr<WGC::IDirect3D11CaptureFrame> frame;Check(SUCCEEDED(pool->TryGetNextFrame(&frame))&&!frame,"Off empty pool retains native result");}
    SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);DestroyWindow(window);
    printf("PASS controlled startup %s: %u checks; no capture session or sensitive pixels; domain_ready=false\n",enforce?"Enforce":"Off",checks);
#ifdef DLP_CAPTURE_SHARED_FIXTURE
    fflush(stdout);Sleep(2000);ObserveInstalledCapture("exit");return 0;
#else
    if(hold) {
        FILETIME created{},exited{},kernel{},user{};Check(GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user)!=FALSE,"query fixture process identity");
        ULONGLONG creation=(static_cast<ULONGLONG>(created.dwHighDateTime)<<32)|created.dwLowDateTime;
        auto policy=reinterpret_cast<void(WINAPI*)(DWORD,DWORD)>(Export(module,"DlpCaptureTestPolicy","_DlpCaptureTestPolicy@8"));
        Check(policy!=nullptr,"query fixture policy updater");
        printf("{\"fixture_ready\":true,\"pid\":%lu,\"creation_time\":\"%llu\"}\n",GetCurrentProcessId(),creation);fflush(stdout);
        for(unsigned i=0;i<120;++i){policy(enforce?2:0,enforce?1:0);Sleep(50);}
    }
    return wcscmp(argv[1],L"exit37")==0?37:0;
#endif
}
