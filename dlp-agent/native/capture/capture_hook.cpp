#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <aclapi.h>
#include <dxgi1_5.h>
#include <d3d11.h>
#include <roapi.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <wrl/client.h>
#include <mutex>
#include "capture_policy.h"
#include "capture_policy_reader.h"
#include "capture_admission.h"
#include "../vendor/detours/detours.h"
using Microsoft::WRL::ComPtr;
namespace WGC = ABI::Windows::Graphics::Capture;
namespace DX = ABI::Windows::Graphics::DirectX;
namespace D3D = ABI::Windows::Graphics::DirectX::Direct3D11;
static HANDLE mapping;
static const CaptureSnapshot* shared;
static DWORD session_id;
static std::mutex installation;
static volatile LONG started;
static volatile LONG wgc_ready;
static volatile LONG wgc_stage;
static volatile LONG installed_paths;
#ifdef DLP_CAPTURE_STARTUP
static volatile LONG startup_early;
static bool basic_guards_installed;
#endif
static CaptureCallTracker capture_calls;
// Enlist existing threads so Detours can relocate instruction pointers at commit.
// Enumeration cannot stop new threads from appearing; that remaining race is
// part of the documented live-instrumentation limitation.
struct Threads {
    HANDLE handles[1024]{}; size_t count=0;
    ~Threads(){for(size_t i=0;i<count;++i)CloseHandle(handles[i]);}
    bool Collect(){
        HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);if(snapshot==INVALID_HANDLE_VALUE)return false;
        THREADENTRY32 entry{};entry.dwSize=sizeof(entry);bool ok=Thread32First(snapshot,&entry)!=FALSE;
        while(ok){
            if(entry.th32OwnerProcessID==GetCurrentProcessId()&&entry.th32ThreadID!=GetCurrentThreadId()){
                if(count==1024){ok=false;break;}
                HANDLE thread=OpenThread(THREAD_SUSPEND_RESUME|THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|THREAD_QUERY_INFORMATION,FALSE,entry.th32ThreadID);
                if(!thread){if(GetLastError()!=ERROR_INVALID_PARAMETER){ok=false;break;}}
                else handles[count++]=thread;
            }
            if(!Thread32Next(snapshot,&entry)){ok=GetLastError()==ERROR_NO_MORE_FILES;break;}
        }CloseHandle(snapshot);return ok;
    }
    bool Enlist(){
        if(DetourUpdateThread(GetCurrentThread())!=NO_ERROR)return false;
        for(size_t i=0;i<count;++i)if(DetourUpdateThread(handles[i])!=NO_ERROR)return false;
        return true;
    }
};
static bool ReadPolicy(CaptureSnapshot& s) {
    return DlpReadCaptureSnapshot(shared,s);
}
static bool Denied() { CaptureSnapshot s{}; return !ReadPolicy(s) || CaptureBlocked(s,session_id,GetTickCount64()); }
// Enter before checking policy. A coordinator publishes denial, then waits for
// all calls which could have observed the previous policy to leave. Tracking
// only calls after Denied() would leave a check/enter race.
class CaptureOperation {
    CaptureCallTracker::Call call;
public:
    CaptureOperation() : call(capture_calls) {}
    bool Blocked(bool checks_policy=true) {
        if (!call.Entered() || (checks_policy && Denied())) { call.Reject(); return true; }
        return false;
    }
};
static bool Tracking() { CaptureSnapshot s{}; return !ReadPolicy(s) || s.mode!=0; }
static bool RejectUninstrumented() { CaptureSnapshot s{}; return !ReadPolicy(s) || s.mode==2; }
#ifdef DLP_CAPTURE_TEST
static CaptureSnapshot test_snapshot{};
static SRWLOCK test_policy_lock=SRWLOCK_INIT;
static HANDLE test_capture_entered, test_capture_release;
static volatile LONG test_capture_pause;
extern "C" __declspec(dllexport) void WINAPI DlpCaptureTestPolicy(DWORD mode, DWORD blocked) {
    AcquireSRWLockExclusive(&test_policy_lock);
    const uint32_t sequence=test_snapshot.sequence+2;
    InterlockedExchange(reinterpret_cast<volatile LONG*>(&test_snapshot.sequence),static_cast<LONG>(sequence-1));
    MemoryBarrier();
    test_snapshot.magic=DLP_CAPTURE_MAGIC; test_snapshot.version=DLP_CAPTURE_VERSION;test_snapshot.policy_revision=1;
    test_snapshot.mode=mode; test_snapshot.observer_ready=1; test_snapshot.heartbeat=GetTickCount64();
    test_snapshot.count=blocked?1:0; test_snapshot.sessions[0]=session_id;
    MemoryBarrier();
    InterlockedExchange(reinterpret_cast<volatile LONG*>(&test_snapshot.sequence),static_cast<LONG>(sequence));
    shared=&test_snapshot;
    ReleaseSRWLockExclusive(&test_policy_lock);
}
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureTestPauseNext(void* value) {
    if (!value || InterlockedCompareExchange(&test_capture_pause,0,0)!=0) return 0;
    auto pause=static_cast<CaptureTestPause*>(value);
    if (!pause->entered || !pause->release) return 0;
    test_capture_entered=pause->entered; test_capture_release=pause->release;
    InterlockedExchange(&test_capture_pause,1); return 1;
}
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureTestHealth(void* value) {
    AcquireSRWLockExclusive(&test_policy_lock);
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&test_snapshot.sequence));
    MemoryBarrier();
    test_snapshot.observer_ready=value?1:0;
    MemoryBarrier();
    InterlockedIncrement(reinterpret_cast<volatile LONG*>(&test_snapshot.sequence));
    ReleaseSRWLockExclusive(&test_policy_lock);return 1;
}
static void TestPauseCapture() {
    if (InterlockedCompareExchange(&test_capture_pause,2,1)==1) {
        SetEvent(test_capture_entered);
        WaitForSingleObject(test_capture_release,5000);
        InterlockedExchange(&test_capture_pause,0);
    }
}
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureTestWgcReady() {
    return static_cast<DWORD>(InterlockedCompareExchange(&wgc_ready,0,0));
}
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureTestWgcStage() {
    return static_cast<DWORD>(InterlockedCompareExchange(&wgc_stage,0,0));
}
#endif
// Hooks are installed in the capturing process, never on document windows.
static decltype(&BitBlt) real_bitblt=BitBlt;
static decltype(&StretchBlt) real_stretch=StretchBlt;
static decltype(&MaskBlt) real_mask=MaskBlt;
static decltype(&PlgBlt) real_plg=PlgBlt;
static decltype(&PrintWindow) real_print=PrintWindow;
static bool DisplaySource(HDC src) { return src && GetObjectType(src)==OBJ_DC && GetDeviceCaps(src,TECHNOLOGY)==DT_RASDISPLAY; }
static BOOL BlockGdi() { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
static BOOL WINAPI hook_bitblt(HDC d,int x,int y,int w,int h,HDC s,int sx,int sy,DWORD rop) {
    CaptureOperation operation;
    if (operation.Blocked(DisplaySource(s))) return BlockGdi();
#ifdef DLP_CAPTURE_TEST
    TestPauseCapture();
#endif
    return real_bitblt(d,x,y,w,h,s,sx,sy,rop);
}
static BOOL WINAPI hook_stretch(HDC d,int x,int y,int w,int h,HDC s,int sx,int sy,int sw,int sh,DWORD rop) {
    CaptureOperation operation;
    if (operation.Blocked(DisplaySource(s))) return BlockGdi();
    return real_stretch(d,x,y,w,h,s,sx,sy,sw,sh,rop);
}
static BOOL WINAPI hook_mask(HDC d,int x,int y,int w,int h,HDC s,int sx,int sy,HBITMAP mask,int mx,int my,DWORD rop) {
    CaptureOperation operation;
    if (operation.Blocked(DisplaySource(s))) return BlockGdi();
    return real_mask(d,x,y,w,h,s,sx,sy,mask,mx,my,rop);
}
static BOOL WINAPI hook_plg(HDC d,const POINT* p,HDC s,int x,int y,int w,int h,HBITMAP mask,int mx,int my) {
    CaptureOperation operation;
    if (operation.Blocked(DisplaySource(s))) return BlockGdi();
    return real_plg(d,p,s,x,y,w,h,mask,mx,my);
}
static BOOL WINAPI hook_print(HWND w,HDC dc,UINT flags) { CaptureOperation operation; if (operation.Blocked()) return BlockGdi(); return real_print(w,dc,flags); }
// Detours trampolines are published once. A second implementation of a COM
// interface is rejected rather than calling the first implementation incorrectly.
template<class F> static bool AttachMethod(F& original, void* address, F replacement) {
    std::lock_guard<std::mutex> guard(installation);
    static_assert(sizeof(F)==sizeof(void*),"function pointer size");
    struct Target { F* slot; void* entry; };
    static Target targets[32]{};
    static size_t count=0;
    for(size_t i=0;i<count;++i)if(targets[i].slot==&original)return targets[i].entry==address;
    if(count==32)return false;
    HMODULE provider=nullptr;void* implementation=DetourCodeFromPointer(address,nullptr);
    if(!implementation||!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(implementation),&provider))return false;
    Threads threads;if(!threads.Collect()||DetourTransactionBegin()!=NO_ERROR)return false;
    original=reinterpret_cast<F>(address);
    if (!threads.Enlist() ||
        DetourAttach(reinterpret_cast<PVOID*>(&original),reinterpret_cast<PVOID>(replacement))!=NO_ERROR) { DetourTransactionAbort(); original=nullptr; return false; }
    if (DetourTransactionCommit()!=NO_ERROR) {original=nullptr;return false;}
    targets[count++]={&original,address}; return true;
}
static void* Method(void* object,size_t slot) { return (*reinterpret_cast<void***>(object))[slot]; }
using Acquire=HRESULT (STDMETHODCALLTYPE*)(IDXGIOutputDuplication*,UINT,DXGI_OUTDUPL_FRAME_INFO*,IDXGIResource**);
using Duplicate=HRESULT (STDMETHODCALLTYPE*)(IDXGIOutput1*,IUnknown*,IDXGIOutputDuplication**);
using Duplicate1=HRESULT (STDMETHODCALLTYPE*)(IDXGIOutput5*,IUnknown*,UINT,UINT,const DXGI_FORMAT*,IDXGIOutputDuplication**);
static Acquire real_acquire;
static Duplicate real_duplicate;
static Duplicate1 real_duplicate1;
static HRESULT STDMETHODCALLTYPE hook_acquire(IDXGIOutputDuplication* self,UINT timeout,DXGI_OUTDUPL_FRAME_INFO* info,IDXGIResource** image) {
    CaptureOperation operation;
    if (operation.Blocked()) { if(image)*image=nullptr; if(info)ZeroMemory(info,sizeof(*info)); return E_ACCESSDENIED; }
    return real_acquire(self,timeout,info,image);
}
static HRESULT ProtectDuplication(HRESULT hr,IDXGIOutputDuplication** out) {
    if (Tracking() && SUCCEEDED(hr) && out && *out) {
        if (AttachMethod(real_acquire,Method(*out,8),hook_acquire)) InterlockedOr(&installed_paths,DLP_CAPTURE_PATH_DXGI);
        else if (RejectUninstrumented()) { (*out)->Release(); *out=nullptr; return E_NOTIMPL; }
    }
    return hr;
}
static HRESULT STDMETHODCALLTYPE hook_duplicate(IDXGIOutput1* self,IUnknown* device,IDXGIOutputDuplication** out) {
    CaptureOperation operation;
    if(operation.Blocked()){if(out)*out=nullptr;return E_ACCESSDENIED;}
    return ProtectDuplication(real_duplicate(self,device,out),out);
}
static HRESULT STDMETHODCALLTYPE hook_duplicate1(IDXGIOutput5* self,IUnknown* device,UINT flags,UINT n,const DXGI_FORMAT* formats,IDXGIOutputDuplication** out) {
    CaptureOperation operation;
    if(operation.Blocked()){if(out)*out=nullptr;return E_ACCESSDENIED;}
    return ProtectDuplication(real_duplicate1(self,device,flags,n,formats,out),out);
}
static bool ProtectOutputs(IUnknown* factory) {
    ComPtr<IDXGIFactory> f;
    if(FAILED(factory->QueryInterface(IID_PPV_ARGS(&f)))) return false;
    for(UINT a=0;a<32;++a){ComPtr<IDXGIAdapter> adapter;HRESULT hr=f->EnumAdapters(a,&adapter);if(hr==DXGI_ERROR_NOT_FOUND)break;if(FAILED(hr)||!adapter)return false;
        for(UINT o=0;o<32;++o){ComPtr<IDXGIOutput> output;hr=adapter->EnumOutputs(o,&output);
            // Session 0 has no capturable desktop. Preserve ordinary device
            // creation instead of turning that documented result into failure.
            if(hr==DXGI_ERROR_NOT_FOUND||(session_id==0&&hr==DXGI_ERROR_NOT_CURRENTLY_AVAILABLE))break;
            if(FAILED(hr)||!output)return false;
            ComPtr<IDXGIOutput1> one;if(SUCCEEDED(output.As(&one)) && !AttachMethod(real_duplicate,Method(one.Get(),22),hook_duplicate))return false;
            ComPtr<IDXGIOutput5> five;if(SUCCEEDED(output.As(&five)) && !AttachMethod(real_duplicate1,Method(five.Get(),26),hook_duplicate1))return false;
        }
    } return true;
}
using Factory=HRESULT(WINAPI*)(REFIID,void**);
using Factory2=HRESULT(WINAPI*)(UINT,REFIID,void**);
#ifdef DLP_CAPTURE_STARTUP
// Imports are resolved before this DLL's DllMain: the bootstrap must not load
// graphics modules or discover COM implementations under the loader lock.
static Factory real_factory=CreateDXGIFactory,real_factory1=CreateDXGIFactory1;
static Factory2 real_factory2=CreateDXGIFactory2;
static bool EarlyFactoryDenied(void** out) {
    if(InterlockedCompareExchange(&startup_early,0,0)&&Denied()) {
        if(out)*out=nullptr; return true;
    }
    return false;
}
#else
static Factory real_factory,real_factory1;
static Factory2 real_factory2;
#endif
static HRESULT ProtectFactory(HRESULT hr,void** out){if(Tracking()&&SUCCEEDED(hr)&&out&&*out&&!ProtectOutputs(static_cast<IUnknown*>(*out))&&RejectUninstrumented()){static_cast<IUnknown*>(*out)->Release();*out=nullptr;return E_NOTIMPL;}return hr;}
static HRESULT WINAPI hook_factory(REFIID iid,void** out){
#ifdef DLP_CAPTURE_STARTUP
    if(EarlyFactoryDenied(out))return E_ACCESSDENIED;
#endif
    return ProtectFactory(real_factory(iid,out),out);}
static HRESULT WINAPI hook_factory1(REFIID iid,void** out){
#ifdef DLP_CAPTURE_STARTUP
    if(EarlyFactoryDenied(out))return E_ACCESSDENIED;
#endif
    return ProtectFactory(real_factory1(iid,out),out);}
static HRESULT WINAPI hook_factory2(UINT flags,REFIID iid,void** out){
#ifdef DLP_CAPTURE_STARTUP
    if(EarlyFactoryDenied(out))return E_ACCESSDENIED;
#endif
    return ProtectFactory(real_factory2(flags,iid,out),out);}
using NextFrame=HRESULT(STDMETHODCALLTYPE*)(WGC::IDirect3D11CaptureFramePool*,WGC::IDirect3D11CaptureFrame**);
using PoolCreate=HRESULT(STDMETHODCALLTYPE*)(WGC::IDirect3D11CaptureFramePoolStatics*,D3D::IDirect3DDevice*,DX::DirectXPixelFormat,INT32,ABI::Windows::Graphics::SizeInt32,WGC::IDirect3D11CaptureFramePool**);
using PoolFree=HRESULT(STDMETHODCALLTYPE*)(WGC::IDirect3D11CaptureFramePoolStatics2*,D3D::IDirect3DDevice*,DX::DirectXPixelFormat,INT32,ABI::Windows::Graphics::SizeInt32,WGC::IDirect3D11CaptureFramePool**);
static NextFrame real_next;
static PoolCreate real_pool;
static PoolFree real_free;
// Only the discovery thread may create an empty probe pool under Enforce.
// It never creates a capture session, reads a frame, or returns the pool to an
// application. Capture calls and frame retrieval retain their policy checks.
static thread_local bool discovering_wgc;
static HRESULT STDMETHODCALLTYPE hook_next(WGC::IDirect3D11CaptureFramePool* self,WGC::IDirect3D11CaptureFrame** out){CaptureOperation operation;if(operation.Blocked()){if(out)*out=nullptr;return E_ACCESSDENIED;}return real_next(self,out);}
static HRESULT ProtectPool(HRESULT hr,WGC::IDirect3D11CaptureFramePool** out){if(Tracking()&&SUCCEEDED(hr)&&out&&*out&&!AttachMethod(real_next,Method(*out,7),hook_next)&&RejectUninstrumented()){(*out)->Release();*out=nullptr;return E_NOTIMPL;}return hr;}
static HRESULT STDMETHODCALLTYPE hook_pool(WGC::IDirect3D11CaptureFramePoolStatics* self,D3D::IDirect3DDevice* d,DX::DirectXPixelFormat p,INT32 n,ABI::Windows::Graphics::SizeInt32 size,WGC::IDirect3D11CaptureFramePool** out){CaptureOperation operation;if(operation.Blocked(!discovering_wgc)){if(out)*out=nullptr;return E_ACCESSDENIED;}return ProtectPool(real_pool(self,d,p,n,size,out),out);}
static HRESULT STDMETHODCALLTYPE hook_free(WGC::IDirect3D11CaptureFramePoolStatics2* self,D3D::IDirect3DDevice* d,DX::DirectXPixelFormat p,INT32 n,ABI::Windows::Graphics::SizeInt32 size,WGC::IDirect3D11CaptureFramePool** out){CaptureOperation operation;if(operation.Blocked(!discovering_wgc)){if(out)*out=nullptr;return E_ACCESSDENIED;}return ProtectPool(real_free(self,d,p,n,size,out),out);}
static decltype(&RoGetActivationFactory) real_ro=RoGetActivationFactory;
static bool ProtectWgcFactory(IUnknown* object){
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics> normal;
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics2> free;
    bool found=false,ok=true;
    if(SUCCEEDED(object->QueryInterface(IID_PPV_ARGS(&normal)))){found=true;ok=AttachMethod(real_pool,Method(normal.Get(),6),hook_pool)&&ok;}
    if(SUCCEEDED(object->QueryInterface(IID_PPV_ARGS(&free)))){found=true;ok=AttachMethod(real_free,Method(free.Get(),6),hook_free)&&ok;}
    return found&&ok;
}
static HRESULT WINAPI hook_ro(HSTRING name,REFIID iid,void** out){
    UINT32 length=0;const wchar_t* text=WindowsGetStringRawBuffer(name,&length);
#ifdef DLP_CAPTURE_STARTUP
    if(InterlockedCompareExchange(&startup_early,0,0)&&text&&
       wcscmp(text,L"Windows.Graphics.Capture.Direct3D11CaptureFramePool")==0&&Denied()) {
        if(out)*out=nullptr;return E_ACCESSDENIED;
    }
#endif
    HRESULT hr=real_ro(name,iid,out);
    if((Tracking()||discovering_wgc)&&SUCCEEDED(hr)&&out&&*out&&text&&wcscmp(text,L"Windows.Graphics.Capture.Direct3D11CaptureFramePool")==0){
        IUnknown* object=static_cast<IUnknown*>(*out);
        if(!ProtectWgcFactory(object)&&RejectUninstrumented()){object->Release();*out=nullptr;return E_NOTIMPL;}
    } return hr;
}
static bool DiscoverWgc() {
    // Avoid loading the graphics stack into processes that do not use WGC.
    // A cached WinRT factory need not call RoGetActivationFactory again, so
    // intercepting that function alone is insufficient after live injection.
    HMODULE capture=GetModuleHandleW(L"GraphicsCapture.dll");
    if(!capture)return false;
    static std::mutex discovery;
    std::lock_guard<std::mutex> guard(discovery);
    static ULONGLONG attempted=0;
    if(InterlockedCompareExchange(&wgc_ready,0,0))return true;
    ULONGLONG now=GetTickCount64();
    if(attempted && now-attempted<2000)return false;
    attempted=now;
    InterlockedExchange(&wgc_stage,1);
    HRESULT init=RoInitialize(RO_INIT_MULTITHREADED);
    if(FAILED(init)&&init!=RPC_E_CHANGED_MODE)return false;
    struct Apartment { HRESULT hr; ~Apartment(){if(SUCCEEDED(hr))RoUninitialize();} } apartment{init};
    struct Probe { Probe(){discovering_wgc=true;} ~Probe(){discovering_wgc=false;} } probe;
    HSTRING name=nullptr;
    InterlockedExchange(&wgc_stage,2);
    const wchar_t* class_name=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    if(FAILED(WindowsCreateString(class_name,static_cast<UINT32>(wcslen(class_name)),&name)))return false;
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics2> factory;
    HRESULT hr=RoGetActivationFactory(name,IID_PPV_ARGS(&factory));
    WindowsDeleteString(name);
    if(FAILED(hr)||!factory||!ProtectWgcFactory(factory.Get()))return false;
    InterlockedExchange(&wgc_stage,3);
    // Retain the code containing patched methods for the lifetime of the hooks.
    HMODULE pinned=nullptr;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(Method(factory.Get(),6)),&pinned))return false;
    HMODULE d3d=LoadLibraryExW(L"d3d11.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!d3d)return false;
    struct Library { HMODULE module; ~Library(){FreeLibrary(module);} } library{d3d};
    InterlockedExchange(&wgc_stage,4);
    auto create=reinterpret_cast<decltype(&D3D11CreateDevice)>(GetProcAddress(d3d,"D3D11CreateDevice"));
    auto wrap=reinterpret_cast<decltype(&CreateDirect3D11DeviceFromDXGIDevice)>(GetProcAddress(d3d,"CreateDirect3D11DeviceFromDXGIDevice"));
    if(!create||!wrap)return false;
    ComPtr<ID3D11Device> device;
    InterlockedExchange(&wgc_stage,5);
    if(FAILED(create(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,&device,nullptr,nullptr)))return false;
    ComPtr<IDXGIDevice> dx;
    InterlockedExchange(&wgc_stage,6);
    if(FAILED(device.As(&dx)))return false;
    ComPtr<IInspectable> wrapper;
    InterlockedExchange(&wgc_stage,7);
    if(FAILED(wrap(dx.Get(),&wrapper)))return false;
    ComPtr<D3D::IDirect3DDevice> winrt;
    InterlockedExchange(&wgc_stage,8);
    if(FAILED(wrapper.As(&winrt)))return false;
    ABI::Windows::Graphics::SizeInt32 size{1,1};
    ComPtr<WGC::IDirect3D11CaptureFramePool> pool;
    InterlockedExchange(&wgc_stage,9);
    hr=factory->CreateFreeThreaded(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&pool);
    if(FAILED(hr)||!pool)return false;
    // Patch the implementation shared with pools created before instrumentation.
    // This also runs in Off so switching to Enforce covers those existing pools.
    bool ready=AttachMethod(real_next,Method(pool.Get(),7),hook_next);
    InterlockedExchange(&wgc_stage,10);
    ComPtr<ABI::Windows::Foundation::IClosable> closable;
    if(SUCCEEDED(pool.As(&closable)))closable->Close();
    if(ready){InterlockedOr(&installed_paths,DLP_CAPTURE_PATH_WGC);InterlockedExchange(&wgc_ready,1);}
    return ready;
}
static bool InstallDxgi(){
#ifdef DLP_CAPTURE_STARTUP
    if(basic_guards_installed)return true;
#endif
    HMODULE dxgi=GetModuleHandleW(L"dxgi.dll");if(!dxgi)return false;
    auto address=GetProcAddress(dxgi,"CreateDXGIFactory");bool ok=address&&AttachMethod(real_factory,reinterpret_cast<void*>(address),hook_factory);
    address=GetProcAddress(dxgi,"CreateDXGIFactory1");ok=address&&AttachMethod(real_factory1,reinterpret_cast<void*>(address),hook_factory1)&&ok;
    address=GetProcAddress(dxgi,"CreateDXGIFactory2");ok=address&&AttachMethod(real_factory2,reinterpret_cast<void*>(address),hook_factory2)&&ok;
    return ok;
}
#ifdef DLP_CAPTURE_STARTUP
// Diagnostic controlled-start bootstrap only. The suspended launch owns the
// initial thread; unlike live injection this routine does not enumerate/wait
// for arbitrary application threads while holding the loader lock.
extern "C" DWORD WINAPI DlpCaptureEarlyGuards(DWORD mode) {
    if((mode!=0&&mode!=2)||!ProcessIdToSessionId(GetCurrentProcessId(),&session_id))return 0;
#ifdef DLP_CAPTURE_TEST
    DlpCaptureTestPolicy(mode,mode==2);
#else
    // Production never accepts a payload policy. With no authenticated map
    // yet, Denied() fails closed until GuardedEntry verifies the SYSTEM owner.
    if(mode!=2)return 0;
#endif
    InterlockedExchange(&startup_early,1);
    PVOID targets[]={reinterpret_cast<PVOID>(real_bitblt),reinterpret_cast<PVOID>(real_stretch),
        reinterpret_cast<PVOID>(real_mask),reinterpret_cast<PVOID>(real_plg),reinterpret_cast<PVOID>(real_print),
        reinterpret_cast<PVOID>(real_ro),reinterpret_cast<PVOID>(real_factory),
        reinterpret_cast<PVOID>(real_factory1),reinterpret_cast<PVOID>(real_factory2)};
    for(PVOID target:targets) {
        HMODULE provider=nullptr;
        PVOID implementation=DetourCodeFromPointer(target,nullptr);
        if(!implementation||!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(implementation),&provider))return 0;
    }
    if(DetourTransactionBegin()!=NO_ERROR)return 0;
    LONG error=DetourUpdateThread(GetCurrentThread());
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_bitblt),hook_bitblt);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_stretch),hook_stretch);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_mask),hook_mask);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_plg),hook_plg);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_print),hook_print);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_ro),hook_ro);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_factory),hook_factory);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_factory1),hook_factory1);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_factory2),hook_factory2);
    if(error){DetourTransactionAbort();return 0;}
    if(DetourTransactionCommit()!=NO_ERROR)return 0;
    basic_guards_installed=true;
    InterlockedOr(&installed_paths,DLP_CAPTURE_PATH_GDI|DLP_CAPTURE_PATH_PRINT);
    return DLP_CAPTURE_PATH_ALL;
}
// Synchronous discovery outside loader lock, used only by the controlled-entry
// diagnostic. These bits cover the selected entry implementations, not future
// module admission, arbitrary GPU objects, or pre-entry application code.
extern "C" DWORD WINAPI DlpCapturePrepareEntry(void*) {
    InterlockedExchange(&startup_early,0);
    DWORD paths=static_cast<DWORD>(InterlockedCompareExchange(&installed_paths,0,0));
    HMODULE dxgi=LoadLibraryExW(L"dxgi.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(dxgi) {
        ComPtr<IDXGIFactory1> factory;
        if(SUCCEEDED(real_factory1(IID_PPV_ARGS(&factory)))&&ProtectOutputs(factory.Get()))
            paths|=DLP_CAPTURE_PATH_DXGI;
    }
    HMODULE capture=LoadLibraryExW(L"GraphicsCapture.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(capture&&DiscoverWgc())paths|=DLP_CAPTURE_PATH_WGC;
    // Retain these implementation modules for the diagnostic process lifetime.
    return paths;
}
#endif
// Late loading is watched outside loader callbacks. Its polling gap is reported
// as a limitation, never universal coverage. Existing GPU objects are unverified.
static DWORD WINAPI Modules(void*){for(;;){InstallDxgi();DiscoverWgc();Sleep(250);} }
static uint32_t QueryCaptureDrain(CaptureDrainQuery& result) {
    result.pid=GetCurrentProcessId(); result.session=session_id;
    result.observed_at_ms=GetTickCount64();
    result.installed_paths=static_cast<uint32_t>(InterlockedCompareExchange(&installed_paths,0,0));
    capture_calls.Counters(result);
    // Neither module polling nor a local capture-call drain supplies a process
    // admission barrier, handles pre-injection frames, or proves domain safety.
    result.module_admission_closed=0; result.domain_ready=0;
    if (InterlockedCompareExchange(&started,0,0)!=2) return CaptureDrainNotStarted;
    CaptureSnapshot before{},after{};
    if (!ReadPolicy(before)) return CaptureDrainInvalidPolicy;
    result.policy_sequence=before.sequence; result.policy_heartbeat=before.heartbeat;
    result.policy_revision=before.policy_revision;
    if (before.magic!=DLP_CAPTURE_MAGIC || before.version!=DLP_CAPTURE_VERSION ||
        before.count>DLP_CAPTURE_MAX_SESSIONS || before.mode>2 || !before.observer_ready || !before.policy_revision ||
        !before.heartbeat || result.observed_at_ms<before.heartbeat ||
        result.observed_at_ms-before.heartbeat>5000) return CaptureDrainInvalidPolicy;
    bool restricted=false;
    if (before.mode==2) for(uint32_t i=0;i<before.count;++i) if(before.sessions[i]==session_id)restricted=true;
    if (!restricted) return CaptureDrainNotRestricted;
    capture_calls.Counters(result);
    if (!ReadPolicy(after) || before.sequence!=after.sequence || before.heartbeat!=after.heartbeat)
        return CaptureDrainPolicyChanged;
    if (capture_calls.Faulted()) return CaptureDrainCounterFault;
    if (!result.required_paths || (result.required_paths&~DLP_CAPTURE_PATH_ALL)!=0 ||
        (result.installed_paths&result.required_paths)!=result.required_paths)
        return CaptureDrainUnsupportedPaths;
    if (result.in_flight!=0) return CaptureDrainCallsInFlight;
    result.local_calls_drained=1;
    return CaptureDrainOk;
}
// One pointer argument also permits a future matching-architecture coordinator
// to call this using a remote query buffer. Return 1 means only the requested
// installed guards are locally drained for the returned policy snapshot.
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureQueryDrain(void* value) {
    if(!value)return 0;
    CaptureDrainQuery result{};
    __try {
        auto input=static_cast<CaptureDrainQuery*>(value);
        if(input->size!=sizeof(result)||input->version!=DLP_CAPTURE_DRAIN_VERSION)return 0;
        result.size=sizeof(result); result.version=DLP_CAPTURE_DRAIN_VERSION;
        result.required_paths=input->required_paths;
        result.failure=QueryCaptureDrain(result);
        memcpy(value,&result,sizeof(result));
    } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
    return result.local_calls_drained;
}
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
struct ProtectScan { DWORD pid; uint32_t seen,excluded,unverified; DWORD error; };
// Only visible windows with a real rectangle can show document pixels, and only
// they can be confirmed. Counting hidden or zero-sized windows would let an
// empty process report success.
static BOOL CALLBACK ProtectOwnWindow(HWND window,LPARAM parameter) {
    auto* scan=reinterpret_cast<ProtectScan*>(parameter);
    DWORD owner=0;GetWindowThreadProcessId(window,&owner);
    RECT bounds{};
    if(owner!=scan->pid||!IsWindowVisible(window)||!GetWindowRect(window,&bounds)||
       bounds.right<=bounds.left||bounds.bottom<=bounds.top)return TRUE;
    ++scan->seen;
    DWORD readback=0;
    if(!SetWindowDisplayAffinity(window,WDA_EXCLUDEFROMCAPTURE)||
       !GetWindowDisplayAffinity(window,&readback)||readback!=WDA_EXCLUDEFROMCAPTURE) {
        ++scan->unverified;
        if(!scan->error)scan->error=GetLastError();
        return TRUE;
    }
    ++scan->excluded;
    return TRUE;
}
// ---- Standing exclusion ---------------------------------------------------
// Excluding the windows that exist when a sensitive file is read protects an
// instant. The condition we owe is "while this process shows the document, no
// capture contains it", so once a process has been asked to protect itself a
// thread inside it keeps doing so for the rest of its life:
//   * a WinEvent hook excludes each top-level window as it is created or shown
//     (delivered through this thread's own message loop), and
//   * a short timer sweeps every window the process owns, which catches anything
//     the event missed AND re-applies the flag if the process clears it.
// It lives in the process, not the agent, so it keeps holding if the agent
// stops. Windows are excluded even while hidden, because a window created
// hidden and shown later is the usual way a new one appears. The residual gap is
// the scheduling latency between a window appearing and this thread running.
static volatile LONG hold_state;   // 0 idle, 1 starting, 2 holding
constexpr DWORD HoldIntervalMs=100;
constexpr DWORD HoldStartWaitMs=2000;
static void ExcludeIfOwned(HWND window) {
    if(!window)return;
    DWORD owner=0;GetWindowThreadProcessId(window,&owner);
    if(owner!=GetCurrentProcessId())return;
    DWORD current=0;
    if(GetWindowDisplayAffinity(window,&current)&&current==WDA_EXCLUDEFROMCAPTURE)return;
    SetWindowDisplayAffinity(window,WDA_EXCLUDEFROMCAPTURE);
}
static BOOL CALLBACK HoldSweep(HWND window,LPARAM){ExcludeIfOwned(window);return TRUE;}
static void CALLBACK HoldEvent(HWINEVENTHOOK,DWORD,HWND window,LONG object,LONG child,DWORD,DWORD) {
    if(object!=OBJID_WINDOW||child!=CHILDID_SELF||!window)return;
    ExcludeIfOwned(GetAncestor(window,GA_ROOT));
}
static DWORD WINAPI HoldThread(void*) {
    MSG message;
    PeekMessageW(&message,nullptr,WM_USER,WM_USER,PM_NOREMOVE); // create this thread's queue first
    // The hook is a latency improvement; the timer is the guarantee. Without the
    // timer nothing would re-apply a cleared flag, so it alone decides success.
    SetWinEventHook(EVENT_OBJECT_CREATE,EVENT_OBJECT_SHOW,nullptr,HoldEvent,GetCurrentProcessId(),0,WINEVENT_OUTOFCONTEXT);
    UINT_PTR timer=SetTimer(nullptr,0,HoldIntervalMs,nullptr);
    if(!timer){InterlockedExchange(&hold_state,0);return 1;}
    EnumWindows(HoldSweep,0);
    InterlockedExchange(&hold_state,2);
    while(GetMessageW(&message,nullptr,0,0)>0) {
        if(message.message==WM_TIMER&&!message.hwnd){EnumWindows(HoldSweep,0);continue;}
        TranslateMessage(&message);DispatchMessageW(&message);
    }
    return 0;
}
// True once the standing exclusion is running in this process. Idempotent: the
// first caller starts it, later callers (and concurrent ones) just wait for it.
static bool EnsureHold() {
    if(InterlockedCompareExchange(&hold_state,1,0)==0) {
        HANDLE thread=CreateThread(nullptr,0,HoldThread,nullptr,0,nullptr);
        if(!thread){InterlockedExchange(&hold_state,0);return false;}
        CloseHandle(thread);
    }
    for(DWORD waited=0;waited<HoldStartWaitMs;waited+=10) {
        LONG state=InterlockedCompareExchange(&hold_state,2,2);
        if(state==2)return true;
        if(state==0)return false; // the thread gave up
        Sleep(10);
    }
    return false;
}
// Excludes this process's visible top-level windows from capture and reports
// only what read back as excluded, then leaves the process held (see above).
// Returns 1 only when every visible window is confirmed AND the standing
// exclusion is running, so the caller can hold a sensitive read until then.
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureProtectWindows(void* value) {
    if(!value)return 0;
    CaptureProtectRequest result{};
    __try {
        auto input=static_cast<CaptureProtectRequest*>(value);
        if(input->size!=sizeof(result)||input->version!=DLP_CAPTURE_PROTECT_VERSION)return 0;
        result.size=sizeof(result);result.version=DLP_CAPTURE_PROTECT_VERSION;
        result.pid=GetCurrentProcessId();
        if(input->pid!=result.pid) {
            result.failure=CaptureProtectWrongProcess;
            memcpy(value,&result,sizeof(result));
            return 0;
        }
        // Hold first, so the scan below verifies a process that is already
        // being kept excluded rather than racing the thread that does it.
        bool holding=EnsureHold();
        ProtectScan scan{result.pid,0,0,0,0};
        EnumWindows(ProtectOwnWindow,reinterpret_cast<LPARAM>(&scan));
        DWORD session=0;
        ProcessIdToSessionId(result.pid,&session);
        result.session=static_cast<uint32_t>(session);
        result.windows_seen=scan.seen;
        result.windows_protected=scan.excluded;
        result.windows_unverified=scan.unverified;
        result.win32_error=scan.error;
        result.holding=holding?1:0;
        // A process with no window yet is a valid, held result: every window it
        // opens later is excluded as it appears. What is NOT valid is a window
        // that would not read back, or a hold that never started.
        result.failure=scan.unverified?CaptureProtectUnverified:
            (holding?CaptureProtectOk:CaptureProtectNoHold);
        memcpy(value,&result,sizeof(result));
    } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
    return result.failure==CaptureProtectOk?1:0;
}
extern "C" __declspec(dllexport) DWORD WINAPI DlpCaptureStart(void*){
    LONG previous=InterlockedCompareExchange(&started,1,0);
    if(previous!=0)return previous==2?1:0;
#ifdef DLP_CAPTURE_STARTUP
    // This entry is invoked by GuardedEntry after loader initialization. From
    // here the factory wrappers may safely discover COM implementations before
    // returning objects. Preserve the existing early Enforce policy throughout.
    if(basic_guards_installed)InterlockedExchange(&startup_early,0);
#endif
    ProcessIdToSessionId(GetCurrentProcessId(),&session_id);
#ifndef DLP_CAPTURE_TEST
    if(DlpOpenTrustedCapturePolicy(mapping,shared)!=ERROR_SUCCESS)return 0;
#else
#ifdef DLP_CAPTURE_STARTUP
    if(!basic_guards_installed)
#endif
    DlpCaptureTestPolicy(2,0);
#endif
#ifdef DLP_CAPTURE_STARTUP
    if(!basic_guards_installed) {
#endif
    Threads threads;if(!threads.Collect()||DetourTransactionBegin()!=NO_ERROR)return 0;
    if(!threads.Enlist()){DetourTransactionAbort();return 0;}
    LONG error=0;
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_bitblt),hook_bitblt);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_stretch),hook_stretch);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_mask),hook_mask);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_plg),hook_plg);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_print),hook_print);
    error|=DetourAttach(reinterpret_cast<PVOID*>(&real_ro),hook_ro);
    if(error){DetourTransactionAbort();return 0;}
    if(DetourTransactionCommit()!=NO_ERROR)return 0;
    InterlockedOr(&installed_paths,DLP_CAPTURE_PATH_GDI|DLP_CAPTURE_PATH_PRINT);
#ifdef DLP_CAPTURE_STARTUP
    }
#endif
    InstallDxgi();DiscoverWgc();HANDLE thread=CreateThread(nullptr,0,Modules,nullptr,0,nullptr);if(thread){CloseHandle(thread);InterlockedExchange(&started,2);}return thread?1:0;
}
#ifdef DLP_CAPTURE_STARTUP
#include "capture_startup.h"
BOOL WINAPI DllMain(HINSTANCE,DWORD reason,LPVOID){return CaptureStartupAttach(reason);}
#else
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
#endif
