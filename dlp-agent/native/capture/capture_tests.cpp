#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxgi1_2.h>
#include <d3d11.h>
#include <roapi.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <wrl/client.h>
#include <stdio.h>
#include <stdlib.h>
#include "capture_policy.h"
using Microsoft::WRL::ComPtr;
static unsigned checks=0;
static void Check(bool ok,const char* message){++checks;if(!ok){fprintf(stderr,"FAIL %s (error %lu)\n",message,GetLastError());exit(1);}}
int wmain(int argc,wchar_t** argv){
    if(argc!=2)return 2;
    CaptureSnapshot s{};s.magic=DLP_CAPTURE_MAGIC;s.version=DLP_CAPTURE_VERSION;s.policy_revision=1;s.mode=2;s.observer_ready=1;s.heartbeat=100;
    Check(!CaptureBlocked(s,1,101),"clean session allowed");s.sessions[0]=1;s.count=1;
    Check(CaptureBlocked(s,1,101),"protected session denied");Check(!CaptureBlocked(s,2,101),"another session allowed");
    s.mode=1;Check(!CaptureBlocked(s,1,101),"audit allowed");s.mode=0;Check(!CaptureBlocked(s,1,10000),"off allowed even with stale heartbeat");
    s.mode=2;s.count=0;Check(CaptureBlocked(s,1,5101),"stale enforce denied");s.observer_ready=0;Check(CaptureBlocked(s,1,101),"missing observer denied");
    s.mode=99;Check(CaptureBlocked(s,1,101),"bad mode denied");s.mode=2;s.count=65;Check(CaptureBlocked(s,1,101),"oversized session count denied");
    WNDCLASSW wc{};wc.lpfnWndProc=DefWindowProcW;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=L"DlpCaptureSyntheticFixture";
    Check(RegisterClassW(&wc)!=0,"fixture window registered");
    HWND window=CreateWindowW(wc.lpszClassName,L"Public synthetic fixture",WS_OVERLAPPEDWINDOW,0,0,100,100,nullptr,nullptr,wc.hInstance,nullptr);
    Check(window!=nullptr,"fixture window created (not shown)");HDC source=GetDC(window);HDC memory=CreateCompatibleDC(source);HBITMAP bitmap=CreateCompatibleBitmap(source,32,32);HGDIOBJ previous=SelectObject(memory,bitmap);
    HMODULE module=LoadLibraryW(argv[1]);Check(module!=nullptr,"fixture hook DLL loads");
    using Start=DWORD(WINAPI*)(void*);using Policy=void(WINAPI*)(DWORD,DWORD);
    auto start=reinterpret_cast<Start>(GetProcAddress(module,"DlpCaptureStart"));auto policy=reinterpret_cast<Policy>(GetProcAddress(module,"DlpCaptureTestPolicy"));
#ifndef _WIN64
    if(!start)start=reinterpret_cast<Start>(GetProcAddress(module,"_DlpCaptureStart@4"));if(!policy)policy=reinterpret_cast<Policy>(GetProcAddress(module,"_DlpCaptureTestPolicy@8"));
#endif
    Check(start&&policy,"fixture exports resolve");Check(start(nullptr)==1,"capture hooks install");policy(2,0);
    Check(BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY)!=FALSE,"real GDI capture allowed without protected content");
    policy(2,1);SetLastError(0);Check(!BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY)&&GetLastError()==ERROR_ACCESS_DENIED,"real BitBlt denied before source pixels copied");
    SetLastError(0);Check(!StretchBlt(memory,0,0,8,8,source,0,0,8,8,SRCCOPY)&&GetLastError()==ERROR_ACCESS_DENIED,"real StretchBlt denied");
    POINT points[3]={{0,0},{8,0},{0,8}};Check(!PlgBlt(memory,points,source,0,0,8,8,nullptr,0,0),"real PlgBlt denied");
    Check(!MaskBlt(memory,0,0,8,8,source,0,0,nullptr,0,0,MAKEROP4(SRCCOPY,SRCCOPY)),"real MaskBlt denied");
    Check(!PrintWindow(window,memory,0),"real PrintWindow denied");
    HDC other=CreateCompatibleDC(source);HBITMAP otherbitmap=CreateCompatibleBitmap(source,32,32);HGDIOBJ oldother=SelectObject(other,otherbitmap);
    Check(BitBlt(memory,0,0,8,8,other,0,0,SRCCOPY)!=FALSE,"ordinary memory-to-memory rendering preserved");
    policy(1,1);Check(BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY)!=FALSE,"real GDI audit remains allowed");
    policy(2,1);
    ComPtr<IDXGIFactory1> factory;Check(SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory))),"DXGI factory interception works");
    ComPtr<IDXGIAdapter1> adapter;ComPtr<IDXGIOutput> output;ComPtr<IDXGIOutput1> output1;bool gpu=false;
    for(UINT a=0;a<8&&!gpu;++a){if(factory->EnumAdapters1(a,&adapter)==DXGI_ERROR_NOT_FOUND)break;if(!adapter)continue;if(SUCCEEDED(adapter->EnumOutputs(0,&output))&&SUCCEEDED(output.As(&output1)))gpu=true;if(!gpu)adapter.Reset();}
    if(gpu){ComPtr<IDXGIOutputDuplication> dup;Check(output1->DuplicateOutput(nullptr,&dup)==E_ACCESSDENIED&&!dup,"real DXGI duplication denied before desktop access");}
    else printf("SKIP: no desktop duplication output available\n");
    ComPtr<ID3D11Device> device;
    if(gpu){policy(2,0);Check(SUCCEEDED(D3D11CreateDevice(adapter.Get(),D3D_DRIVER_TYPE_UNKNOWN,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,&device,nullptr,nullptr)),"real D3D device created");
        ComPtr<IDXGIOutputDuplication> existing;HRESULT hr=output1->DuplicateOutput(device.Get(),&existing);
        if(SUCCEEDED(hr)){policy(2,1);DXGI_OUTDUPL_FRAME_INFO info{};ComPtr<IDXGIResource> image;
            Check(existing->AcquireNextFrame(0,&info,&image)==E_ACCESSDENIED&&!image,"existing DXGI object denies frames after policy changes");}
        else printf("SKIP: real duplication creation unavailable (0x%08lx)\n",hr);
        policy(2,1);
    }
    HRESULT init=RoInitialize(RO_INIT_MULTITHREADED);Check(SUCCEEDED(init)||init==RPC_E_CHANGED_MODE,"WinRT initialized");
    HSTRING name=nullptr;const wchar_t* class_name=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";WindowsCreateString(class_name,static_cast<UINT32>(wcslen(class_name)),&name);
    ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePoolStatics> pool;
    HRESULT available=RoGetActivationFactory(name,IID_PPV_ARGS(&pool));WindowsDeleteString(name);
    if(SUCCEEDED(available)){ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePool> instance;
        ABI::Windows::Graphics::SizeInt32 size{32,32};Check(pool->Create(nullptr,ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&instance)==E_ACCESSDENIED&&!instance,"real Windows Graphics Capture pool denied before capture");}
    else printf("SKIP: Windows Graphics Capture factory unavailable (0x%08lx)\n",available);
    if(device){ComPtr<IDXGIDevice> dxdevice;Check(SUCCEEDED(device.As(&dxdevice)),"DXGI device resolves");
        ComPtr<IInspectable> wrapper;Check(SUCCEEDED(CreateDirect3D11DeviceFromDXGIDevice(dxdevice.Get(),&wrapper)),"WinRT D3D device wraps");
        ComPtr<ABI::Windows::Graphics::DirectX::Direct3D11::IDirect3DDevice> winrt;Check(SUCCEEDED(wrapper.As(&winrt)),"WinRT D3D device resolves");
        WindowsCreateString(class_name,static_cast<UINT32>(wcslen(class_name)),&name);
        ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePoolStatics2> free_pool;
        HRESULT hr=RoGetActivationFactory(name,IID_PPV_ARGS(&free_pool));WindowsDeleteString(name);
        if(SUCCEEDED(hr)){policy(2,0);ABI::Windows::Graphics::SizeInt32 size{32,32};ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePool> existing;
            Check(SUCCEEDED(free_pool->CreateFreeThreaded(winrt.Get(),ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&existing)),"real WGC free-threaded pool created without a capture session");
            policy(2,1);ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFrame> frame;
            Check(existing->TryGetNextFrame(&frame)==E_ACCESSDENIED&&!frame,"existing WGC pool denies frames after policy changes");
            ComPtr<ABI::Windows::Graphics::Capture::IDirect3D11CaptureFramePool> denied;
            Check(free_pool->CreateFreeThreaded(winrt.Get(),ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&denied)==E_ACCESSDENIED&&!denied,"WGC free-threaded pool creation denied");
        }else printf("SKIP: WGC free-threaded factory unavailable (0x%08lx)\n",hr);
    }
    ComPtr<IDXGIFactory1> repeated;Check(SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&repeated))),"repeated DXGI activation keeps the correct trampoline");
    policy(1,1);ComPtr<IDXGIFactory1> audit_factory;Check(SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&audit_factory))),"Audit preserves real DXGI factory creation");
    policy(0,0);ComPtr<IDXGIFactory1> off_factory;Check(SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&off_factory))),"Off preserves real DXGI factory creation");
    policy(0,0);Check(BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY)!=FALSE,"explicit Off restores capture");
    SelectObject(other,oldother);DeleteObject(otherbitmap);DeleteDC(other);SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);DestroyWindow(window);
    printf("PASS: %u capture policy and actual Windows capture-call checks\n",checks);return 0;
}
