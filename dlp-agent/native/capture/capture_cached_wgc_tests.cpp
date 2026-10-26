#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <roapi.h>
#include <d3d11.h>
#include <dxgi.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <wrl/client.h>
#include <stdio.h>
#include <stdlib.h>
using Microsoft::WRL::ComPtr;
namespace WGC=ABI::Windows::Graphics::Capture;
namespace DX=ABI::Windows::Graphics::DirectX;
namespace D3D=ABI::Windows::Graphics::DirectX::Direct3D11;
static unsigned checks;
static void Check(bool ok,const char* message){++checks;if(!ok){fprintf(stderr,"FAIL: %s\n",message);exit(1);}}
int wmain(int argc,wchar_t** argv){
    if(argc!=2&&argc!=3)return 2;
    bool late=argc==3&&wcscmp(argv[2],L"late-off")==0;
    using Policy=void(WINAPI*)(DWORD,DWORD);
    using Ready=DWORD(WINAPI*)();
    Policy policy=nullptr;Ready ready=nullptr;Ready stage=nullptr;
    auto install=[&](){
        HMODULE module=LoadLibraryW(argv[1]);Check(module!=nullptr,"load test hook");
        auto start=reinterpret_cast<DWORD(WINAPI*)(void*)>(GetProcAddress(module,"DlpCaptureStart"));
        policy=reinterpret_cast<Policy>(GetProcAddress(module,"DlpCaptureTestPolicy"));
        ready=reinterpret_cast<Ready>(GetProcAddress(module,"DlpCaptureTestWgcReady"));
        stage=reinterpret_cast<Ready>(GetProcAddress(module,"DlpCaptureTestWgcStage"));
#ifndef _WIN64
        if(!start)start=reinterpret_cast<DWORD(WINAPI*)(void*)>(GetProcAddress(module,"_DlpCaptureStart@4"));
        if(!policy)policy=reinterpret_cast<Policy>(GetProcAddress(module,"_DlpCaptureTestPolicy@8"));
        if(!ready)ready=reinterpret_cast<Ready>(GetProcAddress(module,"_DlpCaptureTestWgcReady@0"));
        if(!stage)stage=reinterpret_cast<Ready>(GetProcAddress(module,"_DlpCaptureTestWgcStage@0"));
#endif
        Check(start&&policy&&ready&&start(nullptr)==1,"initialize hooks");
    };
    if(late){install();policy(0,0);}
    Check(SUCCEEDED(RoInitialize(RO_INIT_MULTITHREADED)),"initialize WinRT");
    HSTRING name=nullptr;
    const wchar_t* class_name=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    Check(SUCCEEDED(WindowsCreateString(class_name,static_cast<UINT32>(wcslen(class_name)),&name)),"class name");
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics2> cached;
    Check(SUCCEEDED(RoGetActivationFactory(name,IID_PPV_ARGS(&cached))),"cache free-threaded factory BEFORE instrumentation");
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics> normal;
    HRESULT normal_hr=RoGetActivationFactory(name,IID_PPV_ARGS(&normal));
    if(FAILED(normal_hr))fprintf(stderr,"Normal factory HRESULT=0x%08lx, production hook=%d\n",normal_hr,GetModuleHandleW(L"dlp-capture.dll")!=nullptr);
    Check(SUCCEEDED(normal_hr),"cache normal factory BEFORE instrumentation");
    WindowsDeleteString(name);
    ComPtr<ID3D11Device> device;
    Check(SUCCEEDED(D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,D3D11_SDK_VERSION,&device,nullptr,nullptr)),"create WARP device");
    ComPtr<IDXGIDevice> dx;Check(SUCCEEDED(device.As(&dx)),"DXGI device");
    ComPtr<IInspectable> wrapper;Check(SUCCEEDED(CreateDirect3D11DeviceFromDXGIDevice(dx.Get(),&wrapper)),"wrap device");
    ComPtr<D3D::IDirect3DDevice> winrt;Check(SUCCEEDED(wrapper.As(&winrt)),"WinRT device");
    ABI::Windows::Graphics::SizeInt32 size{32,32};
    ComPtr<WGC::IDirect3D11CaptureFramePool> existing;
    Check(SUCCEEDED(cached->CreateFreeThreaded(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&existing)),"create pool BEFORE instrumentation (no capture session)");
    if(!late)install();
    for(unsigned retry=0;retry<40&&!ready();++retry)Sleep(100);
    if(!ready())fprintf(stderr,"WGC discovery stage=%lu, GraphicsCapture loaded=%d, production hook=%d\n",stage?stage():999,GetModuleHandleW(L"GraphicsCapture.dll")!=nullptr,GetModuleHandleW(L"dlp-capture.dll")!=nullptr);
    Check(ready()!=0,"proactive discovery completed, including late WGC load in Off");
    for(unsigned cycle=0;cycle<3;++cycle){
        policy(2,1);
        ComPtr<WGC::IDirect3D11CaptureFramePool> denied;
        Check(cached->CreateFreeThreaded(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&denied)==E_ACCESSDENIED&&!denied,"cached free-threaded factory denied WITHOUT reactivation");
        Check(normal->Create(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&denied)==E_ACCESSDENIED&&!denied,"cached normal factory denied WITHOUT reactivation");
        ComPtr<WGC::IDirect3D11CaptureFrame> frame;
        Check(existing->TryGetNextFrame(&frame)==E_ACCESSDENIED&&!frame,"pool created BEFORE injection denies frame retrieval");
        for(DWORD mode=0;mode<3;++mode){
            policy(mode,mode!=2);
            ComPtr<WGC::IDirect3D11CaptureFramePool> allowed;
            Check(SUCCEEDED(cached->CreateFreeThreaded(winrt.Get(),DX::DirectXPixelFormat_B8G8R8A8UIntNormalized,1,size,&allowed))&&allowed,"Off/Audit/unrestricted Enforce permit cached factory");
            Check(SUCCEEDED(existing->TryGetNextFrame(&frame))&&!frame,"Off/Audit/unrestricted Enforce preserve empty-pool behavior");
        }
    }
    printf("PASS: %u %s WGC and policy-transition checks (no capture session or pixels)\n",checks,late?"late-load Off":"cached");
    return 0;
}
