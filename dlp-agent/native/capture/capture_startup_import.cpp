#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dxgi.h>
#include <roapi.h>
#include <winstring.h>
#include <stdint.h>

// Adversarial diagnostic fixture: APIs are deliberately attempted in an
// imported DLL initializer, earlier than executable TLS and main. This is
// not a recommendation for ordinary application DllMain implementations.
static DWORD observed;
extern "C" __declspec(dllexport) DWORD WINAPI DlpStartupImportObserved(){return observed;}
BOOL WINAPI DllMain(HINSTANCE,DWORD reason,LPVOID) {
    if(reason!=DLL_PROCESS_ATTACH)return TRUE;
    observed=1;
    HWND window=CreateWindowExW(0,L"STATIC",L"Synthetic import fixture",WS_POPUP,0,0,32,32,nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    HDC source=GetDC(window),memory=CreateCompatibleDC(source);
    HBITMAP bitmap=CreateCompatibleBitmap(source,8,8);HGDIOBJ previous=SelectObject(memory,bitmap);
    SetLastError(0);BOOL copied=BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY);
    if(!copied&&GetLastError()==ERROR_ACCESS_DENIED)observed|=2;
    SetLastError(0);BOOL printed=PrintWindow(window,memory,0);
    if(!printed&&GetLastError()==ERROR_ACCESS_DENIED)observed|=4;
    SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);DestroyWindow(window);
    IDXGIFactory1* factory=nullptr;HRESULT hr=CreateDXGIFactory1(__uuidof(IDXGIFactory1),reinterpret_cast<void**>(&factory));
    if(hr==E_ACCESSDENIED&&!factory)observed|=8;if(factory)factory->Release();
    HSTRING name=nullptr;const wchar_t* type=L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    if(SUCCEEDED(WindowsCreateString(type,static_cast<UINT32>(wcslen(type)),&name))) {
        IUnknown* activation=nullptr;hr=RoGetActivationFactory(name,__uuidof(IUnknown),reinterpret_cast<void**>(&activation));
        if(hr==E_ACCESSDENIED&&!activation)observed|=16;
        if(activation)activation->Release();WindowsDeleteString(name);
    }
    return TRUE;
}
