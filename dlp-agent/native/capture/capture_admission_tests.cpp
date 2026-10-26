#define WIN32_LEAN_AND_MEAN
#define DLP_CAPTURE_TEST
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <thread>
#include <stdexcept>
#include <vector>
#include <memory>
#include "capture_admission.h"

static unsigned checks;
static void Check(bool ok,const char* label) {
    ++checks;
    if(!ok){fprintf(stderr,"FAIL: %s (error %lu)\n",label,GetLastError());exit(1);}
}
static CaptureDrainQuery Request(uint32_t paths=DLP_CAPTURE_PATH_GDI|DLP_CAPTURE_PATH_PRINT) {
    CaptureDrainQuery value{};
    value.size=sizeof(value); value.version=DLP_CAPTURE_DRAIN_VERSION; value.required_paths=paths;
    return value;
}
template<class F> static F Export(HMODULE module,const char* plain,const char* decorated) {
    auto address=GetProcAddress(module,plain);
    if(!address)address=GetProcAddress(module,decorated);
    return reinterpret_cast<F>(address);
}
int wmain(int argc,wchar_t** argv) {
    if(argc!=2)return 2;
    CaptureCallTracker tracker;
    {
        CaptureCallTracker::Call first(tracker);
        Check(first.Entered()&&tracker.InFlight()==1,"RAII counts an operation before its policy check");
        first.Reject();first.Reject();
    }
    CaptureDrainQuery counts{};tracker.Counters(counts);
    Check(counts.in_flight==0&&counts.entered==1&&counts.finished==1&&counts.rejected==1,
        "denied operations finish and rejection is counted once");
    try {CaptureCallTracker::Call failing(tracker);throw std::runtime_error("synthetic API failure");}
    catch(const std::runtime_error&) {}
    tracker.Counters(counts);
    Check(counts.in_flight==0&&counts.finished==2,"error unwinding releases the in-flight count");
    {
        CaptureCallTracker bounded;
        std::vector<std::unique_ptr<CaptureCallTracker::Call>> held;
        for(uint32_t i=0;i<CaptureCallTracker::MaxCalls;++i)
            held.emplace_back(std::make_unique<CaptureCallTracker::Call>(bounded));
        CaptureCallTracker::Call excess(bounded);
        Check(!excess.Entered()&&bounded.Faulted()&&bounded.InFlight()==CaptureCallTracker::MaxCalls,
            "bounded counter fails closed instead of wrapping");
        held.clear();Check(bounded.InFlight()==0&&bounded.Faulted(),"counter fault stays visible after calls finish");
    }
    WNDCLASSW wc{};wc.lpfnWndProc=DefWindowProcW;wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=L"DlpCaptureDrainSyntheticFixture";
    Check(RegisterClassW(&wc)!=0,"synthetic fixture class registered");
    HWND window=CreateWindowW(wc.lpszClassName,L"Public drain fixture",WS_OVERLAPPEDWINDOW,
        0,0,64,64,nullptr,nullptr,wc.hInstance,nullptr);
    Check(window!=nullptr,"synthetic fixture window created, never displayed");
    HMODULE module=LoadLibraryW(argv[1]);Check(module!=nullptr,"test capture DLL loaded");
    using Start=DWORD(WINAPI*)(void*);using Policy=void(WINAPI*)(DWORD,DWORD);
    auto start=Export<Start>(module,"DlpCaptureStart","_DlpCaptureStart@4");
    auto query=Export<Start>(module,"DlpCaptureQueryDrain","_DlpCaptureQueryDrain@4");
    auto pause=Export<Start>(module,"DlpCaptureTestPauseNext","_DlpCaptureTestPauseNext@4");
    auto health=Export<Start>(module,"DlpCaptureTestHealth","_DlpCaptureTestHealth@4");
    auto policy=Export<Policy>(module,"DlpCaptureTestPolicy","_DlpCaptureTestPolicy@8");
    Check(start&&query&&pause&&health&&policy,"runtime and test exports resolved");
    auto result=Request();Check(!query(&result)&&result.failure==CaptureDrainNotStarted,"unstarted hook never reports drained");
    Check(start(nullptr)==1,"hooks started");
    policy(2,0);result=Request();
    Check(!query(&result)&&result.failure==CaptureDrainNotRestricted,"an unrestricted session is not a containment acknowledgement");
    CaptureTestPause barrier{CreateEventW(nullptr,TRUE,FALSE,nullptr),CreateEventW(nullptr,TRUE,FALSE,nullptr)};
    Check(barrier.entered&&barrier.release&&pause(&barrier)==1,"one deterministic capture pause armed");
    BOOL copied=FALSE;
    std::thread capture([&]{
        HDC source=GetDC(window), memory=CreateCompatibleDC(source);
        HBITMAP bitmap=CreateCompatibleBitmap(source,16,16);HGDIOBJ previous=SelectObject(memory,bitmap);
        copied=BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY);
        SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);
    });
    Check(WaitForSingleObject(barrier.entered,3000)==WAIT_OBJECT_0,"real BitBlt is held after its earlier allow decision");
    policy(2,1);result=Request();
    Check(!query(&result)&&result.failure==CaptureDrainCallsInFlight&&result.in_flight>=1,
        "publishing deny cannot acknowledge a capture call still running");
    const uint32_t protectedSequence=result.policy_sequence;
    SetEvent(barrier.release);capture.join();
    Check(copied!=FALSE,"the already-admitted synthetic operation can finish, proving why drain is required");
    result=Request();Check(query(&result)==1&&result.local_calls_drained==1&&result.in_flight==0,
        "local drain is acknowledged only after the previous operation exits");
    Check(result.policy_sequence==protectedSequence&&result.policy_heartbeat!=0,
        "drain observation names the exact blocking policy snapshot");
    Check(result.domain_ready==0&&result.module_admission_closed==0,
        "local drain never claims whole-domain or future-module containment");
    HDC source=GetDC(window),memory=CreateCompatibleDC(source);
    HBITMAP bitmap=CreateCompatibleBitmap(source,16,16);HGDIOBJ previous=SelectObject(memory,bitmap);
    const uint64_t deniedBefore=result.rejected;
    SetLastError(0);
    Check(!BitBlt(memory,0,0,8,8,source,0,0,SRCCOPY)&&GetLastError()==ERROR_ACCESS_DENIED,
        "new GDI capture is denied after publication");
    Check(!PrintWindow(window,memory,0),"new PrintWindow capture is denied after publication");
    result=Request();Check(query(&result)==1&&result.in_flight==0&&result.rejected>=deniedBefore+2,
        "denied real operations release counts and are observable");
    result=Request(0x80000000u);
    Check(!query(&result)&&result.failure==CaptureDrainUnsupportedPaths,"unknown capture paths cannot be acknowledged");
    result=Request(0);
    Check(!query(&result)&&result.failure==CaptureDrainUnsupportedPaths,"an empty capture contract cannot pass");
    policy(1,1);result=Request();Check(!query(&result)&&result.failure==CaptureDrainNotRestricted,"Audit never produces a drain protection acknowledgement");
    policy(0,0);result=Request();Check(!query(&result)&&result.failure==CaptureDrainNotRestricted,"Off never produces a drain protection acknowledgement");
    // A real API failure on an allowed path must also release the RAII count.
    Check(!PrintWindow(nullptr,nullptr,0),"synthetic invalid PrintWindow returns an API error");
    policy(2,1);result=Request();Check(query(&result)==1&&result.in_flight==0,"real API errors cannot strand an in-flight operation");
    Check(health(nullptr)==1,"test observer health can be withdrawn");
    result=Request();Check(!query(&result)&&result.failure==CaptureDrainInvalidPolicy,"unready observer cannot prove a drain");
    policy(99,1);result=Request();Check(!query(&result)&&result.failure==CaptureDrainInvalidPolicy,"malformed policy cannot prove a drain");
    Check(!query(nullptr),"null runtime query is rejected");
    result=Request();result.version=99;Check(!query(&result),"incompatible query schema is rejected");
    policy(0,0);
    SelectObject(memory,previous);DeleteObject(bitmap);DeleteDC(memory);ReleaseDC(window,source);
    CloseHandle(barrier.entered);CloseHandle(barrier.release);DestroyWindow(window);
    printf("PASS: %u native capture drain checks; domain admission remains unverified\n",checks);
    return 0;
}
