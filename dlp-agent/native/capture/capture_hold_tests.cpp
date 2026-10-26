// Proves the standing exclusion: once DlpCaptureProtectWindows has run, every
// top-level window the process owns is excluded from capture -- including ones
// created afterwards, ones created hidden, and ones whose flag the application
// clears. These are the cases a one-off scan cannot cover.
//
// Usage: capture-hold-tests.exe <dlp-capture-test.dll>
// With no mode argument it runs itself twice, because the exclusion is
// process-wide and starts exactly once:
//   empty  the process has NO window when it is asked to protect itself
//   busy   windows exist before the call, others appear after it
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "capture_admission.h"

static int failures;
static void Check(bool ok, const char* what) {
    if (!ok) ++failures;
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
}
static LRESULT CALLBACK Proc(HWND window, UINT message, WPARAM w, LPARAM l) {
    return DefWindowProcW(window, message, w, l);
}
static HWND MakeWindow(bool show) {
    static bool registered;
    HINSTANCE instance = GetModuleHandleW(nullptr);
    if (!registered) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = Proc;
        wc.hInstance = instance;
        wc.lpszClassName = L"DlpHoldTest";
        if (!RegisterClassW(&wc)) return nullptr;
        registered = true;
    }
    HWND window = CreateWindowW(L"DlpHoldTest", L"hold test", WS_OVERLAPPEDWINDOW,
        10, 10, 200, 120, nullptr, nullptr, instance, nullptr);
    if (window && show) ShowWindow(window, SW_SHOWNOACTIVATE);
    return window;
}
static bool Excluded(HWND window) {
    DWORD affinity = 0;
    return GetWindowDisplayAffinity(window, &affinity) && affinity == 0x11; // WDA_EXCLUDEFROMCAPTURE
}
// Pumps this thread's messages while polling, so a window that is slow to be
// excluded is waited for rather than raced.
static bool ExcludedWithin(HWND window, DWORD milliseconds) {
    ULONGLONG end = GetTickCount64() + milliseconds;
    MSG message;
    while (GetTickCount64() < end) {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (Excluded(window)) return true;
        Sleep(10);
    }
    return Excluded(window);
}
using ProtectFunction = DWORD(WINAPI*)(void*);
static ProtectFunction Resolve(HMODULE module) {
    auto function = reinterpret_cast<ProtectFunction>(GetProcAddress(module, "DlpCaptureProtectWindows"));
#ifndef _WIN64
    if (!function) function = reinterpret_cast<ProtectFunction>(GetProcAddress(module, "_DlpCaptureProtectWindows@4"));
#endif
    return function;
}
static DWORD Protect(ProtectFunction function, CaptureProtectRequest& reply, DWORD pid) {
    reply = {};
    reply.size = sizeof(reply);
    reply.version = DLP_CAPTURE_PROTECT_VERSION;
    reply.pid = pid;
    return function(&reply);
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return 2;
    if (argc == 2) {
        // Parent: run each scenario in a fresh process.
        wchar_t self[MAX_PATH];
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        int status = 0;
        const wchar_t* const modes[] = {L"empty", L"busy"};
        for (const wchar_t* mode : modes) {
            wchar_t command[2 * MAX_PATH + 32];
            _snwprintf_s(command, _TRUNCATE, L"\"%s\" \"%s\" %s", self, argv[1], mode);
            STARTUPINFOW startup{};
            startup.cb = sizeof(startup);
            PROCESS_INFORMATION process{};
            printf("--- %ls ---\n", mode);
            fflush(stdout);
            if (!CreateProcessW(nullptr, command, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &process)) {
                printf("FAIL cannot start scenario %ls\n", mode);
                return 1;
            }
            WaitForSingleObject(process.hProcess, 30000);
            DWORD code = 1;
            GetExitCodeProcess(process.hProcess, &code);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            if (code != 0) status = 1;
        }
        printf(status ? "\nFAILED\n" : "\nall standing-exclusion scenarios pass\n");
        return status;
    }

    HMODULE module = LoadLibraryW(argv[1]);
    Check(module != nullptr, "capture module loads");
    ProtectFunction protect = module ? Resolve(module) : nullptr;
    Check(protect != nullptr, "protect export resolves");
    if (!protect) return 1;
    const DWORD pid = GetCurrentProcessId();
    CaptureProtectRequest reply;

    if (wcscmp(argv[2], L"empty") == 0) {
        // No window exists. The process must still be HELD, not refused.
        DWORD result = Protect(protect, reply, pid);
        Check(result == 1, "an empty process is protected");
        Check(reply.failure == CaptureProtectOk, "it reports success");
        Check(reply.holding == 1, "it reports the standing exclusion running");
        Check(reply.windows_seen == 0, "it reports no window yet");
        HWND later = MakeWindow(true);
        Check(later != nullptr, "a window is created afterwards");
        Check(later && ExcludedWithin(later, 1000), "the later window is excluded as it appears");
    } else {
        HWND before = MakeWindow(true);
        Check(before != nullptr, "a window exists before the call");
        DWORD result = Protect(protect, reply, pid);
        Check(result == 1 && reply.failure == CaptureProtectOk, "protect succeeds");
        Check(reply.holding == 1, "it reports the standing exclusion running");
        Check(reply.windows_seen >= 1 && reply.windows_protected == reply.windows_seen &&
              reply.windows_unverified == 0, "every window that existed is verified excluded");
        Check(before && Excluded(before), "the window that existed reads back excluded");

        HWND hidden = MakeWindow(false);
        Check(hidden && ExcludedWithin(hidden, 1000), "a window created HIDDEN is already excluded");
        HWND after = MakeWindow(true);
        Check(after && ExcludedWithin(after, 1000), "a window created after the call is excluded");

        // The application clears its own flag; nothing outside may do this.
        Check(before && SetWindowDisplayAffinity(before, WDA_NONE), "the application clears the flag");
        Check(before && !Excluded(before), "the flag is observably cleared");
        Check(before && ExcludedWithin(before, 1000), "the flag is re-applied");

        Check(Protect(protect, reply, pid) == 1 && reply.holding == 1, "a second request is idempotent");
        // A request naming another process is refused and changes nothing.
        DWORD wrong = Protect(protect, reply, pid + 4);
        Check(wrong == 0 && reply.failure == CaptureProtectWrongProcess, "another process id is refused");
    }
    printf(failures ? "FAILED: %d\n" : "scenario passes\n", failures);
    return failures ? 1 : 0;
}
