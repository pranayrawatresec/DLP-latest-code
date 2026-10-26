// Diagnostic probe for WDA_EXCLUDEFROMCAPTURE. Not part of the shipped agent.
//
// Shows a top-level window painting a known token in large black text on white,
// so a capture of that window region is trivially classified as CONTENT or
// BLACK by capture_probe.cpp. Reports the affinity actually readable back from
// the window, because a successful SetWindowDisplayAffinity call is not by
// itself evidence that the compositor is excluding the window.
//
// --set-remote answers a separate question: whether a process can set display
// affinity on a window it does not own. If it can, the agent needs no injection.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

#define AFFINITY_UNREADABLE 0xFFFFFFFFu

static wchar_t g_token[192] = L"SENSITIVE-CAPTURE-TEST";

static DWORD read_affinity(HWND window)
{
    DWORD value = 0;
    if (!GetWindowDisplayAffinity(window, &value)) {
        return AFFINITY_UNREADABLE;
    }
    return value;
}

static const char *affinity_name(DWORD value)
{
    switch (value) {
    case WDA_NONE:               return "none";
    case WDA_MONITOR:            return "monitor";
    case WDA_EXCLUDEFROMCAPTURE: return "excludefromcapture";
    case AFFINITY_UNREADABLE:    return "unreadable";
    default:                     return "unknown";
    }
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_PAINT: {
        PAINTSTRUCT paint;
        HDC dc = BeginPaint(window, &paint);
        RECT client;
        GetClientRect(window, &client);
        // A saturated magenta no ordinary desktop pixel matches. An excluded
        // window is not replaced by black: the capture shows whatever is behind
        // it, so "is the region dark" cannot decide anything. Counting this
        // exact colour answers the only question that matters - did this
        // window's own pixels reach the capture.
        HBRUSH background = CreateSolidBrush(RGB(255, 0, 255));
        FillRect(dc, &client, background);
        DeleteObject(background);
        HFONT font = CreateFontW(-52, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY, VARIABLE_PITCH, L"Segoe UI");
        HGDIOBJ previous = SelectObject(dc, font);
        SetTextColor(dc, RGB(0, 0, 0));
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, g_token, -1, &client, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
        SelectObject(dc, previous);
        DeleteObject(font);
        EndPaint(window, &paint);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

static void write_report(const char *path, const char *body)
{
    if (path == NULL) {
        return;
    }
    FILE *file = NULL;
    if (fopen_s(&file, path, "wb") != 0 || file == NULL) {
        fprintf(stderr, "could not write report to %s\n", path);
        return;
    }
    fputs(body, file);
    fclose(file);
}

static HWND parse_window(const char *text)
{
    return (HWND)(ULONG_PTR)_strtoui64(text, NULL, 0);
}

static int usage(void)
{
    fprintf(stderr,
        "affinity-probe --affinity none|monitor|exclude [--token TEXT]\n"
        "               [--seconds N] [--json PATH] [--monitor]\n"
        "affinity-probe --get <hwnd>\n"
        "affinity-probe --set-remote <hwnd> [--affinity ...]\n");
    return 2;
}

int main(int argc, char **argv)
{
    DWORD requested = WDA_NONE;
    int seconds = 120;
    bool monitor = false;
    const char *json_path = NULL;
    HWND remote = NULL;
    HWND query = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--affinity") == 0 && i + 1 < argc) {
            const char *value = argv[++i];
            if (strcmp(value, "none") == 0) {
                requested = WDA_NONE;
            } else if (strcmp(value, "monitor") == 0) {
                requested = WDA_MONITOR;
            } else if (strcmp(value, "exclude") == 0) {
                requested = WDA_EXCLUDEFROMCAPTURE;
            } else {
                return usage();
            }
        } else if (strcmp(argv[i], "--exclude") == 0) {
            requested = WDA_EXCLUDEFROMCAPTURE;
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, g_token,
                (int)(sizeof(g_token) / sizeof(g_token[0])));
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else if (strcmp(argv[i], "--monitor") == 0) {
            monitor = true;
        } else if (strcmp(argv[i], "--set-remote") == 0 && i + 1 < argc) {
            remote = parse_window(argv[++i]);
        } else if (strcmp(argv[i], "--get") == 0 && i + 1 < argc) {
            query = parse_window(argv[++i]);
        } else {
            return usage();
        }
    }

    SetProcessDPIAware();

    if (query != NULL) {
        DWORD value = read_affinity(query);
        printf("{\"mode\":\"get\",\"hwnd\":%llu,\"affinity\":%lu,\"affinityName\":\"%s\"}\n",
            (unsigned long long)(ULONG_PTR)query, value, affinity_name(value));
        return value == AFFINITY_UNREADABLE ? 1 : 0;
    }

    if (remote != NULL) {
        // Cross-process attempt. The documented contract is that a window's
        // affinity is set by its owner, so a failure here is the expected
        // result and means in-process code is required.
        SetLastError(0);
        BOOL ok = SetWindowDisplayAffinity(remote, requested);
        DWORD error = GetLastError();
        DWORD readback = read_affinity(remote);
        printf("{\"mode\":\"set-remote\",\"hwnd\":%llu,\"requested\":%lu,"
               "\"ok\":%s,\"lastError\":%lu,\"readback\":%lu,\"readbackName\":\"%s\"}\n",
            (unsigned long long)(ULONG_PTR)remote, requested, ok ? "true" : "false",
            error, readback, affinity_name(readback));
        return ok && readback == requested ? 0 : 1;
    }

    HINSTANCE instance = GetModuleHandleW(NULL);
    WNDCLASSEXW cls;
    ZeroMemory(&cls, sizeof(cls));
    cls.cbSize = sizeof(cls);
    cls.lpfnWndProc = window_proc;
    cls.hInstance = instance;
    // IDC_ARROW is an integer-encoded resource id and expands to the byte
    // variant unless UNICODE is defined, which this build does not define.
    cls.hCursor = LoadCursorW(NULL, reinterpret_cast<LPCWSTR>(IDC_ARROW));
    cls.lpszClassName = L"DlpAffinityProbe";
    if (RegisterClassExW(&cls) == 0) {
        fprintf(stderr, "RegisterClassExW failed: %lu\n", GetLastError());
        return 1;
    }

    HWND window = CreateWindowExW(0, cls.lpszClassName, L"DLP affinity probe",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 900, 320,
        NULL, NULL, instance, NULL);
    if (window == NULL) {
        fprintf(stderr, "CreateWindowExW failed: %lu\n", GetLastError());
        return 1;
    }

    SetLastError(0);
    BOOL applied = TRUE;
    DWORD apply_error = 0;
    if (requested != WDA_NONE) {
        applied = SetWindowDisplayAffinity(window, requested);
        apply_error = GetLastError();
    }

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    SetForegroundWindow(window);
    // The screen-reading paths capture whatever is composited at the window's
    // rectangle, so an obscured probe would score as absent for the ordinary
    // control too and make the comparison meaningless.
    SetWindowPos(window, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

    DWORD readback = read_affinity(window);
    char token_utf8[256];
    WideCharToMultiByte(CP_UTF8, 0, g_token, -1, token_utf8, (int)sizeof(token_utf8),
        NULL, NULL);

    RECT bounds;
    GetWindowRect(window, &bounds);

    char report[1024];
    _snprintf_s(report, sizeof(report), _TRUNCATE,
        "{\"mode\":\"window\",\"pid\":%lu,\"hwnd\":%llu,\"token\":\"%s\","
        "\"requested\":%lu,\"applied\":%s,\"applyError\":%lu,"
        "\"readback\":%lu,\"readbackName\":\"%s\","
        "\"rect\":{\"left\":%ld,\"top\":%ld,\"right\":%ld,\"bottom\":%ld},"
        "\"seconds\":%d}\n",
        GetCurrentProcessId(), (unsigned long long)(ULONG_PTR)window, token_utf8,
        requested, applied ? "true" : "false", apply_error,
        readback, affinity_name(readback),
        bounds.left, bounds.top, bounds.right, bounds.bottom, seconds);
    fputs(report, stdout);
    fflush(stdout);
    write_report(json_path, report);

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)seconds * 1000ULL;
    ULONGLONG next_report = 0;
    bool quit = false;
    while (!quit && GetTickCount64() < deadline) {
        MSG message;
        while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
            if (message.message == WM_QUIT) {
                quit = true;
                break;
            }
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        if (monitor && GetTickCount64() >= next_report) {
            next_report = GetTickCount64() + 1000;
            DWORD current = read_affinity(window);
            printf("{\"event\":\"affinity\",\"value\":%lu,\"name\":\"%s\"}\n",
                current, affinity_name(current));
            fflush(stdout);
        }
        Sleep(20);
    }

    if (requested != WDA_NONE && (!applied || readback != requested)) {
        return 1;
    }
    return 0;
}
