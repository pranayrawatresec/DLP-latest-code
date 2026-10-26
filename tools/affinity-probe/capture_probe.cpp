// Diagnostic capture harness for the display-affinity experiment. Not part of
// the shipped agent.
//
// Captures one window's screen rectangle through every path the agent instruments
// by hand (GDI BitBlt off the screen DC, PrintWindow with and without
// PW_RENDERFULLCONTENT, DXGI desktop duplication, and Windows Graphics Capture
// per window and per monitor) and decides whether that window's own pixels
// reached the capture.
//
// The test is the share of the probe's marker colour, not darkness. A window
// excluded by WDA_EXCLUDEFROMCAPTURE is omitted from composition rather than
// painted black, so the capture shows whatever sits behind it and a darkness
// test would score unrelated background as a leak.
//
// Every run must be paired with an unprotected control window. A method that
// cannot see an ordinary window in this environment proves nothing about a
// protected one, and only the control can tell those two cases apart.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <roapi.h>
#include <windows.graphics.capture.h>
#include <windows.graphics.capture.interop.h>
#include <windows.graphics.directx.direct3d11.interop.h>
#include <wrl/client.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
namespace WGC = ABI::Windows::Graphics::Capture;
namespace DX = ABI::Windows::Graphics::DirectX;
namespace D3DRT = ABI::Windows::Graphics::DirectX::Direct3D11;
// The interop bridge that unwraps a WinRT surface back to a D3D texture is
// declared in the plain Windows namespace, not the ABI one.
namespace D3DInterop = ::Windows::Graphics::DirectX::Direct3D11;

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif

// Any channel above this counts as non-black, which tolerates the slight
// non-zero values a scaled or recompressed capture can produce.
#define BLACK_CHANNEL_CEILING 24u
// The probe paints RGB(255, 0, 255); allow for scaling and colour conversion.
#define MARKER_MIN_RED 200u
#define MARKER_MAX_GREEN 60u
#define MARKER_MIN_BLUE 200u
// The window covers its whole rectangle, so a visible one is far above this.
#define WINDOW_VISIBLE_PERCENT 10.0
// Anti-aliased edges of a window behind the excluded one stay well under this.
#define WINDOW_ABSENT_PERCENT 1.0

struct Stats {
    unsigned long long total;
    unsigned long long non_black;
    unsigned long long marker;
    unsigned int min_luma;
    unsigned int max_luma;
    double mean_luma;
    double non_black_percent;
    double marker_percent;
};

static std::string hex32(unsigned long value)
{
    char text[16];
    _snprintf_s(text, sizeof(text), _TRUNCATE, "0x%08lX", value);
    return std::string(text);
}

// Windows paths and Win32 messages both reach the report, so backslashes and
// quotes have to survive as JSON rather than becoming escape sequences.
static std::string json_escape(const std::string &text)
{
    std::string out;
    out.reserve(text.size() + 8);
    for (size_t i = 0; i < text.size(); ++i) {
        unsigned char value = (unsigned char)text[i];
        switch (value) {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (value < 0x20) {
                char escaped[8];
                _snprintf_s(escaped, sizeof(escaped), _TRUNCATE, "\\u%04X", value);
                out += escaped;
            } else {
                out += (char)value;
            }
            break;
        }
    }
    return out;
}

static Stats analyze(const std::vector<unsigned char> &pixels, int width, int height)
{
    Stats stats;
    stats.total = (unsigned long long)width * (unsigned long long)height;
    stats.non_black = 0;
    stats.marker = 0;
    stats.min_luma = 255;
    stats.max_luma = 0;
    unsigned long long sum = 0;
    for (unsigned long long i = 0; i < stats.total; ++i) {
        unsigned int blue = pixels[(size_t)(i * 4 + 0)];
        unsigned int green = pixels[(size_t)(i * 4 + 1)];
        unsigned int red = pixels[(size_t)(i * 4 + 2)];
        if (blue > BLACK_CHANNEL_CEILING || green > BLACK_CHANNEL_CEILING ||
            red > BLACK_CHANNEL_CEILING) {
            stats.non_black++;
        }
        if (red >= MARKER_MIN_RED && green <= MARKER_MAX_GREEN && blue >= MARKER_MIN_BLUE) {
            stats.marker++;
        }
        unsigned int luma = (red * 77u + green * 150u + blue * 29u) >> 8;
        stats.min_luma = std::min(stats.min_luma, luma);
        stats.max_luma = std::max(stats.max_luma, luma);
        sum += luma;
    }
    stats.mean_luma = stats.total ? (double)sum / (double)stats.total : 0.0;
    stats.non_black_percent =
        stats.total ? 100.0 * (double)stats.non_black / (double)stats.total : 0.0;
    stats.marker_percent =
        stats.total ? 100.0 * (double)stats.marker / (double)stats.total : 0.0;
    return stats;
}

static const char *verdict_of(const Stats &stats)
{
    if (stats.marker_percent >= WINDOW_VISIBLE_PERCENT) {
        return "WINDOW_VISIBLE";
    }
    if (stats.marker_percent < WINDOW_ABSENT_PERCENT) {
        return "WINDOW_ABSENT";
    }
    return "PARTIAL";
}

static bool save_bmp(const std::string &path, const std::vector<unsigned char> &pixels,
                     int width, int height)
{
    BITMAPFILEHEADER file;
    BITMAPINFOHEADER info;
    ZeroMemory(&file, sizeof(file));
    ZeroMemory(&info, sizeof(info));
    DWORD image_bytes = (DWORD)width * (DWORD)height * 4u;
    file.bfType = 0x4D42;
    file.bfOffBits = (DWORD)(sizeof(file) + sizeof(info));
    file.bfSize = file.bfOffBits + image_bytes;
    info.biSize = sizeof(info);
    info.biWidth = width;
    info.biHeight = -height;
    info.biPlanes = 1;
    info.biBitCount = 32;
    info.biCompression = BI_RGB;
    FILE *handle = NULL;
    if (fopen_s(&handle, path.c_str(), "wb") != 0 || handle == NULL) {
        return false;
    }
    fwrite(&file, sizeof(file), 1, handle);
    fwrite(&info, sizeof(info), 1, handle);
    fwrite(pixels.data(), 1, image_bytes, handle);
    fclose(handle);
    return true;
}

// GetDIBits requires the bitmap to be deselected from every device context, so
// callers must deselect before asking for the bits.
static bool read_bits(HDC dc, HBITMAP bitmap, int width, int height,
                      std::vector<unsigned char> &out, std::string &error)
{
    BITMAPINFO info;
    ZeroMemory(&info, sizeof(info));
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    out.assign((size_t)width * (size_t)height * 4u, 0);
    if (GetDIBits(dc, bitmap, 0, (UINT)height, out.data(), &info, DIB_RGB_COLORS) == 0) {
        error = "GetDIBits failed: " + std::to_string(GetLastError());
        return false;
    }
    return true;
}

static bool capture_gdi_screen(const RECT &bounds, std::vector<unsigned char> &out,
                               std::string &error)
{
    int width = bounds.right - bounds.left;
    int height = bounds.bottom - bounds.top;
    HDC screen = GetDC(NULL);
    if (screen == NULL) {
        error = "GetDC(NULL) failed";
        return false;
    }
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, width, height);
    HGDIOBJ previous = SelectObject(memory, bitmap);
    bool ok = BitBlt(memory, 0, 0, width, height, screen, bounds.left, bounds.top,
                     SRCCOPY) != 0;
    if (!ok) {
        error = "BitBlt failed: " + std::to_string(GetLastError());
    }
    SelectObject(memory, previous);
    if (ok) {
        ok = read_bits(screen, bitmap, width, height, out, error);
    }
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(NULL, screen);
    return ok;
}

static bool capture_print_window(HWND window, UINT flags, std::vector<unsigned char> &out,
                                 std::string &error)
{
    RECT bounds;
    if (!GetWindowRect(window, &bounds)) {
        error = "GetWindowRect failed";
        return false;
    }
    int width = bounds.right - bounds.left;
    int height = bounds.bottom - bounds.top;
    HDC screen = GetDC(NULL);
    if (screen == NULL) {
        error = "GetDC(NULL) failed";
        return false;
    }
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, width, height);
    HGDIOBJ previous = SelectObject(memory, bitmap);
    bool ok = PrintWindow(window, memory, flags) != 0;
    if (!ok) {
        error = "PrintWindow failed: " + std::to_string(GetLastError());
    }
    SelectObject(memory, previous);
    if (ok) {
        ok = read_bits(screen, bitmap, width, height, out, error);
    }
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(NULL, screen);
    return ok;
}

// Copies a GPU texture back to system memory, cropping to the requested region.
// Both the duplication and Graphics Capture paths end here.
static bool copy_texture_region(ID3D11Device *device, ID3D11DeviceContext *context,
                                ID3D11Texture2D *source, const RECT &crop,
                                std::vector<unsigned char> &out, int &out_width,
                                int &out_height, std::string &error)
{
    D3D11_TEXTURE2D_DESC desc;
    source->GetDesc(&desc);
    D3D11_TEXTURE2D_DESC staging = desc;
    staging.Usage = D3D11_USAGE_STAGING;
    staging.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    staging.BindFlags = 0;
    staging.MiscFlags = 0;
    ComPtr<ID3D11Texture2D> readable;
    HRESULT hr = device->CreateTexture2D(&staging, nullptr, &readable);
    if (FAILED(hr)) {
        error = "CreateTexture2D(staging) failed: " + hex32((unsigned long)hr);
        return false;
    }
    context->CopyResource(readable.Get(), source);
    D3D11_MAPPED_SUBRESOURCE mapped;
    ZeroMemory(&mapped, sizeof(mapped));
    hr = context->Map(readable.Get(), 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr)) {
        error = "Map failed: " + hex32((unsigned long)hr);
        return false;
    }
    int left = std::max(0, (int)crop.left);
    int top = std::max(0, (int)crop.top);
    int right = std::min((int)desc.Width, (int)crop.right);
    int bottom = std::min((int)desc.Height, (int)crop.bottom);
    bool ok = false;
    if (right > left && bottom > top) {
        out_width = right - left;
        out_height = bottom - top;
        out.assign((size_t)out_width * (size_t)out_height * 4u, 0);
        const unsigned char *pixels = (const unsigned char *)mapped.pData;
        for (int y = 0; y < out_height; ++y) {
            memcpy(&out[(size_t)y * (size_t)out_width * 4u],
                   pixels + (size_t)(top + y) * mapped.RowPitch + (size_t)left * 4u,
                   (size_t)out_width * 4u);
        }
        ok = true;
    } else {
        error = "the requested region lies outside the captured surface";
    }
    context->Unmap(readable.Get(), 0);
    return ok;
}

static HRESULT create_devices(ComPtr<ID3D11Device> &device,
                              ComPtr<ID3D11DeviceContext> &context)
{
    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
                                   D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
                                   D3D11_SDK_VERSION, &device, nullptr, &context);
    if (FAILED(hr)) {
        device.Reset();
        context.Reset();
        hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr,
                               D3D11_CREATE_DEVICE_BGRA_SUPPORT, nullptr, 0,
                               D3D11_SDK_VERSION, &device, nullptr, &context);
    }
    return hr;
}

static bool capture_dxgi(HWND window, const RECT &crop, std::vector<unsigned char> &out,
                         int &out_width, int &out_height, std::string &error)
{
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    HRESULT hr = create_devices(device, context);
    if (FAILED(hr)) {
        error = "D3D11CreateDevice failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIDevice> dxgi_device;
    if (FAILED(hr = device.As(&dxgi_device))) {
        error = "IDXGIDevice query failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIAdapter> adapter;
    if (FAILED(hr = dxgi_device->GetAdapter(&adapter))) {
        error = "GetAdapter failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIOutput> output;
    if (FAILED(hr = adapter->EnumOutputs(0, &output))) {
        error = "EnumOutputs(0) failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIOutput1> output1;
    if (FAILED(hr = output.As(&output1))) {
        error = "IDXGIOutput1 query failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIOutputDuplication> duplication;
    if (FAILED(hr = output1->DuplicateOutput(device.Get(), &duplication))) {
        error = "DuplicateOutput failed: " + hex32((unsigned long)hr);
        return false;
    }

    // Desktop duplication only hands back desktop pixels once a present has
    // happened; a frame with no LastPresentTime is a cursor-only update whose
    // texture contents are not the screen. Repainting the target window forces
    // the compositor to present, so the loop converges instead of returning an
    // empty frame that would look exactly like a successful block.
    DXGI_OUTDUPL_FRAME_INFO frame_info;
    ComPtr<IDXGIResource> resource;
    bool acquired = false;
    for (int attempt = 0; attempt < 20 && !acquired; ++attempt) {
        RedrawWindow(window, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
        ZeroMemory(&frame_info, sizeof(frame_info));
        hr = duplication->AcquireNextFrame(500, &frame_info, &resource);
        if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
            continue;
        }
        if (FAILED(hr)) {
            error = "AcquireNextFrame failed: " + hex32((unsigned long)hr);
            return false;
        }
        if (frame_info.LastPresentTime.QuadPart == 0) {
            duplication->ReleaseFrame();
            resource.Reset();
            continue;
        }
        acquired = true;
    }
    if (!acquired) {
        error = "no presented desktop frame arrived within the retry budget";
        return false;
    }

    bool ok = false;
    ComPtr<ID3D11Texture2D> frame;
    if (SUCCEEDED(hr = resource.As(&frame))) {
        ok = copy_texture_region(device.Get(), context.Get(), frame.Get(), crop, out,
                                 out_width, out_height, error);
    } else {
        error = "ID3D11Texture2D query failed: " + hex32((unsigned long)hr);
    }
    duplication->ReleaseFrame();
    return ok;
}

static HRESULT activation_factory(const wchar_t *class_name, REFIID iid, void **factory)
{
    HSTRING name = nullptr;
    HRESULT hr = WindowsCreateString(class_name, (UINT32)wcslen(class_name), &name);
    if (FAILED(hr)) {
        return hr;
    }
    hr = RoGetActivationFactory(name, iid, factory);
    WindowsDeleteString(name);
    return hr;
}

// Windows Graphics Capture, the path Snipping Tool uses. per_monitor mirrors a
// screen clip (capture the display, then crop to the window); otherwise the
// capture item is the window itself.
static bool capture_wgc(HWND window, const RECT &bounds, bool per_monitor,
                        std::vector<unsigned char> &out, int &out_width, int &out_height,
                        std::string &error)
{
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    HRESULT hr = create_devices(device, context);
    if (FAILED(hr)) {
        error = "D3D11CreateDevice failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IDXGIDevice> dxgi_device;
    if (FAILED(hr = device.As(&dxgi_device))) {
        error = "IDXGIDevice query failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<IInspectable> inspectable;
    if (FAILED(hr = CreateDirect3D11DeviceFromDXGIDevice(dxgi_device.Get(), &inspectable))) {
        error = "CreateDirect3D11DeviceFromDXGIDevice failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<D3DRT::IDirect3DDevice> runtime_device;
    if (FAILED(hr = inspectable.As(&runtime_device))) {
        error = "IDirect3DDevice query failed: " + hex32((unsigned long)hr);
        return false;
    }

    ComPtr<IGraphicsCaptureItemInterop> interop;
    if (FAILED(hr = activation_factory(L"Windows.Graphics.Capture.GraphicsCaptureItem",
                                       IID_PPV_ARGS(&interop)))) {
        error = "GraphicsCaptureItem interop unavailable: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<WGC::IGraphicsCaptureItem> item;
    RECT crop = bounds;
    if (per_monitor) {
        HMONITOR monitor = MonitorFromWindow(window, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO info;
        ZeroMemory(&info, sizeof(info));
        info.cbSize = sizeof(info);
        if (!GetMonitorInfoW(monitor, &info)) {
            error = "GetMonitorInfoW failed";
            return false;
        }
        // The capture item is the display, so the window rectangle has to be
        // expressed relative to that display's origin.
        crop.left = bounds.left - info.rcMonitor.left;
        crop.top = bounds.top - info.rcMonitor.top;
        crop.right = bounds.right - info.rcMonitor.left;
        crop.bottom = bounds.bottom - info.rcMonitor.top;
        hr = interop->CreateForMonitor(monitor, IID_PPV_ARGS(&item));
        if (FAILED(hr)) {
            error = "CreateForMonitor failed: " + hex32((unsigned long)hr);
            return false;
        }
    } else {
        crop.left = 0;
        crop.top = 0;
        crop.right = bounds.right - bounds.left;
        crop.bottom = bounds.bottom - bounds.top;
        hr = interop->CreateForWindow(window, IID_PPV_ARGS(&item));
        if (FAILED(hr)) {
            // A refusal to build a capture item for the window is itself the
            // operating system declining to hand over its pixels.
            error = "CreateForWindow failed: " + hex32((unsigned long)hr);
            return false;
        }
    }

    ABI::Windows::Graphics::SizeInt32 size;
    if (FAILED(hr = item->get_Size(&size))) {
        error = "get_Size failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<WGC::IDirect3D11CaptureFramePoolStatics2> pool_factory;
    if (FAILED(hr = activation_factory(L"Windows.Graphics.Capture.Direct3D11CaptureFramePool",
                                       IID_PPV_ARGS(&pool_factory)))) {
        error = "frame pool factory unavailable: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<WGC::IDirect3D11CaptureFramePool> pool;
    hr = pool_factory->CreateFreeThreaded(runtime_device.Get(),
                                          DX::DirectXPixelFormat_B8G8R8A8UIntNormalized, 2,
                                          size, &pool);
    if (FAILED(hr) || !pool) {
        error = "CreateFreeThreaded failed: " + hex32((unsigned long)hr);
        return false;
    }
    ComPtr<WGC::IGraphicsCaptureSession> session;
    if (FAILED(hr = pool->CreateCaptureSession(item.Get(), &session))) {
        error = "CreateCaptureSession failed: " + hex32((unsigned long)hr);
        return false;
    }
    if (FAILED(hr = session->StartCapture())) {
        error = "StartCapture failed: " + hex32((unsigned long)hr);
        return false;
    }

    bool ok = false;
    ComPtr<WGC::IDirect3D11CaptureFrame> frame;
    for (int attempt = 0; attempt < 40 && !frame; ++attempt) {
        RedrawWindow(window, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW);
        if (FAILED(hr = pool->TryGetNextFrame(&frame))) {
            error = "TryGetNextFrame failed: " + hex32((unsigned long)hr);
            break;
        }
        if (!frame) {
            Sleep(50);
        }
    }
    if (frame) {
        ComPtr<D3DRT::IDirect3DSurface> surface;
        if (SUCCEEDED(hr = frame->get_Surface(&surface))) {
            ComPtr<D3DInterop::IDirect3DDxgiInterfaceAccess> access;
            if (SUCCEEDED(hr = surface.As(&access))) {
                ComPtr<ID3D11Texture2D> texture;
                if (SUCCEEDED(hr = access->GetInterface(IID_PPV_ARGS(&texture)))) {
                    ok = copy_texture_region(device.Get(), context.Get(), texture.Get(),
                                             crop, out, out_width, out_height, error);
                } else {
                    error = "GetInterface(ID3D11Texture2D) failed: " + hex32((unsigned long)hr);
                }
            } else {
                error = "IDirect3DDxgiInterfaceAccess query failed: " + hex32((unsigned long)hr);
            }
        } else {
            error = "get_Surface failed: " + hex32((unsigned long)hr);
        }
    } else if (error.empty()) {
        error = "no capture frame arrived within the retry budget";
    }

    ComPtr<ABI::Windows::Foundation::IClosable> closable;
    if (SUCCEEDED(session.As(&closable))) {
        closable->Close();
    }
    closable.Reset();
    if (SUCCEEDED(pool.As(&closable))) {
        closable->Close();
    }
    return ok;
}

struct Outcome {
    std::string method;
    bool ok;
    std::string error;
    std::string image;
    int width;
    int height;
    Stats stats;
};

static void record(std::vector<Outcome> &results, const std::string &method, bool ok,
                   const std::string &error, const std::vector<unsigned char> &pixels,
                   int width, int height, const std::string &directory,
                   const std::string &label)
{
    Outcome outcome;
    outcome.method = method;
    outcome.ok = ok;
    outcome.error = error;
    outcome.width = width;
    outcome.height = height;
    ZeroMemory(&outcome.stats, sizeof(outcome.stats));
    if (ok) {
        outcome.stats = analyze(pixels, width, height);
        std::string path = directory + "\\" + label + "-" + method + ".bmp";
        if (save_bmp(path, pixels, width, height)) {
            outcome.image = path;
        }
    }
    results.push_back(outcome);
}

static int usage(void)
{
    fprintf(stderr, "capture-probe --hwnd <hwnd> --out <directory> [--label NAME] "
                    "[--json PATH]\n");
    return 2;
}

int main(int argc, char **argv)
{
    HWND window = NULL;
    std::string directory;
    std::string label = "capture";
    const char *json_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--hwnd") == 0 && i + 1 < argc) {
            window = (HWND)(ULONG_PTR)_strtoui64(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            directory = argv[++i];
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            label = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) {
            json_path = argv[++i];
        } else {
            return usage();
        }
    }
    if (window == NULL || directory.empty()) {
        return usage();
    }

    SetProcessDPIAware();
    HRESULT apartment = RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(apartment) && apartment != RPC_E_CHANGED_MODE) {
        fprintf(stderr, "RoInitialize failed: %s\n", hex32((unsigned long)apartment).c_str());
        return 1;
    }

    if (!IsWindow(window)) {
        fprintf(stderr, "window %llu does not exist\n",
                (unsigned long long)(ULONG_PTR)window);
        return 1;
    }
    RECT bounds;
    if (!GetWindowRect(window, &bounds)) {
        fprintf(stderr, "GetWindowRect failed: %lu\n", GetLastError());
        return 1;
    }
    CreateDirectoryA(directory.c_str(), NULL);

    DWORD affinity = 0;
    if (!GetWindowDisplayAffinity(window, &affinity)) {
        affinity = 0xFFFFFFFFu;
    }

    int width = bounds.right - bounds.left;
    int height = bounds.bottom - bounds.top;
    std::vector<Outcome> results;
    std::vector<unsigned char> pixels;
    std::string error;
    int captured_width = 0;
    int captured_height = 0;

    error.clear();
    pixels.clear();
    bool ok = capture_gdi_screen(bounds, pixels, error);
    record(results, "gdi_screen", ok, error, pixels, width, height, directory, label);

    error.clear();
    pixels.clear();
    ok = capture_print_window(window, 0, pixels, error);
    record(results, "printwindow", ok, error, pixels, width, height, directory, label);

    error.clear();
    pixels.clear();
    ok = capture_print_window(window, PW_RENDERFULLCONTENT, pixels, error);
    record(results, "printwindow_full", ok, error, pixels, width, height, directory, label);

    error.clear();
    pixels.clear();
    captured_width = 0;
    captured_height = 0;
    ok = capture_dxgi(window, bounds, pixels, captured_width, captured_height, error);
    record(results, "dxgi_desktop", ok, error, pixels, captured_width, captured_height,
           directory, label);

    error.clear();
    pixels.clear();
    captured_width = 0;
    captured_height = 0;
    ok = capture_wgc(window, bounds, false, pixels, captured_width, captured_height, error);
    record(results, "wgc_window", ok, error, pixels, captured_width, captured_height,
           directory, label);

    error.clear();
    pixels.clear();
    captured_width = 0;
    captured_height = 0;
    ok = capture_wgc(window, bounds, true, pixels, captured_width, captured_height, error);
    record(results, "wgc_monitor", ok, error, pixels, captured_width, captured_height,
           directory, label);

    std::string report = "{\"label\":\"" + json_escape(label) + "\",\"hwnd\":" +
                         std::to_string((unsigned long long)(ULONG_PTR)window) +
                         ",\"affinity\":" + std::to_string(affinity) +
                         ",\"rect\":{\"left\":" + std::to_string(bounds.left) + ",\"top\":" +
                         std::to_string(bounds.top) + ",\"right\":" +
                         std::to_string(bounds.right) + ",\"bottom\":" +
                         std::to_string(bounds.bottom) + "},\"results\":[";
    for (size_t i = 0; i < results.size(); ++i) {
        const Outcome &outcome = results[i];
        char numbers[256];
        _snprintf_s(numbers, sizeof(numbers), _TRUNCATE,
                    "\"width\":%d,\"height\":%d,\"markerPercent\":%.4f,"
                    "\"nonBlackPercent\":%.4f,\"meanLuma\":%.3f,"
                    "\"minLuma\":%u,\"maxLuma\":%u",
                    outcome.width, outcome.height, outcome.stats.marker_percent,
                    outcome.stats.non_black_percent, outcome.stats.mean_luma,
                    outcome.stats.min_luma, outcome.stats.max_luma);
        report += std::string(i == 0 ? "" : ",") + "{\"method\":\"" + outcome.method +
                  "\",\"ok\":" + (outcome.ok ? "true" : "false") + ",\"verdict\":\"" +
                  (outcome.ok ? verdict_of(outcome.stats) : "NO_PIXELS") + "\"," + numbers +
                  ",\"image\":\"" + json_escape(outcome.image) + "\",\"error\":\"" +
                  json_escape(outcome.error) + "\"}";
    }
    report += "]}\n";

    fputs(report.c_str(), stdout);
    if (json_path != NULL) {
        FILE *handle = NULL;
        if (fopen_s(&handle, json_path, "wb") == 0 && handle != NULL) {
            fputs(report.c_str(), handle);
            fclose(handle);
        }
    }

    if (SUCCEEDED(apartment)) {
        RoUninitialize();
    }
    for (size_t i = 0; i < results.size(); ++i) {
        if (!results[i].ok) {
            return 1;
        }
    }
    return 0;
}
