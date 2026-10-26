#pragma once
#include <windows.h>
#include <stdint.h>
#include <atomic>

// Per-process diagnostics only. Neither a zero counter nor this query's return
// value proves all capture paths/processes are contained. The coordinator must
// supply the process/module admission barriers and hold a real domain lease.
constexpr uint32_t DLP_CAPTURE_DRAIN_VERSION = 2;
constexpr uint32_t DLP_CAPTURE_PATH_GDI = 1;
constexpr uint32_t DLP_CAPTURE_PATH_PRINT = 2;
constexpr uint32_t DLP_CAPTURE_PATH_DXGI = 4;
constexpr uint32_t DLP_CAPTURE_PATH_WGC = 8;
constexpr uint32_t DLP_CAPTURE_PATH_ALL = 15;
enum CaptureDrainFailure : uint32_t {
    CaptureDrainOk = 0,
    CaptureDrainNotStarted = 1,
    CaptureDrainInvalidPolicy = 2,
    CaptureDrainNotRestricted = 3,
    CaptureDrainPolicyChanged = 4,
    CaptureDrainUnsupportedPaths = 5,
    CaptureDrainCallsInFlight = 6,
    CaptureDrainCounterFault = 7,
};

// Fixed x86/x64 layout, initialized by the caller with size/version/paths.
// The remaining fields are outputs. The entry point never changes policy,
// waits, installs hooks, loads a DLL, or creates a graphics object.
struct CaptureDrainQuery {
    uint32_t size, version, required_paths, failure;
    uint32_t pid, session, installed_paths, local_calls_drained;
    uint32_t policy_sequence, in_flight, module_admission_closed, domain_ready;
    uint64_t policy_heartbeat, policy_revision, observed_at_ms, entered, finished, rejected;
};
static_assert(sizeof(CaptureDrainQuery) == 96, "capture drain query wire layout");

// Window display affinity: excluding the viewer's own windows from composition,
// which denies every capture implementation rather than the enumerated four.
// The flag is owner-only, so this runs inside the viewer. A set call that is not
// read back is not protection, so the reply reports verification, not intent.
// The scan is only the first pass. A successful reply also means the process is
// now HELD: a thread inside it excludes every top-level window the process
// creates later, as it is shown, and re-applies the flag if the process clears
// it. That is what makes this a standing condition rather than a one-off event,
// so a reply with zero windows is still a valid result -- the process has none
// yet, and every one it opens will be excluded.
constexpr uint32_t DLP_CAPTURE_PROTECT_VERSION = 1;
enum CaptureProtectFailure : uint32_t {
    CaptureProtectOk = 0,
    CaptureProtectInvalidRequest = 1,
    CaptureProtectWrongProcess = 2,
    CaptureProtectNoWindows = 3,   // retired: an empty process is now held, not refused
    CaptureProtectUnverified = 4,
    CaptureProtectNoHold = 5,      // the standing exclusion could not be established
};

// Fixed x86/x64 layout. The caller initializes size/version/pid; the rest are
// outputs. The entry point shows no UI, loads nothing and changes no policy.
// `holding` is 1 only when the standing exclusion is running in this process.
struct CaptureProtectRequest {
    uint32_t size, version, pid, failure;
    uint32_t session, windows_seen, windows_protected, windows_unverified;
    uint32_t win32_error, holding;
};
static_assert(sizeof(CaptureProtectRequest) == 40, "capture protect wire layout");

class CaptureCallTracker {
    std::atomic<uint32_t> active{0};
    std::atomic<uint64_t> entered{0}, finished{0}, rejected{0};
    std::atomic<bool> fault{false};
public:
    // A hard bound prevents wraparound from looking like a drained process.
    static constexpr uint32_t MaxCalls = 4096;
    bool Enter() noexcept {
        uint32_t current = active.load();
        for (;;) {
            if (current >= MaxCalls) { fault.store(true); return false; }
            if (active.compare_exchange_weak(current, current + 1)) break;
        }
        entered.fetch_add(1);
        return true;
    }
    void Leave() noexcept { finished.fetch_add(1); active.fetch_sub(1); }
    void Reject() noexcept { rejected.fetch_add(1); }
    uint32_t InFlight() const noexcept { return active.load(); }
    bool Faulted() const noexcept { return fault.load(); }
    void Counters(CaptureDrainQuery& query) const noexcept {
        query.in_flight = active.load();
        query.entered = entered.load(); query.finished = finished.load();
        query.rejected = rejected.load();
    }
    class Call {
        CaptureCallTracker& tracker;
        bool entered, rejected = false;
    public:
        explicit Call(CaptureCallTracker& owner) noexcept : tracker(owner), entered(owner.Enter()) {}
        Call(const Call&) = delete;
        Call& operator=(const Call&) = delete;
        ~Call() { if (entered) tracker.Leave(); }
        bool Entered() const noexcept { return entered; }
        void Reject() noexcept { if (!rejected) { rejected = true; tracker.Reject(); } }
    };
};

#ifdef DLP_CAPTURE_TEST
struct CaptureTestPause { HANDLE entered, release; };
#endif
