#pragma once
#include <windows.h>
#include <stdint.h>

// Per-process contract only. Early bits describe fixed exported API guards,
// not every import initializer, graphics implementation, or future module.
// This report must never authorize sensitive reads.
static const GUID DLP_CAPTURE_STARTUP_GUID =
    {0x7394e55a,0xb8ee,0x489b,{0x98,0xcd,0x4a,0x6c,0xb2,0x49,0x17,0x5f}};
constexpr DWORD DLP_CAPTURE_STARTUP_VERSION = 2;
constexpr DWORD DLP_CAPTURE_STARTUP_FAILURE_EXIT = 86;
constexpr DWORD DLP_CAPTURE_STARTUP_SHARED_POLICY = 3;
constexpr DWORD DLP_CAPTURE_STARTUP_TIMEOUT_MS = 10000;
struct CaptureStartupRequest {
    uint32_t size, version, required_paths, policy_source;
    uint64_t report_mapping, ready_event, release_event, nonce, policy_revision;
};
struct CaptureStartupReport {
    uint32_t size, version, entry_guards, initialization_error;
    uint32_t entry_reached, application_entry_released;
    uint32_t pre_entry_guarded, module_admission_closed, domain_ready;
    uint32_t pid, session, required_paths, policy_sequence, policy_mode;
    uint32_t authenticated_policy, providers_pinned;
    uint32_t evidence_flavor, reserved;
    uint32_t observer_ready, session_restricted;
    uint64_t creation_time, policy_heartbeat, observed_at_ms, nonce, policy_revision;
};
static_assert(sizeof(CaptureStartupRequest)==56,"startup request layout");
static_assert(sizeof(CaptureStartupReport)==120,"startup report layout");

// Called by this diagnostic DLL's DllMain. Heavy initialization runs from the
// executable-entry detour only, after loader initialization has finished.
BOOL CaptureStartupAttach(DWORD reason);
