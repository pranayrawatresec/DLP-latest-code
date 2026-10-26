#pragma once
#include <windows.h>
#include <stdint.h>
#define DLP_CAPTURE_MAGIC 0x43504C44u
#define DLP_CAPTURE_VERSION 2u
#define DLP_CAPTURE_MAX_SESSIONS 64u
#ifdef DLP_CAPTURE_SHARED_FIXTURE
#ifdef _WIN64
#define DLP_CAPTURE_MAPPING L"Global\\DLPAgent.CapturePolicy.SharedFixture.x64.v2"
#else
#define DLP_CAPTURE_MAPPING L"Global\\DLPAgent.CapturePolicy.SharedFixture.x86.v2"
#endif
#else
#define DLP_CAPTURE_MAPPING L"Global\\DLPAgent.CapturePolicy.v2"
#endif
// Fixed, pointer-free layout shared by x86/x64. The publisher writes using a
// seqlock; consumers copy a stable snapshot. No document text or pixels appear.
struct CaptureSnapshot {
    uint32_t magic, version, sequence, mode;
    uint64_t heartbeat, policy_revision;
    uint32_t observer_ready, count;
    uint32_t sessions[DLP_CAPTURE_MAX_SESSIONS];
};
static_assert(sizeof(CaptureSnapshot) == 296, "capture wire layout");
inline bool CaptureBlocked(const CaptureSnapshot& s, DWORD session, ULONGLONG now) {
    if (s.magic != DLP_CAPTURE_MAGIC || s.version != DLP_CAPTURE_VERSION ||
        s.mode > 2 || s.count > DLP_CAPTURE_MAX_SESSIONS || (s.sequence & 1)) return true;
    if (s.mode != 2) return false; // Off/Audit never deny.
    if (!s.policy_revision || !s.observer_ready || !s.heartbeat || now < s.heartbeat || now-s.heartbeat > 5000) return true;
    for (uint32_t i=0; i<s.count; ++i) if (s.sessions[i] == session) return true;
    return false;
}
