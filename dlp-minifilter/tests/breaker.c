#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#define DLP_BREAKER_THRESHOLD 8
#define DLP_BREAKER_RETRY_100NS (2ULL * 1000 * 10000)
#include "../src/breaker.h"
#include "../src/native_unknown.h"
#include "../src/inspection_cache.h"

static volatile LONG failures;
static volatile LONG64 retryAt;
static HANDLE start;
static volatile LONG winners;
static ULONGLONG probeTime;

static void check(int ok, const char *message)
{
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}

static DWORD WINAPI probe(LPVOID unused)
{
    (void)unused;
    WaitForSingleObject(start, INFINITE);
    if (DlpBreakerShouldSend(&failures, &retryAt, probeTime)) {
        InterlockedIncrement(&winners);
    }
    return 0;
}

int main(void)
{
    DLP_INSPECTION_CACHE inspected = {0}, ads = {0};
    inspected.Valid = 1; inspected.Version = 4; inspected.Epoch = 7;
    check(DlpInspectionMatches(&inspected, 4, 7), "unchanged inspection metadata reusable");
    check(!DlpInspectionMatches(&inspected, 5, 7), "writes/replacements invalidate inspection");
    check(!DlpInspectionMatches(&inspected, 4, 8), "policy/bundle epochs invalidate inspection");
    check(!DlpInspectionMatches(&ads, 4, 7), "main-stream inspection cannot authorize ADS");
    inspected.StableUnknown = 1; inspected.NativeKind = 2; inspected.DecisionGeneration = 9;
    check(DlpInspectionLeaseMatches(&inspected, 4, 7, 2, 9, 0), "unchanged native UNKNOWN uses current failure policy");
    check(!DlpInspectionLeaseMatches(&inspected, 4, 7, 2, 10, 0), "new ML publication invalidates native UNKNOWN");
    check(!DlpInspectionLeaseMatches(&inspected, 4, 7, 2, 9, 1), "in-progress publication cannot reuse UNKNOWN");
    check(!DlpInspectionLeaseMatches(&inspected, 4, 8, 2, 9, 0), "new policy or bundle invalidates native UNKNOWN");
    check(!DlpInspectionLeaseMatches(&inspected, 5, 7, 2, 9, 0), "edited stream cannot reuse native UNKNOWN");
    check(!DlpInspectionLeaseMatches(&inspected, 4, 7, 0, 9, 0), "a non-native alias cannot inherit a binary lease");
    check(!DlpInspectionLeaseMatches(&inspected, 4, 7, 1, 9, 0), "changed native extension requires reclassification");
    check(!DlpInspectionLeaseMatches(&ads, 4, 7, 2, 9, 0), "main-stream native lease cannot cover sensitive ADS");
    inspected.StableUnknown = 0;
    check(!DlpInspectionLeaseMatches(&inspected, 4, 7, 2, 9, 0), "timeout and ordinary UNKNOWN never become a lease");
    inspected.Valid = 0;
    check(!DlpInspectionMatches(&inspected, 4, 7), "explicit invalidation forces inspection");
    ULONG i, cycle;
    ULONGLONG now = 100000000;
    HANDLE threads[32];
    UCHAR binary[128] = {0};
    check(!DlpHasPeHeader(NULL, 100), "missing bytes are not a PE hint");
    binary[0] = 'M'; binary[1] = 'Z';
    check(!DlpHasPeHeader(binary, 2), "short MZ is insufficient");
    check(!DlpHasPeHeader(binary, sizeof(binary)), "MZ alone is insufficient");
    binary[60] = 64; binary[64] = 'P'; binary[65] = 'E';
    check(DlpHasPeHeader(binary, sizeof(binary)), "bounded PE header recognized");
    binary[60] = 125;
    check(!DlpHasPeHeader(binary, sizeof(binary)), "PE offset cannot read beyond bytes");
    binary[60] = 255; binary[61] = 255; binary[62] = 255; binary[63] = 255;
    check(!DlpHasPeHeader(binary, sizeof(binary)), "PE offset cannot wrap bounds");
    binary[0] = '%'; binary[1] = 'P';
    check(!DlpHasPeHeader(binary, sizeof(binary)), "PDF renamed as DLL does not qualify");
    DlpBreakerReset(&failures, &retryAt);
    check(DlpBreakerShouldSend(&failures, &retryAt, now), "healthy scanner accepts requests");
    for (i = 1; i <= DLP_BREAKER_THRESHOLD; ++i) {
        DlpBreakerTimeout(&failures, &retryAt, now);
        if (i < DLP_BREAKER_THRESHOLD) {
            check(DlpBreakerShouldSend(&failures, &retryAt, now), "failures below threshold do not latch");
        }
    }
    check(!DlpBreakerShouldSend(&failures, &retryAt, now), "timeout burst enters cooldown");
    check(!DlpBreakerShouldSend(&failures, &retryAt, now + DLP_BREAKER_RETRY_100NS - 1), "no early probe");
    now += DLP_BREAKER_RETRY_100NS;
    check(DlpBreakerShouldSend(&failures, &retryAt, now), "scanner retries without reconnect");
    check(!DlpBreakerShouldSend(&failures, &retryAt, now), "same-time requests cannot flood probe");
    DlpBreakerTimeout(&failures, &retryAt, now);
    check(!DlpBreakerShouldSend(&failures, &retryAt, now + 1), "failed probe remains throttled");
    now += DLP_BREAKER_RETRY_100NS;
    check(DlpBreakerShouldSend(&failures, &retryAt, now), "failed probe does not permanently latch");
    DlpBreakerReset(&failures, &retryAt);
    check(DlpBreakerShouldSend(&failures, &retryAt, now), "successful reply immediately restores normal requests");

    start = CreateEventW(NULL, TRUE, FALSE, NULL);
    check(start != NULL, "concurrent probe event created");
    for (cycle = 0; cycle < 100; ++cycle) {
        DlpBreakerReset(&failures, &retryAt);
        for (i = 0; i < DLP_BREAKER_THRESHOLD; ++i) {
            DlpBreakerTimeout(&failures, &retryAt, now);
        }
        probeTime = now + DLP_BREAKER_RETRY_100NS;
        winners = 0;
        ResetEvent(start);
        for (i = 0; i < 32; ++i) {
            threads[i] = CreateThread(NULL, 0, probe, NULL, 0, NULL);
            check(threads[i] != NULL, "concurrent probe thread created");
        }
        SetEvent(start);
        check(WaitForMultipleObjects(32, threads, TRUE, 10000) == WAIT_OBJECT_0, "concurrent probes finish");
        for (i = 0; i < 32; ++i) CloseHandle(threads[i]);
        check(winners == 1, "exactly one recovery probe is admitted under contention");
        now = probeTime;
    }
    CloseHandle(start);
    DlpBreakerReset(&failures, &retryAt);
    check(failures == 0 && retryAt == 0, "reconnect resets both failure count and cooldown");
    puts("PASS: breaker recovery, throttling, and 100 rounds of 32 concurrent callers");
    return 0;
}
