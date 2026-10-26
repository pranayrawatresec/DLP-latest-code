/* Bounded IPC recovery. Windows integer/interlocked definitions and the two
 * DLP_BREAKER_* constants must be available before including this header.
 * KeQueryInterruptTime supplies the caller's monotonic 100 ns clock. Keeping
 * the clock outside these helpers lets the recovery and concurrency contracts
 * run in user mode without a kernel driver or real sleeps. */
#ifndef DLP_BREAKER_H
#define DLP_BREAKER_H

static __forceinline BOOLEAN
DlpBreakerShouldSend(volatile LONG *Failures, volatile LONG64 *RetryAt,
                     ULONGLONG Now)
{
    LONG64 deadline;
    if (InterlockedCompareExchange(Failures, 0, 0) < DLP_BREAKER_THRESHOLD) {
        return TRUE;
    }
    deadline = InterlockedCompareExchange64(RetryAt, 0, 0);
    if (Now < (ULONGLONG)deadline) {
        return FALSE;
    }
    /* Only one caller claims a probe per cooldown. Other requests retain the
     * configured failure behavior, rather than flooding a stalled scanner. */
    return InterlockedCompareExchange64(RetryAt,
               (LONG64)(Now + DLP_BREAKER_RETRY_100NS), deadline) == deadline;
}

static __forceinline VOID
DlpBreakerTimeout(volatile LONG *Failures, volatile LONG64 *RetryAt,
                  ULONGLONG Now)
{
    if (InterlockedIncrement(Failures) == DLP_BREAKER_THRESHOLD) {
        InterlockedExchange64(RetryAt, (LONG64)(Now + DLP_BREAKER_RETRY_100NS));
    }
    /* A timed-out probe already claimed the next cooldown in ShouldSend. */
}

static __forceinline VOID
DlpBreakerReset(volatile LONG *Failures, volatile LONG64 *RetryAt)
{
    InterlockedExchange64(RetryAt, 0);
    InterlockedExchange(Failures, 0);
}
#endif
