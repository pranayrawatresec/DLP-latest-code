#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/read_policy.h"

/* Pinned layout: the Rust agent mirrors this struct (kguard ReadPolicyMessage). */
typedef char layout_is_16_bytes[sizeof(DLP_READ_POLICY) == 16 ? 1 : -1];

static ULONG checks;
static void check(int ok, const char *message)
{
    ++checks;
    if (!ok) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
static DLP_READ_POLICY policy(ULONG mode, ULONG failBlock)
{
    DLP_READ_POLICY p;
    p.Version = DLP_READ_POLICY_VERSION;
    p.Protocol = DLP_READ_POLICY_PROTOCOL;
    p.Mode = mode;
    p.FailBlock = failBlock;
    return p;
}

int main(void)
{
    DLP_READ_POLICY p;
    ULONG mode;

    for (mode = 0; mode <= 2; ++mode) {
        p = policy(mode, 0); check(DlpReadPolicyValid(&p), "off/enforce/monitor accepted");
        p = policy(mode, 1); check(DlpReadPolicyValid(&p), "fail-block accepted");
    }
    p = policy(3, 0); check(!DlpReadPolicyValid(&p), "unknown mode rejected");
    p = policy(1, 2); check(!DlpReadPolicyValid(&p), "non-boolean fail-block rejected");
    p = policy(1, 0); p.Protocol = 2; check(!DlpReadPolicyValid(&p), "future protocol rejected");
    p = policy(1, 0); p.Version = 1; check(!DlpReadPolicyValid(&p), "DLP_CONFIG version is not a read policy");
    check(!DlpReadPolicyValid(NULL), "NULL rejected");
    /* Distinct from every other magic on \DlpFltPort. */
    check(DLP_READ_POLICY_VERSION != 0x58706C44u && DLP_READ_POLICY_VERSION != 0x52706C44u &&
          DLP_READ_POLICY_VERSION != 0x53706C44u && DLP_READ_POLICY_VERSION != 0x796E6544u &&
          DLP_READ_POLICY_VERSION != 0x42706c44u && DLP_READ_POLICY_VERSION != 0x43706143u &&
          DLP_READ_POLICY_VERSION != 0x49706c44u && DLP_READ_POLICY_VERSION != 0x4d706c44u &&
          DLP_READ_POLICY_VERSION != 0x52766d44u && DLP_READ_POLICY_VERSION != 1u,
          "magic does not collide");
    printf("read-policy tests passed (%lu checks)\n", checks);
    return 0;
}
