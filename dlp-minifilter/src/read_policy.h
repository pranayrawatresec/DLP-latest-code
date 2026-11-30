#pragma once
/* Live read-deny knobs (user -> kernel), so a console change to the read-deny
 * mode or fail behaviour applies without a reboot. The registry values
 * (ExfilReadBlockEnabled / ExfilReadFailBlock) still seed both at DriverEntry,
 * so protection is right from the first read of a boot before the agent runs;
 * this message only replaces them while the agent is connected.
 * First ULONG is the magic; it must not collide with any other message on
 * \DlpFltPort ("DlpP" bytes). */
#define DLP_READ_POLICY_VERSION  0x50706c44u
#define DLP_READ_POLICY_PROTOCOL 1u

/* Same values as DLP_EXFILREAD_* in dlpflt.h. */
#define DLP_READ_POLICY_MODE_MAX 2u

typedef struct _DLP_READ_POLICY {
    ULONG Version;   /* = DLP_READ_POLICY_VERSION                       */
    ULONG Protocol;  /* = DLP_READ_POLICY_PROTOCOL                      */
    ULONG Mode;      /* 0 off, 1 enforce, 2 monitor (DLP_EXFILREAD_*)    */
    ULONG FailBlock; /* 1 = deny reads whose content cannot be verified */
} DLP_READ_POLICY, *PDLP_READ_POLICY;

static __inline BOOLEAN DlpReadPolicyValid(const DLP_READ_POLICY *Policy)
{
    return Policy != NULL &&
           Policy->Version == DLP_READ_POLICY_VERSION &&
           Policy->Protocol == DLP_READ_POLICY_PROTOCOL &&
           Policy->Mode <= DLP_READ_POLICY_MODE_MAX &&
           Policy->FailBlock <= 1u;
}
