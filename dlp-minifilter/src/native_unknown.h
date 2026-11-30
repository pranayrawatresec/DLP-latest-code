/* A format hint, never an authorization or a clean-content verdict. Only a
 * live classifier's UNKNOWN reply may be memoized after this check. */
#ifndef DLP_NATIVE_UNKNOWN_H
#define DLP_NATIVE_UNKNOWN_H
static __forceinline BOOLEAN
DlpHasPeHeader(const UCHAR *Bytes, ULONG Length)
{
    ULONG offset;
    if (Bytes == NULL || Length < 64 || Bytes[0] != 'M' || Bytes[1] != 'Z') {
        return FALSE;
    }
    offset = (ULONG)Bytes[60] | ((ULONG)Bytes[61] << 8) |
             ((ULONG)Bytes[62] << 16) | ((ULONG)Bytes[63] << 24);
    return offset >= 64 && offset <= Length - 4 &&
           Bytes[offset] == 'P' && Bytes[offset + 1] == 'E' &&
           Bytes[offset + 2] == 0 && Bytes[offset + 3] == 0;
}

/* Kinds stored in the stream context's NativeUnknownKind (1..3 = exe/dll/sys by
 * name, set by DlpNativeBinaryKind). Both new kinds memoize ONLY a live agent
 * "no verdict" reply (STATUS_NOT_FOUND) for the exact stream version and policy
 * epoch; neither is ever an allow verdict and neither survives a write, a
 * writable mapping, a rename or an agent reconnect/policy change. */
#define DLP_NATIVE_KIND_OTHER   4   /* PE header verified, name is not exe/dll/sys */
#define DLP_NOVERDICT_OVERSIZE  5   /* > 64 MiB: no whole-file hash, so the agent can never upgrade the answer */

/* Which kind (0 = none) to remember after a NOT_FOUND reply. */
static __forceinline LONG
DlpNativeMemoKind(BOOLEAN HashComplete, BOOLEAN HasPe, LONG NameKind, BOOLEAN ReadReason)
{
    if (ReadReason && !HashComplete) return DLP_NOVERDICT_OVERSIZE;
    if (HasPe && NameKind != 0) return NameKind;
    if (ReadReason && HasPe) return DLP_NATIVE_KIND_OTHER;
    return 0;
}

/* May a stored kind answer WITHOUT reading the file? InspectionReady != 0 means
 * the whole-hash inspection cache owns hashed files, so only the oversize kind
 * (which that cache cannot hold) applies then. */
static __forceinline BOOLEAN
DlpNativeMemoHit(LONG Stored, LONG NameKind, LONG InspectionReady, BOOLEAN ReadReason)
{
    if (Stored == DLP_NOVERDICT_OVERSIZE) return ReadReason;
    if (InspectionReady != 0 || Stored == 0) return FALSE;
    return NameKind != 0 ? Stored == NameKind : Stored == DLP_NATIVE_KIND_OTHER;
}
#endif
