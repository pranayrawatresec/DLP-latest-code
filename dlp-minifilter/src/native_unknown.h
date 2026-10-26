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
#endif
