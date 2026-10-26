/* Caller holds the stream's InspectionLock. Cache is metadata only; an unknown
 * result never becomes an allow verdict. Context, version and epoch bind it to
 * the exact stream, including ADS. */
#ifndef DLP_INSPECTION_CACHE_H
#define DLP_INSPECTION_CACHE_H
typedef struct _DLP_INSPECTION_CACHE {
    LONG Valid;
    LONG Version;
    LONG Epoch;
    LONG StableUnknown;
    LONG NativeKind;
    LONG64 DecisionGeneration;
    LONG Pending;
    UCHAR Hash[32];
    UCHAR PrefixHash[32];
    ULONGLONG Size;
} DLP_INSPECTION_CACHE, *PDLP_INSPECTION_CACHE;
static __inline BOOLEAN DlpInspectionMatches(
    const DLP_INSPECTION_CACHE *Cache, LONG Version, LONG Epoch)
{
    return Cache->Valid && Cache->Version == Version && Cache->Epoch == Epoch;
}
static __inline BOOLEAN DlpInspectionLeaseMatches(
    const DLP_INSPECTION_CACHE *Cache, LONG Version, LONG Epoch,
    LONG NativeKind, LONG64 Generation, LONG Busy)
{
    return DlpInspectionMatches(Cache, Version, Epoch) && Cache->StableUnknown &&
        NativeKind != 0 && Cache->NativeKind == NativeKind &&
        Cache->DecisionGeneration == Generation && Busy == 0;
}
#endif
