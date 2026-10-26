#pragma once
#include <windows.h>
#include <aclapi.h>

// The map contains enforcement metadata only. Desktop processes, AppContainers
// and LPACs can read it and verify its owner; only SYSTEM/administrators can
// modify the policy or its ACL. Generic user read alone excludes AppContainers.
#define DLP_CAPTURE_READER_DACL L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x20004;;;AU)(A;;0x20004;;;S-1-15-2-1)(A;;0x20004;;;S-1-15-2-2)"
static constexpr wchar_t DlpCaptureMapSecurity[] = L"O:SYG:SY" DLP_CAPTURE_READER_DACL;

// CreateFileMapping ignores its supplied security descriptor when reusing an
// existing object. A publisher restart must update that object's DACL as well.
// The production caller verifies SYSTEM ownership before calling this helper.
inline DWORD DlpApplyCaptureReaderDacl(HANDLE map, PSECURITY_DESCRIPTOR security) {
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(security, &present, &dacl, &defaulted)) return GetLastError();
    if (!present || !dacl) return ERROR_INVALID_SECURITY_DESCR;
    return SetSecurityInfo(map, SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, dacl, nullptr);
}
