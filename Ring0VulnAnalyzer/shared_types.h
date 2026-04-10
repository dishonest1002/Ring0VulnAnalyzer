#pragma once

/*
 * shared_types.h
 * Common data structures shared between the kernel driver and user-mode client.
 * Must not include any platform-specific headers.
 */

#define MAX_VULN_RESULTS 64

 // CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_RUN_SCAN 0x00222000UL

typedef enum _VULN_TYPE {
    VulnNone = 0,
    VulnWritableSection = 1,
    VulnImportHijack = 2,
    VulnSuspiciousBase = 3,
    VulnHiddenModule = 4
} VULN_TYPE;
typedef struct _VULN_ENTRY {
    wchar_t   ModuleName[128];
    void* ModuleBase;
    size_t    ModuleSize;
    VULN_TYPE Type;
    wchar_t   Details[256];
} VULN_ENTRY;
typedef struct _VULN_SCAN_RESULT {
    unsigned int Count;
    VULN_ENTRY   Entries[MAX_VULN_RESULTS];
} VULN_SCAN_RESULT;