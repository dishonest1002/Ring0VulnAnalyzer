#pragma once

#include <ntddk.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include "shared_types.h"

#undef  IOCTL_RUN_SCAN
#define IOCTL_RUN_SCAN \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Undocumented kernel loader entry — reverse-engineered from ntoskrnl (x64, Win10/11)
typedef struct _KLDR_DATA_TABLE_ENTRY {
    LIST_ENTRY     InLoadOrderLinks;
    PVOID          ExceptionTable;
    ULONG          ExceptionTableSize;
    PVOID          GpValue;
    PVOID          NonPagedDebugInfo;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG          Flags;
    USHORT         LoadCount;
    USHORT         Reserved;
    PVOID          SectionPointer;
    ULONG          CheckSum;
    PVOID          LoadedImports;
    PVOID          PatchInformation;
} KLDR_DATA_TABLE_ENTRY, * PKLDR_DATA_TABLE_ENTRY;

/*
 * PsLoadedModuleList must be LIST_ENTRY (not LIST_ENTRY*).
 * Declaring it as a pointer makes the compiler read LIST_ENTRY.Flink
 * as the pointer value — silently skipping ntoskrnl during list walks.
 * Always use &PsLoadedModuleList as the list head.
 */
extern "C" {
    NTKERNELAPI LIST_ENTRY  PsLoadedModuleList;
    NTKERNELAPI ERESOURCE   PsLoadedModuleResource;
}

VOID ScanModules(VULN_SCAN_RESULT* Result);