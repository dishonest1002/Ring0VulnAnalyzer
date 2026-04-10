#include "vuln_scanner.h"

static BOOLEAN IsKernelAddress(PVOID Ptr)
{
	return (ULONG_PTR)Ptr >= (ULONG_PTR)MmSystemRangeStart;
}

static BOOLEAN IsValidPeBase(PVOID Base, SIZE_T Size)
{
	if (!Base || !IsKernelAddress(Base))     return FALSE;
	if (Size < 0x1000 || Size > 0x40000000) return FALSE;
	return TRUE;
}

static BOOLEAN IsValidLdrEntry(PKLDR_DATA_TABLE_ENTRY Ldr)
{
	if (!Ldr || !IsKernelAddress(Ldr))                   return FALSE;
	if (!Ldr->DllBase || !IsKernelAddress(Ldr->DllBase)) return FALSE;
	if (Ldr->SizeOfImage < 0x1000)                       return FALSE;
	if (Ldr->SizeOfImage > 0x40000000)                   return FALSE;
	if (Ldr->BaseDllName.Length == 0)                    return FALSE;
	if (!Ldr->BaseDllName.Buffer)                        return FALSE;
	if (!IsKernelAddress(Ldr->BaseDllName.Buffer))       return FALSE;
	return TRUE;
}

static BOOLEAN SafeRead(PVOID Dest, PVOID Src, SIZE_T Size)
{
	MM_COPY_ADDRESS Addr = {};
	Addr.VirtualAddress = Src;
	SIZE_T Copied = 0;
	return NT_SUCCESS(
		MmCopyMemory(Dest, Addr, Size, MM_COPY_MEMORY_VIRTUAL, &Copied))
		&& (Copied == Size);
}

static ULONG_PTR g_NtBase = 0;
static ULONG_PTR g_NtEnd = 0;

/*
 * Caches ntoskrnl base+size for the IsAddressInAnyModule fast path.
 * ntoskrnl is always first in PsLoadedModuleList; name check covers
 * both ntoskrnl.exe and ntkrnlmp.exe (multi-processor variant).
 */
static VOID CacheNtoskrnlRange()
{
	if (g_NtBase) return;

	LIST_ENTRY* Head = &PsLoadedModuleList;
	LIST_ENTRY* Entry = Head->Flink;

	while (Entry != Head) {
		PKLDR_DATA_TABLE_ENTRY Ldr =
			CONTAINING_RECORD(Entry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

		if (IsValidLdrEntry(Ldr)) {
			PCWSTR Name = Ldr->BaseDllName.Buffer;
			USHORT Len = Ldr->BaseDllName.Length / sizeof(WCHAR);

			if (Len >= 8 &&
				(Name[0] == L'n' || Name[0] == L'N') &&
				(Name[1] == L't' || Name[1] == L'T') &&
				((Name[2] == L'o' || Name[2] == L'O') ||
					(Name[2] == L'k' || Name[2] == L'K')))
			{
				g_NtBase = (ULONG_PTR)Ldr->DllBase;
				g_NtEnd = g_NtBase + (ULONG_PTR)Ldr->SizeOfImage;
				return;
			}
		}
		Entry = Entry->Flink;
	}
}

static BOOLEAN IsAddressInAnyModule(PVOID Addr)
{
	if (!IsKernelAddress(Addr)) return FALSE;

	ULONG_PTR Ptr = (ULONG_PTR)Addr;

	if (g_NtBase && Ptr >= g_NtBase && Ptr < g_NtEnd) return TRUE;

	LIST_ENTRY* Head = &PsLoadedModuleList;
	LIST_ENTRY* Entry = Head->Flink;

	while (Entry != Head) {
		PKLDR_DATA_TABLE_ENTRY Ldr =
			CONTAINING_RECORD(Entry, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

		if (IsValidLdrEntry(Ldr)) {
			ULONG_PTR Base = (ULONG_PTR)Ldr->DllBase;
			if (Ptr >= Base && Ptr < Base + (ULONG_PTR)Ldr->SizeOfImage)
				return TRUE;
		}
		Entry = Entry->Flink;
	}
	return FALSE;
}

static VOID AddEntry(
	VULN_SCAN_RESULT* Result,
	PKLDR_DATA_TABLE_ENTRY Ldr,
	VULN_TYPE              Type,
	PCWSTR                 Details)
{
	if (Result->Count >= MAX_VULN_RESULTS) return;

	VULN_ENTRY* E = &Result->Entries[Result->Count];
	RtlZeroMemory(E, sizeof(*E));

	__try {
		if (Ldr->BaseDllName.Buffer && Ldr->BaseDllName.Length > 0)
			RtlStringCbCopyNW(E->ModuleName, sizeof(E->ModuleName),
				Ldr->BaseDllName.Buffer, Ldr->BaseDllName.Length);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		RtlStringCbCopyW(E->ModuleName, sizeof(E->ModuleName), L"<unknown>");
	}

	E->ModuleBase = Ldr->DllBase;
	E->ModuleSize = Ldr->SizeOfImage;
	E->Type = Type;
	RtlStringCbCopyW(E->Details, sizeof(E->Details), Details);
	Result->Count++;
}

static VOID CheckDkom(VULN_SCAN_RESULT* Result, PKLDR_DATA_TABLE_ENTRY Ldr)
{
	__try {
		PLIST_ENTRY Flink = Ldr->InLoadOrderLinks.Flink;
		PLIST_ENTRY Blink = Ldr->InLoadOrderLinks.Blink;

		if (!IsKernelAddress(Flink) || !IsKernelAddress(Blink)) {
			AddEntry(Result, Ldr, VulnHiddenModule,
				L"Flink/Blink outside kernel space — DKOM suspected");
			return;
		}

		if (Flink->Blink != &Ldr->InLoadOrderLinks ||
			Blink->Flink != &Ldr->InLoadOrderLinks)
			AddEntry(Result, Ldr, VulnHiddenModule,
				L"Cross-link broken — DKOM unlink detected");
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		AddEntry(Result, Ldr, VulnHiddenModule,
			L"Exception on LIST_ENTRY access — possible DKOM corruption");
	}
}

static VOID CheckSections(VULN_SCAN_RESULT* Result, PKLDR_DATA_TABLE_ENTRY Ldr)
{
	if (!IsValidPeBase(Ldr->DllBase, Ldr->SizeOfImage)) return;

	IMAGE_DOS_HEADER Dos = {};
	if (!SafeRead(&Dos, Ldr->DllBase, sizeof(Dos))) return;
	if (Dos.e_magic != IMAGE_DOS_SIGNATURE) return;

	ULONG NtOff = (ULONG)Dos.e_lfanew;
	if (NtOff < sizeof(IMAGE_DOS_HEADER) ||
		NtOff > Ldr->SizeOfImage - sizeof(IMAGE_NT_HEADERS64)) return;

	IMAGE_NT_HEADERS64 Nt = {};
	if (!SafeRead(&Nt, (PUCHAR)Ldr->DllBase + NtOff, sizeof(Nt))) return;
	if (Nt.Signature != IMAGE_NT_SIGNATURE) return;

	USHORT NumSec = Nt.FileHeader.NumberOfSections;
	if (NumSec == 0 || NumSec > 96) return;

	ULONG SecTableOff = NtOff
		+ FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader)
		+ Nt.FileHeader.SizeOfOptionalHeader;
	if (SecTableOff > Ldr->SizeOfImage) return;
	if ((ULONG)NumSec * sizeof(IMAGE_SECTION_HEADER) >
		Ldr->SizeOfImage - SecTableOff) return;

	for (USHORT i = 0; i < NumSec; i++) {
		IMAGE_SECTION_HEADER Sec = {};
		if (!SafeRead(&Sec,
			(PUCHAR)Ldr->DllBase + SecTableOff + i * sizeof(Sec),
			sizeof(Sec))) break;

		ULONG Ch = Sec.Characteristics;
		if ((Ch & IMAGE_SCN_MEM_WRITE) && (Ch & IMAGE_SCN_MEM_EXECUTE)) {
			WCHAR Buf[256];
			RtlStringCbPrintfW(Buf, sizeof(Buf),
				L"Section '%.8S' is WRITE+EXEC (Characteristics=0x%08X)",
				Sec.Name, Ch);
			AddEntry(Result, Ldr, VulnWritableSection, Buf);
		}
	}
}

static VOID CheckIat(VULN_SCAN_RESULT* Result, PKLDR_DATA_TABLE_ENTRY Ldr)
{
	if (!IsValidPeBase(Ldr->DllBase, Ldr->SizeOfImage)) return;

	IMAGE_DOS_HEADER Dos = {};
	if (!SafeRead(&Dos, Ldr->DllBase, sizeof(Dos))) return;
	if (Dos.e_magic != IMAGE_DOS_SIGNATURE) return;

	ULONG NtOff = (ULONG)Dos.e_lfanew;
	if (NtOff < sizeof(IMAGE_DOS_HEADER) ||
		NtOff > Ldr->SizeOfImage - sizeof(IMAGE_NT_HEADERS64)) return;

	IMAGE_NT_HEADERS64 Nt = {};
	if (!SafeRead(&Nt, (PUCHAR)Ldr->DllBase + NtOff, sizeof(Nt))) return;
	if (Nt.Signature != IMAGE_NT_SIGNATURE) return;

	IMAGE_DATA_DIRECTORY ImpDir =
		Nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (!ImpDir.VirtualAddress || !ImpDir.Size) return;
	if (ImpDir.VirtualAddress > Ldr->SizeOfImage - ImpDir.Size) return;

	ULONG DescCount = ImpDir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
	if (DescCount == 0 || DescCount > 512) return;

	PVOID DescBase = (PUCHAR)Ldr->DllBase + ImpDir.VirtualAddress;

	for (ULONG d = 0; d < DescCount; d++) {
		IMAGE_IMPORT_DESCRIPTOR Desc = {};
		if (!SafeRead(&Desc,
			(PUCHAR)DescBase + d * sizeof(Desc), sizeof(Desc))) break;
		if (!Desc.Name) break;
		if (!Desc.FirstThunk || Desc.FirstThunk >= Ldr->SizeOfImage) continue;

		PVOID ThunkBase = (PUCHAR)Ldr->DllBase + Desc.FirstThunk;

		for (ULONG t = 0; t < 1024; t++) {
			IMAGE_THUNK_DATA64 Thunk = {};
			if (!SafeRead(&Thunk,
				(PUCHAR)ThunkBase + t * sizeof(Thunk), sizeof(Thunk))) break;
			if (!Thunk.u1.Function) break;

			PVOID Fn = (PVOID)Thunk.u1.Function;
			if (!IsAddressInAnyModule(Fn)) {
				WCHAR Buf[256];
				if (!IsKernelAddress(Fn))
					RtlStringCbPrintfW(Buf, sizeof(Buf),
						L"IAT thunk[%lu]=0x%p — user-mode address", t, Fn);
				else
					RtlStringCbPrintfW(Buf, sizeof(Buf),
						L"IAT thunk[%lu]=0x%p — kernel pool hook (outside all modules)",
						t, Fn);
				AddEntry(Result, Ldr, VulnImportHijack, Buf);
				break;
			}
		}
	}
}

VOID ScanModules(VULN_SCAN_RESULT* Result)
{
	RtlZeroMemory(Result, sizeof(*Result));

	KeEnterCriticalRegion();
	ExAcquireResourceSharedLite(&PsLoadedModuleResource, TRUE);

	CacheNtoskrnlRange();

	__try {
		LIST_ENTRY* Head = &PsLoadedModuleList;
		LIST_ENTRY* Entry = Head->Flink;

		while (Entry != Head && Result->Count < MAX_VULN_RESULTS) {
			PKLDR_DATA_TABLE_ENTRY Ldr =
				CONTAINING_RECORD(Entry, KLDR_DATA_TABLE_ENTRY,
					InLoadOrderLinks);

			LIST_ENTRY* Next = Entry->Flink;

			if (IsValidLdrEntry(Ldr)) {
				CheckDkom(Result, Ldr);
				CheckSections(Result, Ldr);
				CheckIat(Result, Ldr);
			}

			Entry = Next;
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {}

	ExReleaseResourceLite(&PsLoadedModuleResource);
	KeLeaveCriticalRegion();
}
