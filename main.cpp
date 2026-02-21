#include <ntifs.h>
#include <ntimage.h>
#include <intrin.h>

#pragma warning(disable: 4201)

#define CFG_MAGIC    0x534F5469

static WCHAR g_SecName[64];
static void BuildSectionName() {
	const WCHAR p[] = { L'\\',L'B',L'a',L's',L'e',L'N',L'a',L'm',L'e',L'd',
		L'O',L'b',L'j',L'e',L'c',L't',L's',L'\\',L'G',L'l',L'o',L'b',L'a',L'l',
		L'\\',L'S',L'O',L'T',L'I',L'n',L'j',L'e',L'c',L't',L'C',L'o',L'n',L'f',
		L'i',L'g', 0 };
	for (int i = 0; p[i]; i++) g_SecName[i] = p[i];
}

#define POOL_TAG  (ULONG)(__rdtsc() & 0x7F7F7F7F | 0x20202020)

#define ST_DRIVER_INIT       10
#define ST_SECTION_MAPPED    12
#define ST_MAGIC_OK          13
#define ST_WAITING_READY     14
#define ST_READY_RECEIVED    15
#define ST_PID_RECEIVED      16
#define ST_PROCESS_FOUND     17
#define ST_PROCESS_READY     18
#define ST_FILE_READ_OK      19
#define ST_MAPPING           20
#define ST_MAP_SECTIONS      21
#define ST_MAP_RELOCS        22
#define ST_MAP_IMPORTS       23
#define ST_MAP_SHELLCODE     24
#define ST_INJECT_OK         25
#define ST_OVERLAY_WAIT      26
#define ST_OVERLAY_RESULT    27
#define ST_IAT_HOOKED        28
#define ST_APC_NO_APIS       0xE0
#define ST_APC_NO_THREAD     0xE1
#define ST_APC_QUEUE_FAIL    0xE2
#define ST_APC_ALLOC_FAIL    0xE3
#define ST_APC_SC_ALLOC_FAIL 0xE4
#define ST_NO_ENTRY          0xE5
#define ST_INJECT_FAIL       0xF0
#define ST_SECTION_FAIL      0xF1
#define ST_MAGIC_FAIL        0xF2
#define ST_PROCESS_FAIL      0xF3
#define ST_PROCESS_TIMEOUT   0xF4
#define ST_FILE_FAIL         0xF5
#define ST_ALLOC_FAIL        0xF6
#define ST_PE_INVALID        0xF7
#define ST_IMPORT_FAIL       0xF8

typedef struct _INJECT_CFG {
	volatile ULONG  Magic;
	volatile ULONG  Pid;
	volatile ULONG  Ready;
	volatile ULONG  Status;
	volatile ULONG  ErrorCode;
	WCHAR           Path[260];
} INJECT_CFG;

extern "C" {
	NTKERNELAPI PVOID PsGetProcessPeb(PEPROCESS Process);

	NTSYSAPI NTSTATUS NTAPI ZwProtectVirtualMemory(
		HANDLE ProcessHandle, PVOID* BaseAddress, PSIZE_T RegionSize,
		ULONG NewProtect, PULONG OldProtect);
}

#define PRESENT_PTR_OFFSET  0x1621D8

static PVOID g_NtosBase = nullptr;

static PVOID GetNtoskrnlBase()
{
	if (g_NtosBase) return g_NtosBase;

	UNICODE_STRING fnName;
	RtlInitUnicodeString(&fnName, L"MmGetVirtualForPhysical");
	PVOID fnAddr = MmGetSystemRoutineAddress(&fnName);
	if (!fnAddr) return nullptr;

	UCHAR* p = reinterpret_cast<UCHAR*>(reinterpret_cast<ULONG_PTR>(fnAddr) & ~0xFFFULL);
	for (int i = 0; i < 0x2000; i++, p -= 0x1000) {
		__try {
			if (p[0] == 'M' && p[1] == 'Z') { g_NtosBase = p; return g_NtosBase; }
		} __except (EXCEPTION_EXECUTE_HANDLER) { break; }
	}
	return nullptr;
}

static ULONG_PTR g_PteBase = 0;

static ULONG_PTR FindPteBase()
{
	if (g_PteBase) return g_PteBase;

	PVOID ntBase = GetNtoskrnlBase();
	if (!ntBase) return 0;

	auto dos = static_cast<PIMAGE_DOS_HEADER>(ntBase);
	auto ntHdr = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<UCHAR*>(ntBase) + dos->e_lfanew);
	auto sec = IMAGE_FIRST_SECTION(ntHdr);
	UCHAR* textStart = nullptr;
	SIZE_T textSize = 0;
	for (USHORT i = 0; i < ntHdr->FileHeader.NumberOfSections; i++) {
		if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
			textStart = reinterpret_cast<UCHAR*>(ntBase) + sec[i].VirtualAddress;
			textSize = sec[i].Misc.VirtualSize;
			break;
		}
	}
	if (!textStart || textSize < 32) return 0;

	UCHAR pattern[] = { 0x48, 0xC1, 0xE9, 0x09, 0x48, 0xB8 };
	for (SIZE_T i = 0; i + sizeof(pattern) + 8 < textSize; i++) {
		if (RtlCompareMemory(textStart + i, pattern, sizeof(pattern)) == sizeof(pattern)) {
			g_PteBase = *reinterpret_cast<ULONG_PTR*>(textStart + i + sizeof(pattern));
			return g_PteBase;
		}
	}
	return 0;
}

static void ClearNxForPages(ULONG_PTR pteBase, PVOID baseAddr, SIZE_T size)
{
	ULONG_PTR vaStart = reinterpret_cast<ULONG_PTR>(baseAddr) & ~0xFFFULL;
	ULONG_PTR vaEnd = (reinterpret_cast<ULONG_PTR>(baseAddr) + size + 0xFFF) & ~0xFFFULL;

	for (ULONG_PTR va = vaStart; va < vaEnd; va += 0x1000) {
		ULONG_PTR pteAddr = pteBase + ((va >> 12) << 3);
		__try {
			volatile ULONG64* pte = reinterpret_cast<volatile ULONG64*>(pteAddr);
			if (*pte & 1) // Valid bit
				*pte &= ~(1ULL << 63); // Clear NX (bit 63)
		} __except (EXCEPTION_EXECUTE_HANDLER) {}
	}
}

typedef struct _PLDR2 {
	ULONG Length;
	BOOLEAN Initialized;
	PVOID SsHandle;
	LIST_ENTRY InLoadOrderModuleList;
	LIST_ENTRY InMemoryOrderModuleList;
	LIST_ENTRY InInitializationOrderModuleList;
} PLDR2;

typedef struct _LDRENTRY2 {
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
} LDRENTRY2;

typedef struct _MYPEB {
	UCHAR InheritedAddressSpace;
	UCHAR ReadImageFileExecOptions;
	UCHAR BeingDebugged;
	UCHAR BitField;
	PVOID Mutant;
	PVOID ImageBaseAddress;
	PLDR2* Ldr;
} MYPEB;

static void Wait(LONG ms)
{
	LARGE_INTEGER t;
	t.QuadPart = -10000LL * ms;
	KeDelayExecutionThread(KernelMode, FALSE, &t);
}

static BOOLEAN IsReady(PEPROCESS proc)
{
	KAPC_STATE apc;
	KeStackAttachProcess(proc, &apc);

	BOOLEAN ok = FALSE;
	__try {
		auto peb = reinterpret_cast<MYPEB*>(PsGetProcessPeb(proc));
		if (peb && peb->Ldr) {
			auto head = &peb->Ldr->InLoadOrderModuleList;
			for (auto e = head->Flink; e != head; e = e->Flink) {
				auto ldr = CONTAINING_RECORD(e, LDRENTRY2, InLoadOrderLinks);
				if (ldr->BaseDllName.Buffer &&
					_wcsicmp(ldr->BaseDllName.Buffer, L"kernel32.dll") == 0) {
					ok = TRUE;
					break;
				}
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) { ok = FALSE; }

	KeUnstackDetachProcess(&apc);
	return ok;
}

static NTSTATUS ReadFileToKernel(const WCHAR* dosPath, PVOID* outBuf, PSIZE_T outSize)
{
	WCHAR ntPath[280];
	ntPath[0] = L'\\'; ntPath[1] = L'?'; ntPath[2] = L'?'; ntPath[3] = L'\\'; ntPath[4] = 0;
	SIZE_T pathLen = 0;
	while (dosPath[pathLen]) pathLen++;
	RtlCopyMemory(ntPath + 4, dosPath, (pathLen + 1) * sizeof(WCHAR));

	UNICODE_STRING uPath;
	RtlInitUnicodeString(&uPath, ntPath);

	OBJECT_ATTRIBUTES oa;
	InitializeObjectAttributes(&oa, &uPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);

	IO_STATUS_BLOCK iosb;
	HANDLE hFile;
	NTSTATUS st = ZwCreateFile(&hFile, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
		nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
		FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0);
	if (!NT_SUCCESS(st)) return st;

	FILE_STANDARD_INFORMATION fi;
	st = ZwQueryInformationFile(hFile, &iosb, &fi, sizeof(fi), FileStandardInformation);
	if (!NT_SUCCESS(st)) { ZwClose(hFile); return st; }

	SIZE_T size = (SIZE_T)fi.EndOfFile.QuadPart;
	ULONG tag = POOL_TAG;
	PVOID buf = ExAllocatePoolWithTag(NonPagedPool, size, tag);
	if (!buf) { ZwClose(hFile); return STATUS_INSUFFICIENT_RESOURCES; }

	LARGE_INTEGER offset = {};
	st = ZwReadFile(hFile, nullptr, nullptr, nullptr, &iosb, buf, (ULONG)size, &offset, nullptr);
	ZwClose(hFile);

	if (!NT_SUCCESS(st)) { ExFreePoolWithTag(buf, tag); return st; }

	*outBuf = buf;
	*outSize = size;
	return STATUS_SUCCESS;
}

static PVOID FindModule(MYPEB* peb, const char* name)
{
	if (!peb || !peb->Ldr) return nullptr;

	auto head = &peb->Ldr->InLoadOrderModuleList;
	for (auto e = head->Flink; e != head; e = e->Flink) {
		auto ldr = CONTAINING_RECORD(e, LDRENTRY2, InLoadOrderLinks);
		if (!ldr->BaseDllName.Buffer) continue;

		WCHAR* w = ldr->BaseDllName.Buffer;
		const char* a = name;
		BOOLEAN match = TRUE;
		while (*a) {
			WCHAR wc = *w++;
			char ac = *a++;
			if (wc >= L'A' && wc <= L'Z') wc += 32;
			if (ac >= 'A' && ac <= 'Z') ac += 32;
			if (wc != (WCHAR)ac) { match = FALSE; break; }
		}
		if (match && *w == 0)
			return ldr->DllBase;
	}
	return nullptr;
}

static PVOID FindExport(PVOID base, const char* name)
{
	if (!base) return nullptr;
	__try {
		auto dos = static_cast<PIMAGE_DOS_HEADER>(base);
		if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
		auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
			reinterpret_cast<UCHAR*>(base) + dos->e_lfanew);
		if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

		auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
		if (!dir.Size) return nullptr;

		auto exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
			reinterpret_cast<UCHAR*>(base) + dir.VirtualAddress);
		auto names = reinterpret_cast<PULONG>(reinterpret_cast<UCHAR*>(base) + exp->AddressOfNames);
		auto ords  = reinterpret_cast<PUSHORT>(reinterpret_cast<UCHAR*>(base) + exp->AddressOfNameOrdinals);
		auto funcs = reinterpret_cast<PULONG>(reinterpret_cast<UCHAR*>(base) + exp->AddressOfFunctions);

		for (ULONG i = 0; i < exp->NumberOfNames; i++) {
			auto fn = reinterpret_cast<const char*>(
				reinterpret_cast<UCHAR*>(base) + names[i]);
			if (strcmp(fn, name) == 0) {
				ULONG rva = funcs[ords[i]];
				if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size)
					continue;
				return reinterpret_cast<PVOID>(reinterpret_cast<UCHAR*>(base) + rva);
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
	return nullptr;
}

static PVOID FindExportByOrdinal(PVOID base, USHORT ordinal)
{
	if (!base) return nullptr;
	__try {
		auto dos = static_cast<PIMAGE_DOS_HEADER>(base);
		if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
		auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
			reinterpret_cast<UCHAR*>(base) + dos->e_lfanew);
		if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

		auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
		if (!dir.Size) return nullptr;

		auto exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
			reinterpret_cast<UCHAR*>(base) + dir.VirtualAddress);
		auto funcs = reinterpret_cast<PULONG>(reinterpret_cast<UCHAR*>(base) + exp->AddressOfFunctions);

		ULONG index = ordinal - (USHORT)exp->Base;
		if (index >= exp->NumberOfFunctions) return nullptr;
		ULONG rva = funcs[index];
		if (!rva) return nullptr;
		return reinterpret_cast<PVOID>(reinterpret_cast<UCHAR*>(base) + rva);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
	return nullptr;
}

struct IAT_HOOK_INFO {
	PVOID  iatEntryAddr;
	PVOID  originalFunc;
};

static bool AsciiEqI(const char* a, const char* b)
{
	while (*a && *b) {
		char ca = (*a >= 'A' && *a <= 'Z') ? *a + 32 : *a;
		char cb = (*b >= 'A' && *b <= 'Z') ? *b + 32 : *b;
		if (ca != cb) return false;
		a++; b++;
	}
	return *a == *b;
}

static const char* g_PriorityFuncs[] = {
	"Sleep", "SleepEx", "GetTickCount", "GetTickCount64",
	"QueryPerformanceCounter", "GetCurrentThreadId",
	"WaitForSingleObject", "WaitForSingleObjectEx",
	"WaitForMultipleObjects", "WaitForMultipleObjectsEx",
	"EnterCriticalSection", "LeaveCriticalSection",
	"TlsGetValue", "GetLastError", "SetLastError",
	"GetModuleHandleW", "GetProcAddress",
	nullptr
};

static bool IsPriorityFunc(const char* name)
{
	for (int i = 0; g_PriorityFuncs[i]; i++)
		if (strcmp(name, g_PriorityFuncs[i]) == 0) return true;
	return false;
}

static bool FindIatEntry(PVOID moduleBase, IAT_HOOK_INFO* out)
{
	IAT_HOOK_INFO fallback = {};

	__try {
		auto dos = static_cast<PIMAGE_DOS_HEADER>(moduleBase);
		if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

		auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
			reinterpret_cast<UCHAR*>(moduleBase) + dos->e_lfanew);
		if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

		auto& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
		if (!impDir.VirtualAddress || !impDir.Size) return false;

		auto desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
			reinterpret_cast<UCHAR*>(moduleBase) + impDir.VirtualAddress);

		while (desc->Name) {
			if (!desc->OriginalFirstThunk || !desc->FirstThunk) {
				desc++;
				continue;
			}

			auto intThunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
				reinterpret_cast<UCHAR*>(moduleBase) + desc->OriginalFirstThunk);
			auto iatThunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
				reinterpret_cast<UCHAR*>(moduleBase) + desc->FirstThunk);

			while (intThunk->u1.AddressOfData && iatThunk->u1.Function) {
				ULONG_PTR funcAddr = iatThunk->u1.Function;

				if (funcAddr > 0x10000 &&
					!(intThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64)) {

					auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
						reinterpret_cast<UCHAR*>(moduleBase) + (ULONG)(intThunk->u1.AddressOfData));

					if (IsPriorityFunc(ibn->Name)) {
						out->iatEntryAddr = &iatThunk->u1.Function;
						out->originalFunc = reinterpret_cast<PVOID>(funcAddr);
						return true;
					}

					if (!fallback.originalFunc) {
						fallback.iatEntryAddr = &iatThunk->u1.Function;
						fallback.originalFunc = reinterpret_cast<PVOID>(funcAddr);
					}
				}
				intThunk++;
				iatThunk++;
			}
			desc++;
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) { return false; }

	if (fallback.originalFunc) {
		*out = fallback;
		return true;
	}
	return false;
}

static NTSTATUS ManualMapInject(PEPROCESS proc, PVOID fileData, SIZE_T fileSize,
	ULONG* pLastStep, PVOID presentPtrAddr, ULONG_PTR originalPresent)
{

	*pLastStep = ST_MAPPING;

	if (fileSize < sizeof(IMAGE_DOS_HEADER))
		return STATUS_INVALID_IMAGE_FORMAT;

	auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(fileData);
	if (dos->e_magic != IMAGE_DOS_SIGNATURE)
		return STATUS_INVALID_IMAGE_FORMAT;

	if ((SIZE_T)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > fileSize)
		return STATUS_INVALID_IMAGE_FORMAT;

	auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
		reinterpret_cast<UCHAR*>(fileData) + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE)
		return STATUS_INVALID_IMAGE_FORMAT;

	SIZE_T imageSize = nt->OptionalHeader.SizeOfImage;
	ULONG_PTR preferredBase = nt->OptionalHeader.ImageBase;
	ULONG entryRva = nt->OptionalHeader.AddressOfEntryPoint;
	ULONG numSections = nt->FileHeader.NumberOfSections;
	auto sections = IMAGE_FIRST_SECTION(nt);

	if (imageSize == 0 || imageSize > 0x10000000)
		return STATUS_INVALID_IMAGE_FORMAT;

	KAPC_STATE apc;
	KeStackAttachProcess(proc, &apc);

	NTSTATUS st = STATUS_UNSUCCESSFUL;
	PVOID scMem = nullptr;

	__try {
		PVOID remote = nullptr;
		SIZE_T allocSz = imageSize;
		st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &remote, 0, &allocSz,
			MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (!NT_SUCCESS(st)) {
			*pLastStep = ST_ALLOC_FAIL;
			KeUnstackDetachProcess(&apc);
			return st;
		}

		RtlZeroMemory(remote, imageSize);
		*pLastStep = ST_MAP_SECTIONS;

		for (ULONG i = 0; i < numSections; i++) {
			if (sections[i].SizeOfRawData == 0) continue;
			ULONG rawOff = sections[i].PointerToRawData;
			ULONG rawSz = sections[i].SizeOfRawData;
			ULONG virtSz = sections[i].Misc.VirtualSize;
			ULONG virtAddr = sections[i].VirtualAddress;

			if ((SIZE_T)rawOff + rawSz > fileSize) continue;
			if ((SIZE_T)virtAddr + virtSz > imageSize) continue;

			ULONG copySize = rawSz;
			if (copySize > virtSz) copySize = virtSz;

			PVOID dest = reinterpret_cast<UCHAR*>(remote) + virtAddr;
			PVOID src = reinterpret_cast<UCHAR*>(fileData) + rawOff;
			RtlCopyMemory(dest, src, copySize);
		}

		*pLastStep = ST_MAP_RELOCS;

		ULONG_PTR delta = reinterpret_cast<ULONG_PTR>(remote) - preferredBase;
		if (delta != 0) {
			auto& relocDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
			if (relocDir.Size > 0 && relocDir.VirtualAddress &&
				(SIZE_T)relocDir.VirtualAddress + relocDir.Size <= imageSize) {

				auto reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
					reinterpret_cast<UCHAR*>(remote) + relocDir.VirtualAddress);
				auto relocEnd = reinterpret_cast<UCHAR*>(remote) + relocDir.VirtualAddress + relocDir.Size;

				while ((UCHAR*)reloc < relocEnd && reloc->VirtualAddress && reloc->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) {
					ULONG count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
					auto entries = reinterpret_cast<PUSHORT>(
						reinterpret_cast<UCHAR*>(reloc) + sizeof(IMAGE_BASE_RELOCATION));

					for (ULONG j = 0; j < count; j++) {
						USHORT type = entries[j] >> 12;
						USHORT offset = entries[j] & 0xFFF;
						if (type == IMAGE_REL_BASED_DIR64) {
							SIZE_T fixAddr = (SIZE_T)reloc->VirtualAddress + offset;
							if (fixAddr + sizeof(ULONG_PTR) <= imageSize) {
								auto addr = reinterpret_cast<PULONG_PTR>(
									reinterpret_cast<UCHAR*>(remote) + fixAddr);
								*addr += delta;
							}
						}
						else if (type == IMAGE_REL_BASED_HIGHLOW) {
							SIZE_T fixAddr = (SIZE_T)reloc->VirtualAddress + offset;
							if (fixAddr + sizeof(ULONG) <= imageSize) {
								auto addr = reinterpret_cast<PULONG>(
									reinterpret_cast<UCHAR*>(remote) + fixAddr);
								*addr += (ULONG)delta;
							}
						}
					}
					reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
						reinterpret_cast<UCHAR*>(reloc) + reloc->SizeOfBlock);
				}
			}
		}

		*pLastStep = ST_MAP_IMPORTS;

		auto& importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
		if (importDir.Size > 0 && importDir.VirtualAddress &&
			(SIZE_T)importDir.VirtualAddress < imageSize) {

			auto peb = reinterpret_cast<MYPEB*>(PsGetProcessPeb(proc));
			auto imp = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
				reinterpret_cast<UCHAR*>(remote) + importDir.VirtualAddress);

			while (imp->Name && imp->Name < (ULONG)imageSize) {
				const char* modName = reinterpret_cast<const char*>(
					reinterpret_cast<UCHAR*>(remote) + imp->Name);

				PVOID modBase = FindModule(peb, modName);

				if (!modBase) {
					const char* p = modName;
					char lower[64] = {};
					for (int k = 0; k < 63 && p[k]; k++) {
						lower[k] = p[k];
						if (lower[k] >= 'A' && lower[k] <= 'Z') lower[k] += 32;
					}

					bool isCrt = true;
					const char* pre1 = "api-ms-win-crt";
					for (int k = 0; k < 14; k++)
						if (lower[k] != pre1[k]) { isCrt = false; break; }

					bool isCore = true;
					const char* pre2 = "api-ms-win-core";
					for (int k = 0; k < 15; k++)
						if (lower[k] != pre2[k]) { isCore = false; break; }

					bool isVCR = false;
					const char* pre3 = "vcruntime140";
					{
						bool m = true;
						for (int k = 0; k < 12; k++)
							if (lower[k] != pre3[k]) { m = false; break; }
						isVCR = m;
					}

					if (isCrt)
						modBase = FindModule(peb, "ucrtbase.dll");
					else if (isCore)
						modBase = FindModule(peb, "kernelbase.dll");
					else if (isVCR)
						modBase = FindModule(peb, "ntdll.dll");
				}
				if (!modBase) {
					imp++;
					continue;
				}

				auto firstThunk = reinterpret_cast<PIMAGE_THUNK_DATA>(
					reinterpret_cast<UCHAR*>(remote) + imp->FirstThunk);
				auto origThunk = imp->OriginalFirstThunk
					? reinterpret_cast<PIMAGE_THUNK_DATA>(
						reinterpret_cast<UCHAR*>(remote) + imp->OriginalFirstThunk)
					: firstThunk;

				for (; origThunk->u1.AddressOfData; origThunk++, firstThunk++) {
					PVOID funcAddr = nullptr;

					if (IMAGE_SNAP_BY_ORDINAL64(origThunk->u1.Ordinal)) {
						USHORT ord = (USHORT)IMAGE_ORDINAL64(origThunk->u1.Ordinal);
						funcAddr = FindExportByOrdinal(modBase, ord);
					}
					else {
						ULONG_PTR rva = origThunk->u1.AddressOfData;
						if (rva < imageSize) {
							auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
								reinterpret_cast<UCHAR*>(remote) + rva);
							funcAddr = FindExport(modBase, ibn->Name);
						}
					}

					if (funcAddr)
						firstThunk->u1.Function = reinterpret_cast<ULONG_PTR>(funcAddr);
				}
				imp++;
			}
		}

		ULONG_PTR pteBase = FindPteBase();

		for (ULONG i = 0; i < numSections; i++) {
			if (sections[i].Misc.VirtualSize == 0) continue;
			ULONG ch = sections[i].Characteristics;
			bool needsExec = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
			bool needsWrite = (ch & IMAGE_SCN_MEM_WRITE) != 0;

			ULONG prot;
			if (pteBase && needsExec) {
				prot = PAGE_READWRITE;
			} else if (needsExec && needsWrite) {
				prot = PAGE_EXECUTE_READWRITE;
			} else if (needsWrite) {
				prot = PAGE_READWRITE;
			} else {
				prot = PAGE_READONLY;
			}

			PVOID secBase = reinterpret_cast<UCHAR*>(remote) + sections[i].VirtualAddress;
			SIZE_T secSize = sections[i].Misc.VirtualSize;
			ULONG oldProt = 0;
			ZwProtectVirtualMemory(ZwCurrentProcess(), &secBase, &secSize, prot, &oldProt);

			if (pteBase && needsExec) {
				ClearNxForPages(pteBase, secBase, secSize);
			}
		}

		if (pteBase)
			__writecr3(__readcr3());

		auto& excDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
		PVOID pdataAddr = nullptr;
		ULONG pdataCount = 0;
		if (excDir.Size > 0 && excDir.VirtualAddress &&
			(SIZE_T)excDir.VirtualAddress + excDir.Size <= imageSize) {
			pdataAddr = reinterpret_cast<UCHAR*>(remote) + excDir.VirtualAddress;
			pdataCount = excDir.Size / 12;
		}

		auto peb2 = reinterpret_cast<MYPEB*>(PsGetProcessPeb(proc));
		PVOID ntdllBase = FindModule(peb2, "ntdll.dll");
		PVOID rtlAddFT = ntdllBase ? FindExport(ntdllBase, "RtlAddFunctionTable") : nullptr;

		*pLastStep = ST_MAP_SHELLCODE;

		PVOID entryPoint = (entryRva && entryRva < (ULONG)imageSize)
			? reinterpret_cast<PVOID>(reinterpret_cast<UCHAR*>(remote) + entryRva)
			: nullptr;

		if (!entryPoint) {
			*pLastStep = ST_NO_ENTRY;
			KeUnstackDetachProcess(&apc);
			return STATUS_ENTRYPOINT_NOT_FOUND;
		}

		if (entryPoint) {
			SIZE_T scSize = 0x2000;
			st = ZwAllocateVirtualMemory(ZwCurrentProcess(), &scMem, 0, &scSize,
				MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
			if (!NT_SUCCESS(st)) {
				*pLastStep = ST_ALLOC_FAIL;
				KeUnstackDetachProcess(&apc);
				return st;
			}

			PVOID flagAddr = reinterpret_cast<UCHAR*>(scMem) + 0x1000;

			RtlZeroMemory(flagAddr, 0x1000);
			*reinterpret_cast<ULONG_PTR*>(reinterpret_cast<UCHAR*>(flagAddr) + 8) = originalPresent;
			*reinterpret_cast<PVOID*>(reinterpret_cast<UCHAR*>(flagAddr) + 16) = presentPtrAddr;
			*reinterpret_cast<ULONG*>(reinterpret_cast<UCHAR*>(flagAddr) + 24) = nt->OptionalHeader.SizeOfHeaders;
			*reinterpret_cast<ULONG*>(reinterpret_cast<UCHAR*>(flagAddr) + 32) =
				(presentPtrAddr && originalPresent) ? 0 : 1;

			if (presentPtrAddr && originalPresent) {
				UCHAR shellcode[] = {
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0x80, 0x38, 0x00,
					0xC6, 0x00, 0x01,
					0x51,
					0x52,
					0x41, 0x50,
					0x41, 0x51,
					0x48, 0x89, 0xE0,
					0x48, 0x83, 0xE4, 0xF0,
					0x50,
					0x48, 0x83, 0xEC, 0x20,
					0x48, 0xB9, 0,0,0,0,0,0,0,0,
					0xBA, 0,0,0,0,
					0x49, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0x85, 0xC0,
					0x74, 0x02,
					0xFF, 0xD0,
					0x48, 0xB9, 0,0,0,0,0,0,0,0,
					0x48, 0xC7, 0xC2, 0x01, 0x00, 0x00, 0x00,
					0x49, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0xFF, 0xD0,
					0x48, 0x83, 0xC4, 0x20,
					0x5C,
					0x41, 0x59,
					0x41, 0x58,
					0x5A,
					0x59,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0xFF, 0xE0,
				};

				*reinterpret_cast<PVOID*>(shellcode + 2)       = flagAddr;
				*reinterpret_cast<PVOID*>(shellcode + 38)      = pdataAddr;
				*reinterpret_cast<ULONG*>(shellcode + 47)      = pdataCount;
				*reinterpret_cast<PVOID*>(shellcode + 53)      = remote;
				*reinterpret_cast<PVOID*>(shellcode + 63)      = rtlAddFT;
				*reinterpret_cast<PVOID*>(shellcode + 80)      = remote;
				*reinterpret_cast<PVOID*>(shellcode + 97)      = flagAddr;
				*reinterpret_cast<PVOID*>(shellcode + 107)     = entryPoint;
				*reinterpret_cast<ULONG_PTR*>(shellcode + 130) = originalPresent;

				RtlCopyMemory(scMem, shellcode, sizeof(shellcode));

				if (pteBase) {
					ClearNxForPages(pteBase, scMem, 0x1000);
					__writecr3(__readcr3());
				} else {
					PVOID codePage = scMem;
					SIZE_T pageSize = 0x1000;
					ULONG oldProt = 0;
					ZwProtectVirtualMemory(ZwCurrentProcess(), &codePage, &pageSize,
						PAGE_EXECUTE_READ, &oldProt);
				}

				*reinterpret_cast<ULONG_PTR*>(presentPtrAddr) =
					reinterpret_cast<ULONG_PTR>(scMem);
				*pLastStep = ST_INJECT_OK;

			} else {
				*pLastStep = ST_MAP_SHELLCODE + 1;

				const char* hookTargets[] = {
					"NtWaitForSingleObject",
					"NtSetEvent",
					"NtDelayExecution",
					"NtQueryPerformanceCounter",
					nullptr
				};

				PVOID hookTarget = nullptr;
				for (int t = 0; hookTargets[t]; t++) {
					PVOID fn = FindExport(ntdllBase, hookTargets[t]);
					if (!fn) continue;
					auto fb = reinterpret_cast<UCHAR*>(fn);
					if (fb[0] == 0x4C && fb[1] == 0x8B && fb[2] == 0xD1 && fb[3] == 0xB8) {
						hookTarget = fn;
						break;
					}
				}

				if (!hookTarget) {
					*pLastStep = ST_APC_NO_APIS;
					KeUnstackDetachProcess(&apc);
					return STATUS_PROCEDURE_NOT_FOUND;
				}

				UCHAR origBytes[16];
				RtlCopyMemory(origBytes, hookTarget, 16);

				*reinterpret_cast<PVOID*>(reinterpret_cast<UCHAR*>(flagAddr) + 40) = hookTarget;
				RtlCopyMemory(reinterpret_cast<UCHAR*>(flagAddr) + 48, origBytes, 16);

				UCHAR ihCode[] = {
					0x50,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0xF0, 0x0F, 0xBA, 0x28, 0x00,
					0x58,
					0x72, 0x75,
					0x58,
					0x72, 0x75,
					0x50,
					0x51,
					0x52,
					0x41, 0x50,
					0x41, 0x51,
					0x41, 0x52,
					0x41, 0x53,
					0x53,
					0x48, 0x89, 0xE3,
					0x48, 0x83, 0xE4, 0xF0,
					0x48, 0x83, 0xEC, 0x20,
					0x48, 0xB9, 0,0,0,0,0,0,0,0,
					0xBA, 0,0,0,0,
					0x49, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0x85, 0xC0,
					0x74, 0x02,
					0xFF, 0xD0,
					0x48, 0xB9, 0,0,0,0,0,0,0,0,
					0xBA, 0,0,0,0,
					0xBA, 0x01, 0x00, 0x00, 0x00,
					0x49, 0xB8, 0,0,0,0,0,0,0,0,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0xFF, 0xD0,
					0x48, 0x89, 0xDC,
					0x5B,
					0x41, 0x5B,
					0x41, 0x5A,
					0x41, 0x59,
					0x41, 0x58,
					0x5A,
					0x59,
					0x58,
					0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
					0x48, 0xB8, 0,0,0,0,0,0,0,0,
					0xFF, 0xE0,
				};

				*reinterpret_cast<PVOID*>(ihCode + 3)   = flagAddr;
				*reinterpret_cast<PVOID*>(ihCode + 44)  = pdataAddr;
				*reinterpret_cast<ULONG*>(ihCode + 53)  = pdataCount;
				*reinterpret_cast<PVOID*>(ihCode + 59)  = remote;
				*reinterpret_cast<PVOID*>(ihCode + 69)  = rtlAddFT;
				*reinterpret_cast<PVOID*>(ihCode + 86)  = remote;
				*reinterpret_cast<PVOID*>(ihCode + 101) = flagAddr;
				*reinterpret_cast<PVOID*>(ihCode + 111) = entryPoint;

				RtlCopyMemory(ihCode + 136, origBytes, 16);
				*reinterpret_cast<PVOID*>(ihCode + 154) =
					reinterpret_cast<UCHAR*>(hookTarget) + 16;

				RtlCopyMemory(scMem, ihCode, sizeof(ihCode));

				if (pteBase) {
					ClearNxForPages(pteBase, scMem, 0x1000);
					__writecr3(__readcr3());
				} else {
					PVOID codePage = scMem;
					SIZE_T pageSize = 0x1000;
					ULONG oldProt = 0;
					ZwProtectVirtualMemory(ZwCurrentProcess(), &codePage, &pageSize,
						PAGE_EXECUTE_READ, &oldProt);
				}

				PVOID hookPage = reinterpret_cast<PVOID>(
					reinterpret_cast<ULONG_PTR>(hookTarget) & ~0xFFFULL);
				SIZE_T hookPageSz = 0x1000;
				ULONG hookOldProt = 0;
				st = ZwProtectVirtualMemory(ZwCurrentProcess(), &hookPage, &hookPageSz,
					PAGE_EXECUTE_READWRITE, &hookOldProt);
				if (NT_SUCCESS(st)) {
					UCHAR hookPatch[16] = {
						0x48, 0xB8, 0,0,0,0,0,0,0,0, 
						0xFF, 0xE0,                     
						0xCC, 0xCC, 0xCC, 0xCC        
					};
					*reinterpret_cast<PVOID*>(hookPatch + 2) = scMem;
					RtlCopyMemory(hookTarget, hookPatch, 16);

					*pLastStep = ST_INJECT_OK;

					*pLastStep = ST_INJECT_OK;
				} else {
					*pLastStep = ST_APC_NO_APIS;
				}
			}
		}

		st = STATUS_SUCCESS;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		st = GetExceptionCode();
	}

	KeUnstackDetachProcess(&apc);

	if (!NT_SUCCESS(st)) {
		*pLastStep = ST_INJECT_FAIL;
	}

	return st;
}

static VOID Worker(PVOID)
{
	UNICODE_STRING secName;
	RtlInitUnicodeString(&secName, g_SecName);

	OBJECT_ATTRIBUTES oa;
	InitializeObjectAttributes(&oa, &secName,
		OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);

	HANDLE hSec = nullptr;
	PVOID base = nullptr;
	NTSTATUS st;

	for (int i = 0; i < 30; i++) {
		st = ZwOpenSection(&hSec, SECTION_MAP_READ | SECTION_MAP_WRITE, &oa);
		if (NT_SUCCESS(st)) break;
		Wait(1000);
	}
	if (!NT_SUCCESS(st)) {
		PsTerminateSystemThread(st);
		return;
	}

	SIZE_T viewSz = sizeof(INJECT_CFG);
	st = ZwMapViewOfSection(hSec, ZwCurrentProcess(), &base,
		0, 0, nullptr, &viewSz, ViewUnmap, 0, PAGE_READWRITE);
	if (!NT_SUCCESS(st)) {
		ZwClose(hSec);
		PsTerminateSystemThread(st);
		return;
	}

	auto cfg = reinterpret_cast<volatile INJECT_CFG*>(base);
	cfg->Status = ST_SECTION_MAPPED;

	if (cfg->Magic != CFG_MAGIC) {
		cfg->Status = ST_MAGIC_FAIL;
		ZwUnmapViewOfSection(ZwCurrentProcess(), base);
		ZwClose(hSec);
		PsTerminateSystemThread(STATUS_INVALID_PARAMETER);
		return;
	}
	cfg->Status = ST_WAITING_READY;

	while (cfg->Ready != 1)
		Wait(500);
	cfg->Status = ST_READY_RECEIVED;

	ULONG pid = cfg->Pid;
	WCHAR path[260] = {};
	RtlCopyMemory(path, (PVOID)cfg->Path, sizeof(path));
	cfg->Status = ST_PID_RECEIVED;

	PEPROCESS proc = nullptr;
	st = PsLookupProcessByProcessId(
		reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid)), &proc);
	if (!NT_SUCCESS(st)) {
		cfg->Status = ST_PROCESS_FAIL;
		cfg->ErrorCode = st;
		ZwUnmapViewOfSection(ZwCurrentProcess(), base);
		ZwClose(hSec);
		PsTerminateSystemThread(st);
		return;
	}
	cfg->Status = ST_PROCESS_FOUND;

	BOOLEAN ready = FALSE;
	for (int i = 0; i < 120; i++) {
		if (IsReady(proc)) { ready = TRUE; break; }
		Wait(500);
	}
	if (!ready) {
		cfg->Status = ST_PROCESS_TIMEOUT;
		ObDereferenceObject(proc);
		ZwUnmapViewOfSection(ZwCurrentProcess(), base);
		ZwClose(hSec);
		PsTerminateSystemThread(STATUS_TIMEOUT);
		return;
	}
	cfg->Status = ST_PROCESS_READY;
	Wait(2000);

	cfg->Status = ST_OVERLAY_WAIT;
	PVOID overlayBase = nullptr;
	ULONG_PTR origPresent = 0;
	for (int i = 0; i < 20; i++) { 
		KAPC_STATE apc2;
		KeStackAttachProcess(proc, &apc2);
		__try {
			auto peb = reinterpret_cast<MYPEB*>(PsGetProcessPeb(proc));
			overlayBase = FindModule(peb, "GameOverlayRenderer64.dll");
			if (overlayBase) {
				auto pp = reinterpret_cast<ULONG_PTR*>(
					reinterpret_cast<UCHAR*>(overlayBase) + PRESENT_PTR_OFFSET);
				origPresent = *pp;
			}
		} __except (EXCEPTION_EXECUTE_HANDLER) {}
		KeUnstackDetachProcess(&apc2);
		if (origPresent > 0x10000) break;
		Wait(500);
	}
	PVOID presentPtrAddr = overlayBase
		? reinterpret_cast<PVOID>(reinterpret_cast<UCHAR*>(overlayBase) + PRESENT_PTR_OFFSET)
		: nullptr;

	cfg->Status = ST_OVERLAY_RESULT;
	cfg->ErrorCode = overlayBase ? 1 : 0;

	PVOID fileData = nullptr;
	SIZE_T fileSize = 0;
	st = ReadFileToKernel(path, &fileData, &fileSize);
	if (!NT_SUCCESS(st)) {
		cfg->Status = ST_FILE_FAIL;
		cfg->ErrorCode = st;
		ObDereferenceObject(proc);
		ZwUnmapViewOfSection(ZwCurrentProcess(), base);
		ZwClose(hSec);
		PsTerminateSystemThread(st);
		return;
	}
	cfg->Status = ST_FILE_READ_OK;

	cfg->Status = ST_MAPPING;
	ULONG lastStep = ST_MAPPING;
	st = ManualMapInject(proc, fileData, fileSize, &lastStep, presentPtrAddr, origPresent);

	ExFreePoolWithTag(fileData, POOL_TAG);
	ObDereferenceObject(proc);

	cfg->Status = lastStep;
	cfg->ErrorCode = st;

	ZwUnmapViewOfSection(ZwCurrentProcess(), base);
	ZwClose(hSec);
	PsTerminateSystemThread(STATUS_SUCCESS);
}

extern "C" NTSTATUS DriverEntry(PVOID lpBaseAddress, DWORD64 dwSize)
{
	UNREFERENCED_PARAMETER(lpBaseAddress);
	UNREFERENCED_PARAMETER(dwSize);

	BuildSectionName();

	HANDLE ht = nullptr;
	NTSTATUS st = PsCreateSystemThread(
		&ht, THREAD_ALL_ACCESS,
		nullptr, nullptr, nullptr,
		Worker, nullptr
	);
	if (NT_SUCCESS(st)) ZwClose(ht);
	return st;
}
