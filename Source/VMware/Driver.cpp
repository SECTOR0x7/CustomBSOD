#include <ntifs.h>
#include <ntstrsafe.h>
#include <aux_klib.h>
#pragma comment(lib, "Aux_Klib.lib")
PVOID GetDriverBaseAddress(PCSTR ModuleName) {
    NTSTATUS status;
    ULONG bufferSize = 0;
    PVOID buffer = NULL;
    PVOID targetBase = NULL;

    if (!NT_SUCCESS(AuxKlibInitialize()))
        return NULL;

    status = AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    if (!NT_SUCCESS(status) || bufferSize == 0)
        return NULL;

    buffer = ExAllocatePoolWithTag(PagedPool, bufferSize, 'xLfA');
    if (buffer == NULL)
        return NULL;

    status = AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), buffer);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buffer, 'xLfA');
        return NULL;
    }

    ULONG count = bufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
    PAUX_MODULE_EXTENDED_INFO modules = (PAUX_MODULE_EXTENDED_INFO)buffer;
    SIZE_T nameLen = strlen(ModuleName);

    for (ULONG i = 0; i < count; i++) {
        PCHAR path = (PCHAR)modules[i].FullPathName;
        for (PCHAR p = path; *p; p++) {
            if (_strnicmp(p, ModuleName, nameLen) == 0) {
                targetBase = modules[i].BasicInfo.ImageBase;
                break;
            }
        }
        if (targetBase)
            break;
    }

    ExFreePoolWithTag(buffer, 'xLfA');
    return targetBase;
}
ULONG_PTR FindAddress(PVOID Address, unsigned char* Bin, ULONG_PTR ScopeSize, ULONG_PTR BinSize) {
    unsigned char* BytesAddress = (unsigned char*)Address;
    ULONG_PTR i;
    for (ULONG_PTR find = 0; find <= ScopeSize - BinSize; find++) {
        for (i = 0; i < BinSize; i++) {
            if ((BytesAddress[find + i] != Bin[i]) && (Bin[i] != 0x00)) {
                break;
            }
        }
        if (i == BinSize) {
            return (ULONG_PTR)(BytesAddress + find);
        }
    }
    return NULL;
}
PVOID FindFunction(UCHAR* pattern, size_t patternSize, ...) {
    va_list args;
    va_start(args, patternSize);
    UCHAR* pat = pattern;
    size_t sz = patternSize;
    while (pat) {
        ULONG_PTR address = FindAddress(GetDriverBaseAddress("vm3dmp.sys"), pat, MAXULONG, (ULONG)sz);
        if (address) {
            va_end(args);
            return (PVOID)address;
        }
        pat = va_arg(args, UCHAR*);
        if (!pat) break;
        sz = va_arg(args, size_t);
    }
    va_end(args);
    return NULL;
}
NTSTATUS WriteMemory(PVOID Address, PVOID Buffer, ULONG Size) {
    if (!Address || !Buffer || Size == 0) return STATUS_INVALID_PARAMETER;
    PMDL mdl = IoAllocateMdl(Address, Size, FALSE, FALSE, NULL);
    if (!mdl) return STATUS_INSUFFICIENT_RESOURCES;
    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        IoFreeMdl(mdl);
        return GetExceptionCode();
    }
    PVOID mapped = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
    if (!mapped) {
        MmUnlockPages(mdl);
        IoFreeMdl(mdl);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(mapped, Buffer, Size);
    DbgPrintEx(77, 0, "WriteMemory Succeeded! Wrote %lu bytes to address 0x%p\n", Size, Address);
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    DbgPrint("unloaded\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    DriverObject->DriverUnload = DriverUnload;
    PVOID base = GetDriverBaseAddress("vm3dmp.sys");
    if (base) {
        UCHAR pattern[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x45, 0x33, 0xED, 0x48, 0x63, 0xC2, 0x48, 0x69, 0xD0, 0x38, 0x0B, 0x00, 0x00, 0x48, 0x8D, 0x99, 0xB8, 0x2F, 0x00, 0x00, 0x48, 0x8B, 0xF1, 0x48, 0x03, 0xDA, 0x41, 0x8B, 0xED, 0x45, 0x8B, 0xF5, 0x44, 0x8B, 0xBB, 0x08, 0x0B, 0x00, 0x00, 0x44, 0x8B, 0xA3, 0x00, 0x0B, 0x00, 0x00, 0x45, 0x85, 0xFF, 0x0F, 0x84, 0x00, 0x00, 0x00, 0x00 };
        UCHAR a[] = { 0x48, 0x8B, 0xC4, 0x48, 0x89, 0x48, 0x08, 0x48, 0x89, 0x50, 0x10, 0x4C, 0x89, 0x40, 0x18, 0x4C, 0x89, 0x48, 0x20, 0x48, 0x81, 0xEC, 0x28, 0x04, 0x00, 0x00, 0x4C, 0x8B, 0xC1, 0x4C, 0x8D, 0x48, 0x10, 0x48, 0x8D, 0x4C, 0x24, 0x30, 0xBA, 0xE8, 0x03, 0x00, 0x00, 0xE8, 0x70, 0x01, 0x00, 0x00, 0x48, 0x8D, 0x54, 0x24, 0x30, 0x48, 0x8D, 0x0D, 0x78, 0xCE, 0x00, 0x00, 0xE8, 0x77, 0x66, 0x00, 0x00, 0xFF, 0x15, 0x75, 0x0E, 0x01, 0x00, 0x4C, 0x8D, 0x4C, 0x24, 0x30, 0x83, 0xCA, 0xFF, 0x4C, 0x8D, 0x05, 0x6E, 0xCE, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x20, 0xB9, 0x4D, 0x00, 0x00, 0x00, 0xFF, 0x15, 0x7E, 0x0F, 0x01, 0x00, 0x48, 0x83, 0x64, 0x24, 0x20, 0x00, 0x4C, 0x8D, 0x44, 0x24, 0x30, 0x48, 0x8B, 0x94, 0x24, 0x30, 0x04, 0x00, 0x00, 0x45, 0x33, 0xC9, 0x41, 0x8D, 0x49, 0x1B, 0xFF, 0x15, 0x0E, 0x0F, 0x01, 0x00 };
        PVOID addr = FindFunction(pattern, sizeof(pattern), NULL);
        PVOID addr2 = FindFunction(a, sizeof(a), NULL);
        PVOID addr3 = (PVOID)((ULONG64)addr + 0x158);
        UCHAR nop[] = { 0x90, 0x90, 0x90, 0xEB };
        WriteMemory(addr3, nop, 4);
        UCHAR b[sizeof(a)] = { 0 };
        RtlZeroMemory(b, sizeof(b));
        b[0] = 0xC3;
        WriteMemory(addr2, b, sizeof(b));
        DbgPrintEx(77, 0, "Done\n");
        return STATUS_UNSUCCESSFUL;
    }
    else DbgPrint("vm3dmp not found\n");
    return STATUS_SUCCESS;
}
