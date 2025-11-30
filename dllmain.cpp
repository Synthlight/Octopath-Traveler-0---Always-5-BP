#include "pch.h"

#include "base-dllmain.h" // Don't forget to add `version.lib` to Linker -> Input -> Additional Dependencies. Linker will give you unresolved symbols without it.
#include "AllocateMemory.h"
#include "AoBSwap.h"
#include "Common.h"
#include "Logger.h"
#include "PatchThreading.h"
#include "Util.h"

BOOL APIENTRY DllMain(const HMODULE hModule, const DWORD ulReasonForCall, const LPVOID lpReserved) {
    SetupLog(GetLogPathAsCurrentDllDotLog());
    if (EndsWith(GetFullModulePath(), ".asi")) {
        EmptyDllProxy proxy;
        return BaseDllMain(hModule, ulReasonForCall, lpReserved, proxy);
    }
    WinHttpDllProxy proxy;
    return BaseDllMain(hModule, ulReasonForCall, lpReserved, proxy);
}

bool Always5Bp(const std::string& moduleName, const PTR_SIZE moduleAddress, AllocateMemory* allocator, LogBuffer* logBuffer) {
    const auto newMemBytes = StringToByteVector(
        "BA 05 00 00 00 " // mov edx,00000005
        // Original Code:
        "89 14 98 " // mov [rax+rbx*4],edx
        "8B C2" // mov eax,edx
    );
    return DoInjectPatch(moduleName, moduleAddress, "Always 5 BP", "89 14 98 8B C2 48 8B 5C 24 30 48 83 C4 20 5F C3 48", 5, allocator, newMemBytes, logBuffer);
}

void DoInjection() {
    const auto moduleName   = "Octopath_Traveler0-Win64-Shipping.exe";
    const auto moduleHandle = GetModuleHandle(moduleName);

    if (moduleHandle == nullptr) {
        LOG("Unable to find module, aborting.");
        return;
    }

    const auto moduleAddress = reinterpret_cast<const PTR_SIZE>(moduleHandle);
    LOG("Module base address: " << std::uppercase << std::hex << moduleAddress);

    const auto moduleInfo = GetModuleInfo(GetCurrentProcess(), moduleHandle);
    LOG("Module size: " << std::uppercase << std::hex << moduleInfo.SizeOfImage);

    AllocateMemory allocator;
    if (!allocator.AllocateGlobalAddresses(moduleName, moduleAddress)) {
        MessageBoxW(nullptr, L"Patching failed.", L"Patching Failed", MB_ICONERROR | MB_OK);
        return;
    }

    const std::vector<PatchFunction> injectorFunctions{
        &Always5Bp,
    };

    const auto result = DoPatchFunctionsAsync(moduleName, moduleAddress, &allocator, injectorFunctions);

    LOG("");

    if (result) {
        //MessageBoxW(nullptr, L"Patching done!", L"Patching Done", MB_ICONINFORMATION | MB_OK);
    } else {
        MessageBoxW(nullptr, L"Patching failed.", L"Patching Failed", MB_ICONERROR | MB_OK);
    }

    LOG("Patching done!");
}