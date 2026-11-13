// SPDX-License-Identifier: Apache-2.0
#include <stdint.h>
#include <intrin.h>
#include <windows.h>
#include <winternl.h>
#include "wasm3.h"
#include "guest_bytes.h"
#ifdef WANI_TEST_WINE
#include "wine_bytes.h"
#endif

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
extern "C" IMAGE_DOS_HEADER __ImageBase;
bool initialize_heap();
void destroy_heap();

// Reject unexpected loaded modules, including transitive Win32 dependencies.
static bool only_ntdll_loaded()
{
    const auto peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
    const auto head = &peb->Ldr->InMemoryOrderModuleList;
    unsigned images = 0;
    unsigned libraries = 0;
    for (auto entry = head->Flink; entry != head; entry = entry->Flink) {
        const auto module = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
        if (module->DllBase == &__ImageBase) { ++images; continue; }
        const auto& name = module->FullDllName;
        const wchar_t expected[] = L"ntdll.dll";
        const unsigned length = name.Length / sizeof(wchar_t);
        if (length < 9) return false;
        for (unsigned i = 0; i < 9; ++i) {
            wchar_t value = name.Buffer[length - 9 + i];
            if (value >= L'A' && value <= L'Z') value += L'a' - L'A';
            if (value != expected[i]) return false;
        }
        ++libraries;
    }
    return images == 1 && libraries == 1;
}

static int check_engine_limits(IM3Runtime runtime)
{
    IM3Function function = nullptr;
    if (m3_FindFunction(&function, runtime, "read_byte")) return 20;
    if (m3_CallV(function, uint32_t{131071})) return 21;
    uint32_t value = 1;
    if (m3_GetResultsV(function, &value) || value != 0) return 22;
    if (m3_CallV(function, uint32_t{131072}) != m3Err_trapOutOfBoundsMemoryAccess) return 23;
    if (m3_CallV(function, UINT32_MAX) != m3Err_trapOutOfBoundsMemoryAccess) return 24;
    if (m3_FindFunction(&function, runtime, "grow_memory")) return 25;
    if (m3_CallV(function)) return 26;
    if (m3_GetResultsV(function, &value)) return 30;
    if (value != UINT32_MAX) return 31;
    if (m3_FindFunction(&function, runtime, "spin")) return 27;
    if (m3_SetResourceLimit(runtime, c_m3Limit_GasUnits, 1000)) return 28;
    if (m3_CallV(function) != m3Err_trapOutOfGas) return 29;
    return 0;
}

static int run_guest(const unsigned char* bytes, uint32_t size, bool engine_checks)
{
    IM3Environment environment = m3_NewEnvironment();
    if (!environment) return 11;
    IM3Runtime runtime = m3_NewRuntime(environment, 256 * 1024, nullptr);
    if (!runtime) { m3_FreeEnvironment(environment); return 12; }
    IM3Module module = nullptr;
    M3Result error = m3_SetResourceLimit(runtime, c_m3Limit_MemoryBytes, 262144);
    if (!error && engine_checks) error = m3_SetResourceLimit(runtime, c_m3Limit_GasUnits, 1000000);
    if (!error) error = m3_ParseModule(environment, &module, bytes, size);
    if (!error) {
        error = m3_LoadModule(runtime, module);
    }
    IM3Function function = nullptr;
    if (!error) error = m3_FindFunction(&function, runtime, "run_tests");
    if (!error) error = m3_CallV(function);
    uint32_t result = 0;
    if (!error) error = m3_GetResultsV(function, &result);
    int limits_result = 0;
    if (!error && result == 0 && engine_checks) limits_result = check_engine_limits(runtime);
    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(environment);
    if (error) return 13;
    return result == 0 ? limits_result : 14;
}

extern "C" void worker_entry()
{
    int result = 0;
    if (!only_ntdll_loaded()) result = 10;
    else if (!initialize_heap()) result = 15;
    else {
        result = run_guest(guest_bytes, sizeof(guest_bytes), true);
#ifdef WANI_TEST_WINE
        if (result == 0) result = run_guest(wine_bytes, sizeof(wine_bytes), false);
#endif
        destroy_heap();
        if (!only_ntdll_loaded()) result = 16;
    }
    NtTerminateProcess(reinterpret_cast<HANDLE>(-1), result);
}

