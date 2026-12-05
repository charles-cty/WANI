/* SPDX-License-Identifier: Apache-2.0 */
#include "wani_wasm3.h"
#include "common/guest_abi.h"
#include "m3_compile.h"
#include "m3_env.h"

#if !M3_GUARANTEED_TAIL_CALL || !d_m3EnableValidation || !d_m3HasGasMetering || !d_m3HasAtomics
#error WANI requires tail calls, validation, gas metering and atomics in wasm3
#endif

M3Result wani_m3_prepare(IM3Module module, size_t budget, IM3Function* main_function)
{
    if (module->numMemories != 1) return "expected one wasm32 memory";
    IM3Memory memory = module->memories[0];
    if (memory->isMemory64 || memory->pageSize) return "expected standard wasm32 memory";
    if (memory->imported && (!memory->isShared || strcmp(memory->import.moduleUtf8, WANI_ABI_MODULE) ||
        strcmp(memory->import.fieldUtf8, "memory"))) return "invalid WANI shared memory import";
    const size_t max_pages = budget / WANI_PAGE_BYTES;
    if (memory->initPages > max_pages || (!memory->imported && memory->isShared && memory->maxPages > max_pages))
        return "memory exceeds the session limit";
    /* wasm3 backs an unresolved memory import locally. Only the WANI memory
       import can use this path, and this worker has exactly one instance. */
    if (memory->imported && memory->maxPages > max_pages) memory->maxPages = max_pages;

    for (uint32_t i = 0; i < module->numTables; ++i)
        if (module->tables[i]->imported) return "unexpected table import";
    for (uint32_t i = 0; i < module->numGlobals; ++i)
        if (module->globals[i].imported) return "unexpected global import";
#if d_m3HasExceptionHandling || d_m3HasStackSwitching
    for (uint32_t i = 0; i < module->numTags; ++i)
        if (module->tags[i].imported) return "unexpected tag import";
#endif

    bool exports_memory = false;
    for (uint32_t i = 0; i < module->numExports; ++i) {
        const M3Export* entry = &module->exports[i];
        if (entry->kind == d_externalKind_memory && entry->nameLength == 6 && !memcmp(entry->name, "memory", 6))
            exports_memory = true;
        if (entry->kind == d_externalKind_function && entry->nameLength == 9 && !memcmp(entry->name, "wani_main", 9)) {
            IM3Function function = &module->functions[entry->index];
            if (m3_GetArgCount(function) || m3_GetRetCount(function) != 1 || m3_GetRetType(function, 0) != c_m3Type_i32)
                return "wani_main must have signature () -> i32";
            *main_function = function;
        }
    }
    if (!exports_memory) return "module must export its memory as memory";
    if (!*main_function) return "module must export wani_main";
    return m3Err_none;
}

IM3Function wani_m3_import(IM3Module module, uint32_t index, M3ImportInfo* name)
{
    if (index >= module->numFuncImports) return NULL;
    IM3Function function = &module->functions[index];
    *name = function->import;
    return function;
}

M3Result wani_m3_link(IM3Module module, IM3Function function, M3RawCall call, const void* binding)
{
    return CompileRawFunction(module, function, (const void*)call, binding);
}

M3Result wani_m3_grow(IM3Module module, size_t bytes)
{
    IM3Memory memory = module->memories[0];
    return ResizeMemory(module->runtime, memory, memory->numPages + bytes / WANI_PAGE_BYTES);
}
