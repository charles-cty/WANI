// SPDX-License-Identifier: Apache-2.0
#include "common/protocol.hpp"
#include "host/windows/aot_platform.hpp"
#include "host/windows/vm.hpp"
#include <wani_wasm3.h>
#include <cstdio>
#include <cstring>
#include <memory>

namespace {
bool linear_access(void* context, std::size_t additional, unsigned char** base, std::size_t* size,
    std::size_t* previous)
{
    const auto module = static_cast<IM3Module>(context);
    *previous = m3_GetMemorySize(module, 0);
    const auto error = additional ? wani_m3_grow(module, additional) : m3Err_none;
    *base = m3_GetMemory(module, size, 0);
    return !error;
}

template<std::uint32_t value>
const char* fixed_result(wani::host::GuestVm&, const std::uint64_t*, std::uint32_t& result)
{
    result = value;
    return nullptr;
}

const char* thread_id(wani::host::GuestVm& vm, const std::uint64_t* words, std::uint32_t& result)
{
    const std::uint32_t id = 1;
    if (vm.write(words[0], &id, sizeof(id)) < 0) return "WANI: invalid guest memory";
    result = WANI_STATUS_SUCCESS;
    return nullptr;
}

const char* thread_stack_bounds(wani::host::GuestVm& vm, const std::uint64_t* words, std::uint32_t&)
{
    const wani_stack_bounds bounds{};
    return vm.write(words[0], &bounds, sizeof(bounds)) < 0 ? "WANI: invalid guest memory" : nullptr;
}

const char* thread_wait(wani::host::GuestVm&, const std::uint64_t* words, std::uint32_t& result)
{
    result = words[0] == 1 || words[1] > 1 ? WANI_STATUS_INVALID_PARAMETER : WANI_STATUS_INVALID_HANDLE;
    return nullptr;
}

const WaniImport* lookup_import(const char* name, WaniImportLookup find_import)
{
    static constexpr struct {
        const char* name;
        WaniImport binding;
    } imports[]{
        {"process_exit_prepare", {"i", fixed_result<WANI_STATUS_SUCCESS>}},
        {"thread_id", {"ip", thread_id}},
        {"thread_stack_bounds", {"vp", thread_stack_bounds}},
        {"thread_wait", {"iiiI", thread_wait}},
        {"thread_close", {"ii", fixed_result<WANI_STATUS_INVALID_HANDLE>}},
        {"thread_join", {"iip", fixed_result<WANI_STATUS_INVALID_PARAMETER>}},
        {"thread_exit_code", {"iip", fixed_result<WANI_STATUS_INVALID_PARAMETER>}},
    };
    for (const auto& entry : imports)
        if (!std::strcmp(entry.name, name)) return &entry.binding;
    // Exiting the only guest thread ends the worker session.
    if (!std::strcmp(name, "thread_exit")) name = "process_exit";
    return find_import(reinterpret_cast<const unsigned char*>(name), std::strlen(name));
}

const void* dispatch(IM3Runtime runtime, IM3ImportContext context, std::uint64_t* slots, void*)
{
    auto& vm = *static_cast<wani::host::GuestVm*>(m3_GetUserData(runtime));
    const auto& binding = *static_cast<const WaniImport*>(context->userdata);
    const bool returns = binding.signature[0] == 'i';
    const auto* params = slots + returns;
    std::uint64_t words[7]{};
    for (std::size_t i = 0; binding.signature[i + 1]; ++i)
        words[i] = binding.signature[i + 1] == 'I' ? params[i] : static_cast<std::uint32_t>(params[i]);
    std::uint32_t result = 0;
    if (const auto error = binding.call(vm, words, result)) return error;
    if (binding.signature[0] == 'x') return "non-returning WANI import returned";
    if (returns) slots[0] = result;
    return m3Err_none;
}

bool signature_matches(IM3Function function, const char* signature)
{
    const bool returns = signature[0] == 'i';
    const auto count = std::strlen(signature + 1);
    if (count != m3_GetArgCount(function) || m3_GetRetCount(function) != static_cast<std::uint32_t>(returns) ||
        (returns && m3_GetRetType(function, 0) != c_m3Type_i32)) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        const auto type = signature[i + 1] == 'I' ? c_m3Type_i64 : c_m3Type_i32;
        if (m3_GetArgType(function, i) != type) return false;
    }
    return true;
}

M3Result execute(IM3Runtime runtime, IM3Module module, std::size_t budget, wani::host::GuestVm& vm,
    WaniImportLookup find_import, std::uint32_t& exit_code)
{
    IM3Function main_function = nullptr;
    auto error = wani_m3_prepare(module, budget, &main_function);
    if (error) {
        m3_FreeModule(module);
        return error;
    }
    if ((error = m3_LoadModule(runtime, module))) return error;

    M3ImportInfo name{};
    for (std::uint32_t i = 0; const auto function = wani_m3_import(module, i, &name); ++i) {
        if (std::strcmp(name.moduleUtf8, WANI_ABI_MODULE)) return "unknown import namespace";
        if (!std::strcmp(name.fieldUtf8, "thread_spawn")) return "the single-thread wasm3 worker cannot spawn guest threads";
        const auto binding = lookup_import(name.fieldUtf8, find_import);
        if (!binding) return "unknown WANI import";
        if (!signature_matches(function, binding->signature)) return "invalid WANI import signature";
        if ((error = wani_m3_link(module, function, dispatch, binding))) return error;
    }
    if ((error = m3_CompileModule(module))) return error;

    vm.attach_linear(module, linear_access, nullptr);
    error = m3_Call(main_function, 0, nullptr);
    if (!error) {
        const void* result[] = {&exit_code};
        error = m3_GetResults(main_function, 1, result);
    }
    vm.attach_linear(nullptr, nullptr, nullptr);
    return error;
}
}

// Supply the existing worker entry point with a raw Wasm payload.
extern "C" bool wani_aot_run(const unsigned char* bytes, std::size_t module_bytes, std::uint64_t gas,
    std::size_t budget, std::uint32_t address_bits, wani::host::GuestVm* vm, WaniImportLookup find_import,
    std::uint32_t* exit_code, unsigned char* diagnostic, std::size_t diagnostic_bytes)
{
    if (address_bits != 32 || module_bytes > wani::max_module_bytes) {
        std::snprintf(reinterpret_cast<char*>(diagnostic), diagnostic_bytes, "expected a wasm32 module within the size limit");
        return false;
    }
    constexpr std::uint32_t stack_bytes = 1024 * 1024;
    const std::unique_ptr<M3Environment, decltype(&m3_FreeEnvironment)> environment(m3_NewEnvironment(), m3_FreeEnvironment);
    const std::unique_ptr<M3Runtime, decltype(&m3_FreeRuntime)> runtime(
        environment ? m3_NewRuntime(environment.get(), stack_bytes, vm) : nullptr, m3_FreeRuntime);
    auto error = runtime ? m3_SetResourceLimit(runtime.get(), c_m3Limit_MemoryBytes, budget) : m3Err_mallocFailed;
    if (!error) error = m3_SetResourceLimit(runtime.get(), c_m3Limit_TableElements, 65'536);
    if (!error) error = m3_SetResourceLimit(runtime.get(), c_m3Limit_GasUnits, gas);

    IM3Module module = nullptr;
    if (!error) error = m3_ParseModule(environment.get(), &module, bytes, static_cast<std::uint32_t>(module_bytes));
    if (!error) error = execute(runtime.get(), module, budget, *vm, find_import, *exit_code);
    if (error) std::snprintf(reinterpret_cast<char*>(diagnostic), diagnostic_bytes, "%s", error);
    return !error;
}
