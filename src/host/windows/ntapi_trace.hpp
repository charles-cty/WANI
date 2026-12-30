// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>

namespace wani::host::native {

// Initialize WANI run-pe non-invasive NTAPI export/IAT tracer (Option 4A).
// Passing 0 disables tracing with zero overhead and zero memory allocation.
void ntapi_trace_set_handle(std::uint64_t handle);
bool ntapi_trace_enabled();

// Register a resolved ntdll.dll Nt*/Zw* target address for trampoline wrapping.
// Must be called during loader bootstrap before ntapi_trace_finalize_stubs().
void ntapi_trace_register_export(const char* export_name, std::uintptr_t target_address);

// Seal the generated x64 trampoline pool as PAGE_EXECUTE_READ (strict W^X).
void ntapi_trace_finalize_stubs();

// Look up the sealed trampoline address for a resolved ntdll.dll target.
// Returns target_address unchanged when tracing is disabled or not registered.
std::uintptr_t ntapi_trace_redirect(std::uintptr_t target_address);

// Emit non-invasive execution phase boundaries around the guest PE entry point.
void ntapi_trace_scope_begin(const wchar_t* image_path);
void ntapi_trace_scope_end(int exit_code);

}
