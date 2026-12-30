// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>

namespace wani::host { class GuestVm; }
namespace wani::host::native {
bool pe_target();
void select_pe_target();
void pe_input(GuestVm&, const unsigned char*, std::size_t);
void pe_trace_handle(std::uint64_t);
int pe_main(int, char**);
int pe_run();
void* pe_tls_base();
std::uint32_t pe_start_thread(std::uintptr_t, std::uintptr_t);
void pe_thread_enter();
void pe_thread_leave();
void pe_process_exit();
}
