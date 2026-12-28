// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>

namespace wani::host { class GuestVm; }
namespace wani::host::native {
bool pe_target();
void select_pe_target();
void pe_input(GuestVm&, const unsigned char*, std::size_t);
int pe_main(int, char**);
void pe_thread_enter();
void pe_thread_leave();
void pe_process_exit();
}
