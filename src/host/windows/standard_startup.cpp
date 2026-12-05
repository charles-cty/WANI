// SPDX-License-Identifier: Apache-2.0
#include <intrin.h>

extern "C" void worker_main();

bool initialize_heap() { return true; }
void destroy_heap() {}
extern "C" [[noreturn]] void wani_engine_abort() { __fastfail(7); }

int main()
{
    worker_main();
    __fastfail(7);
}
