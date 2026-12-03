// SPDX-License-Identifier: Apache-2.0
#include <stddef.h>
#include <stdint.h>
#include <intrin.h>

extern "C" {
__declspec(dllimport) void* __stdcall RtlCreateHeap(unsigned long, void*, size_t, size_t, void*, void*);
__declspec(dllimport) void* __stdcall RtlAllocateHeap(void*, unsigned long, size_t);
__declspec(dllimport) void* __stdcall RtlReAllocateHeap(void*, unsigned long, void*, size_t);
__declspec(dllimport) unsigned char __stdcall RtlFreeHeap(void*, unsigned long, void*);
__declspec(dllimport) void* __stdcall RtlDestroyHeap(void*);
__declspec(dllimport) long __stdcall NtTerminateProcess(void*, long);
}

static void* heap;

extern "C" void* wani_engine_alloc(size_t bytes) { return RtlAllocateHeap(heap, 0, bytes); }
extern "C" void wani_engine_free(void* pointer) { RtlFreeHeap(heap, 0, pointer); }
extern "C" __declspec(noreturn) void wani_engine_abort() { __fastfail(7); }

extern "C" __declspec(noreturn) void __cdecl __report_rangecheckfailure()
{
    __fastfail(8);
}

bool initialize_heap()
{
    heap = RtlCreateHeap(2 /* HEAP_GROWABLE */, nullptr, 0, 0, nullptr, nullptr);
    return heap != nullptr;
}

void destroy_heap()
{
    RtlDestroyHeap(heap);
    heap = nullptr;
}

extern "C" void* calloc(size_t count, size_t size)
{
    if (size != 0 && count > SIZE_MAX / size) return nullptr;
    return RtlAllocateHeap(heap, 8 /* HEAP_ZERO_MEMORY */, count * size);
}

extern "C" void free(void* pointer)
{
    if (pointer) RtlFreeHeap(heap, 0, pointer);
}

extern "C" void* realloc(void* pointer, size_t size)
{
    if (!pointer) return RtlAllocateHeap(heap, 0, size);
    if (size == 0) { free(pointer); return nullptr; }
    return RtlReAllocateHeap(heap, 0, pointer, size);
}

extern "C" __declspec(noreturn) void abort()
{
    NtTerminateProcess(reinterpret_cast<void*>(-1), 90);
    __assume(0);
}

