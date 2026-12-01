/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

/* WINE exposes the process heap and forwards the other exports to NTDLL. */
HANDLE WINAPI GetProcessHeap(void)
{
    return NtCurrentTeb()->Peb->ProcessHeap;
}

void* WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T size)
{
    return RtlAllocateHeap(heap, flags, size);
}

void* WINAPI HeapReAlloc(HANDLE heap, DWORD flags, void* pointer, SIZE_T size)
{
    return RtlReAllocateHeap(heap, flags, pointer, size);
}

BOOL WINAPI HeapFree(HANDLE heap, DWORD flags, void* pointer)
{
    return RtlFreeHeap(heap, flags, pointer);
}

SIZE_T WINAPI HeapSize(HANDLE heap, DWORD flags, const void* pointer)
{
    return RtlSizeHeap(heap, flags, pointer);
}

DWORD WINAPI GetProcessHeaps(DWORD capacity, HANDLE* heaps)
{
    return RtlGetProcessHeaps(capacity, heaps);
}

void* memcpy(void* destination, const void* source, size_t length)
{
    unsigned char* out = destination;
    const unsigned char* in = source;
    for (size_t index = 0; index < length; ++index) out[index] = in[index];
    return destination;
}
void* memmove(void* destination, const void* source, size_t length)
{
    unsigned char* out = destination;
    const unsigned char* in = source;
    if ((ULONG_PTR)out <= (ULONG_PTR)in) {
        for (size_t i = 0; i < length; ++i) out[i] = in[i];
    } else {
        while (length) {
            --length;
            out[length] = in[length];
        }
    }
    return destination;
}
void* memset(void* destination, int value, size_t length)
{
    unsigned char* out = destination;
    for (size_t index = 0; index < length; ++index) out[index] = (unsigned char)value;
    return destination;
}
