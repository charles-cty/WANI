/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <wani-sdk.h>

static DWORD WINAPI storage_thread(void* argument)
{
    (void)argument;
    if (wani_swap_last_error_storage(NULL) || GetLastError() != 0) return 1;
    uint32_t own = 0x55u;
    if (wani_swap_last_error_storage(&own) || GetLastError() != 0x55u) return 2;
    SetLastError(0x66u);
    if (own != 0x66u || wani_swap_last_error_storage(NULL) != &own) return 3;
    return GetLastError() != 0;
}

uint32_t wani_main(void)
{
    if (wani_initialize_guest() != 1 || !wani_guest_arguments()[0] ||
        wani_guest_arguments()[1]) return 1;
    SetLastError(0xfedcba98u);
    if (wani_initialize_guest() != 1 || GetLastError() != 0xfedcba98u) return 2;
    uint32_t first = 0x81234567u, second = 0x1234u;
    uint32_t* previous = wani_swap_last_error_storage(&first);
    if (previous || GetLastError() != first) return 3;
    SetLastError(0x9abcdef0u);
    if (first != 0x9abcdef0u) return 4;
    first = 0x76543210u;
    if (GetLastError() != first) return 5;
    if (wani_swap_last_error_storage(&second) != &first || GetLastError() != second) return 6;
    SetLastError(0x89u);
    if (second != 0x89u || first != 0x76543210u) return 7;
    if (wani_swap_last_error_storage(&first) != &second || GetLastError() != first) return 8;
    if (CloseHandle((HANDLE)(uintptr_t)0x12345678u) || first != ERROR_INVALID_HANDLE ||
        GetLastError() != ERROR_INVALID_HANDLE) return 13;
    first = 0x76543210u;
    HANDLE worker = CreateThread(NULL, 0, storage_thread, NULL, 0, NULL);
    if (!worker || WaitForSingleObject(worker, INFINITE) != WAIT_OBJECT_0) return 10;
    DWORD result;
    if (!GetExitCodeThread(worker, &result) || result || !CloseHandle(worker)) return 11;
    if (first != 0x76543210u || GetLastError() != first) return 12;
    if (wani_swap_last_error_storage(previous) != &first || GetLastError() != 0xfedcba98u) return 9;
    return 0;
}
