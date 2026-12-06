/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include "wani-sdk.h"

static _Thread_local uint32_t* selected_storage;

uint32_t* wani_swap_last_error_storage(uint32_t* storage)
{
    uint32_t* previous = selected_storage;
    selected_storage = storage;
    return previous;
}

DWORD WINAPI GetLastError(void)
{
    return selected_storage ? *selected_storage : NtCurrentTeb()->LastErrorValue;
}

void WINAPI SetLastError(DWORD error)
{
    if (selected_storage) *selected_storage = error;
    else NtCurrentTeb()->LastErrorValue = error;
}
