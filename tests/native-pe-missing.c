/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
int pe_start(void)
{
    return MessageBoxW(NULL, L"WANI must reject this unsupported Wine export", L"WANI", MB_OK);
}
