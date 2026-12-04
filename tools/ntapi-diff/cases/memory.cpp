// SPDX-License-Identifier: Apache-2.0
#include <windows.h>

int main(int, char**)
{
    auto* page = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!page) return 1;
    page[15] = 71;
    DWORD prior = 0;
    if (!VirtualProtect(page, 4096, PAGE_READONLY, &prior)) return 2;
    if (prior != PAGE_READWRITE || page[15] != 71) return 3;
    if (!VirtualFree(page, 0, MEM_RELEASE)) return 4;
    return 0;
}
