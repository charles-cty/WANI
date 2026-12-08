// SPDX-License-Identifier: Apache-2.0
#include <windows.h>
#include <filesystem>
#include <fstream>

int wmain(int argc, wchar_t** argv)
{
    if (argc != 5) return 2;
    unsigned char byte;
    DWORD read;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &read, nullptr) || read != 1) return 3;
    std::ofstream(std::filesystem::path(argv[3]) / "compiler-started", std::ios::binary) << GetCurrentProcessId();
    for (;;) Sleep(10);
}
