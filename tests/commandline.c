/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
static int equal(const char* left, const char* right)
{
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}
int main(int argc, char** argv)
{
    if (argc != 4 || !argv[0][0] || argv[argc] || !equal(argv[1], "") ||
        !equal(argv[2], "two words") || !equal(argv[3], "--option")) return 10;
    DWORD count;
    const unsigned char bytes[] = {0, 255, 'O', '\n'};
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes, sizeof(bytes), &count, NULL) || count != sizeof(bytes)) return 11;
    if (!WriteFile(GetStdHandle(STD_ERROR_HANDLE), "stderr", 6, &count, NULL) || count != 6) return 12;
    return 37;
}
