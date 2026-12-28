/* SPDX-License-Identifier: Apache-2.0 */
int _fltused;
extern int main(int, char**);
#pragma section(".CRT$XCA", read)
#pragma section(".CRT$XCZ", read)
__declspec(allocate(".CRT$XCA")) static void (*constructors_begin[])(void) = {0};
__declspec(allocate(".CRT$XCZ")) static void (*constructors_end[])(void) = {0};
static int application_main(int count, char** arguments)
{
    for (void (**entry)(void) = constructors_begin + 1; entry < constructors_end; ++entry)
        if (*entry) (*entry)();
    return main(count, arguments);
}
__declspec(dllimport) void wani_run(int (*entry)(int, char**));

void wani_start(void)
{
    wani_run(application_main);
}
