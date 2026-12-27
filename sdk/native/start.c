/* SPDX-License-Identifier: Apache-2.0 */
extern int main(int, char**);
__declspec(dllimport) void wani_run(int (*entry)(int, char**));

void wani_start(void)
{
    wani_run(main);
}
