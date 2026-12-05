/* SPDX-License-Identifier: Apache-2.0 */
void wani_diff_begin(void);
void wani_diff_end(void);
#ifdef WANI_DIFF_MAIN_VOID
int wani_diff_main(void);
#else
int wani_diff_main(int, char**);
#endif

int main(int argc, char** argv)
{
    wani_diff_begin();
#ifdef WANI_DIFF_MAIN_VOID
    (void)argc;
    (void)argv;
    int code = wani_diff_main();
#else
    int code = wani_diff_main(argc, argv);
#endif
    wani_diff_end();
    return code;
}
