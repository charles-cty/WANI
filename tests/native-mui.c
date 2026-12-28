/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>

static BOOL equal(const WCHAR* left, const WCHAR* right)
{
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}
static BOOL bytes_equal(const char* left, const char* right)
{
    while (*left && *left == *right) { ++left; ++right; }
    return *left == *right;
}
static __declspec(noinline) HMODULE load_fixture(const WCHAR* name)
{
    WCHAR path[1024];
    const DWORD units = GetModuleFileNameW(NULL, path, ARRAYSIZE(path));
    if (!units || units >= ARRAYSIZE(path)) return NULL;
    unsigned base = 0;
    for (unsigned i = 0; i < units; ++i) if (path[i] == '\\' || path[i] == '/') base = i + 1;
    unsigned i = 0;
    do {
        if (base + i >= ARRAYSIZE(path)) return NULL;
        path[base + i] = name[i];
    } while (name[i++]);
    return LoadLibraryW(path);
}
static int check_language(HMODULE module, WORD language, const WCHAR* text, const char* bytes)
{
    WCHAR buffer[64];
    const ULONG_PTR arguments[] = {(ULONG_PTR)L"insert"};
    SetLastError(0x1234);
    HRSRC resource = FindResourceExW(module, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(7), language);
    if (!resource || GetLastError() != 0x1234 || !bytes_equal(LockResource(LoadResource(module, resource)), bytes)) return 1;
    if (SizeofResource(module, resource) < 6) return 2;
    if (!FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY,
        module, 0x7001, language, buffer, ARRAYSIZE(buffer), (va_list*)arguments)) return 3;
    WCHAR expected[64];
    unsigned i = 0;
    while (text[i]) { expected[i] = text[i]; ++i; }
    const WCHAR suffix[] = L" insert\r\n";
    for (unsigned j = 0; j < ARRAYSIZE(suffix); ++j) expected[i + j] = suffix[j];
    if (!equal(buffer, expected)) return 4;
    resource = FindResourceExW(module, L"NAMED", L"VALUE", language);
    if (!resource || !bytes_equal(LockResource(LoadResource(module, resource)), bytes)) return 5;
    return 0;
}

int pe_start(void)
{
    HMODULE module = load_fixture(L"valid.dll");
    if (!module) return 10;
    int result = check_language(module, 0x409, L"English", "English");
    if (result) return 20 + result;
    result = check_language(module, 0x40c, L"French", "French");
    if (result) return 30 + result;
    ULONG count;
    if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"fr-FR\0", &count)) return 40;
    WCHAR buffer[64];
    if (!LoadStringW(module, 42, buffer, ARRAYSIZE(buffer)) || !equal(buffer, L"French")) return 41;
    result = check_language(module, 0, L"French", "French");
    if (result) return 42 + result;
    if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"de-DE\0", &count)) return 50;
    if (!LoadStringW(module, 42, buffer, ARRAYSIZE(buffer)) || !equal(buffer, L"English")) return 51;
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(99));
    if (!resource || !bytes_equal(LockResource(LoadResource(module, resource)), "neutral")) return 52;
    /* An explicit unavailable language must not select an unrelated satellite. */
    if (FindResourceExW(module, MAKEINTRESOURCEW(6), MAKEINTRESOURCEW(3), 0x411)) return 53;
    if (!SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, L"en-US\0", &count)) return 54;
    HMODULE serviced = load_fixture(L"service.dll");
    if (!serviced || check_language(serviced, 0x409, L"English", "English")) return 55;
    const WCHAR* rejected[] = {L"missing.dll", L"checksum.dll",
        L"truncated.dll", L"config.dll", L"unlisted.dll"};
    for (unsigned i = 0; i < ARRAYSIZE(rejected); ++i) {
        HMODULE image = load_fixture(rejected[i]);
        if (!image) return 60 + i;
        if (LoadStringW(image, 42, buffer, ARRAYSIZE(buffer))) return 70 + i;
        if (!FreeLibrary(image)) return 80 + i;
    }
    /* Resources returned from a satellite remain valid while the owner is loaded. */
    for (unsigned i = 0; i < 100; ++i) {
        result = check_language(module, i & 1 ? 0x409 : 0x40c,
            i & 1 ? L"English" : L"French", i & 1 ? "English" : "French");
        if (result) return 90 + result;
    }
    return FreeLibrary(module) ? 0 : 100;
}
