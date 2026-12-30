/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <errno.h>
#include <float.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <process.h>
#include <signal.h>
_Static_assert(sizeof(sig_atomic_t) == sizeof(int), "Signal atomic type must use the Windows int width");
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#ifdef __wasm__
#include <wani-sdk.h>
#include <crt-domain.h>
#endif

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "CRT check failed at %d: %s\n", __LINE__, #condition); return __LINE__; } } while (0)

_Static_assert(sizeof(DWORD) == 4 && sizeof(LONG) == 4 && sizeof(WCHAR) == 2,
    "Windows interface types have fixed widths");
_Static_assert(sizeof(INT64) == 8 && sizeof(UINT64) == 8 && sizeof(ULONG_PTR) == sizeof(void*),
    "Windows wide integers and pointer integers retain their widths");
#if defined(__wasm64__) && !defined(__WANI_LLP64__)
_Static_assert(sizeof(long) == 8 && sizeof(void*) == 8, "wasm64 uses the LP64 C data model");
#else
_Static_assert(sizeof(long) == 4, "wasm32 and native Windows use 32-bit C long");
#endif
#ifdef __WANI_LLP64__
_Static_assert(sizeof(void*) == 8 && sizeof(size_t) == 8, "LLP64 retains 64-bit addresses and sizes");
#endif

static int c_variadic_check(int guard, ...)
{
    va_list arguments;
    va_start(arguments, guard);
    const int prefix = va_arg(arguments, int);
    const unsigned long error = va_arg(arguments, unsigned long);
    const char* function = va_arg(arguments, const char*);
    const char* path = va_arg(arguments, const char*);
    const unsigned long boundary = va_arg(arguments, unsigned long);
    const int suffix = va_arg(arguments, int);
    va_end(arguments);
    return guard == 19 && prefix == -17 && error == 50 &&
        !strcmp(function, "mapping") && !strcmp(path, "file.bin") &&
        boundary == (unsigned long)0x80000001u && suffix == 73;
}

static int data_model_checks(void)
{
    const DWORD error = ERROR_NOT_SUPPORTED;
    CHECK(c_variadic_check(19, -17, (unsigned long)error, "mapping", "file.bin",
        (unsigned long)0x80000001u, 73));
#ifdef __WANI_LLP64__
    CHECK(c_variadic_check(19, -17, error, "mapping", "file.bin", (DWORD)0x80000001u, 73));
#endif
    char text[128];
    CHECK(snprintf(text, sizeof(text), "%u:%s:%d:%llu", (unsigned)error, "mapping", -17,
        (unsigned long long)0x100000001ULL) == 25);
    CHECK(!strcmp(text, "50:mapping:-17:4294967297"));
    WCHAR message[128];
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, error, 0, message, 128, NULL) > 0);
    return 0;
}

static char* constructor_data;
static int constructor_count;
#ifndef _MSC_VER
__attribute__((constructor))
#endif
static void initialize_test(void)
{
    ++constructor_count;
    constructor_data = malloc(16);
    if (constructor_data) strcpy(constructor_data, "initialized");
}
#ifdef _MSC_VER
#pragma section(".CRT$XCU", read)
__declspec(allocate(".CRT$XCU")) static void (CDECL* constructor_entry)(void) = initialize_test;
#endif

static int compare_int(const void* left, const void* right)
{
    const int a = *(const int*)left, b = *(const int*)right;
    return (a > b) - (a < b);
}

static int memory_checks(void)
{
    unsigned char reference[1024], actual[1024];
    for (unsigned i = 0; i < sizeof(reference); ++i) reference[i] = (unsigned char)(i * 37 + 11);
    for (unsigned length = 0; length <= 511; length += 7) {
        memcpy(actual, reference, sizeof(actual));
        memmove(actual + 3, actual + 1, length);
        CHECK(!memcmp(actual + 3, reference + 1, length));
        memcpy(actual, reference, sizeof(actual));
        memmove(actual + 1, actual + 3, length);
        CHECK(!memcmp(actual + 1, reference + 3, length));
    }
    for (unsigned cycle = 1; cycle <= 127; ++cycle) {
        const size_t size = cycle * 31;
        unsigned char* allocation = calloc(size, 1);
        CHECK(allocation);
        for (size_t i = 0; i < size; ++i) CHECK(!allocation[i]);
        for (size_t i = 0; i < size; ++i) allocation[i] = (unsigned char)(i + cycle);
        unsigned char* grown = realloc(allocation, size + 4097);
        CHECK(grown);
        for (size_t i = 0; i < size; ++i) CHECK(grown[i] == (unsigned char)(i + cycle));
        unsigned char* shrunk = realloc(grown, size / 2 + 1);
        CHECK(shrunk);
        for (size_t i = 0; i < size / 2 + 1; ++i) CHECK(shrunk[i] == (unsigned char)(i + cycle));
        free(shrunk);
    }
    volatile size_t excessive = (size_t)-1;
    errno = 0;
    CHECK(!calloc(excessive, 2) && errno == ENOMEM);
    char* block = malloc(29);
    CHECK(block);
    memset(block, 0x53, 29);
    CHECK(!realloc(block, excessive));
    for (unsigned i = 0; i < 29; ++i) CHECK(block[i] == 0x53);
    free(block);
    void* aligned = _aligned_malloc(113, 64);
    CHECK(aligned && !((uintptr_t)aligned & 63));
    _aligned_free(aligned);
    free(NULL);
    return 0;
}

static int string_checks(void)
{
    char text[80], *end;
    char image[512], short_image[2];
    CHECK(GetModuleFileNameA(NULL, image, sizeof(image)) > 2);
    CHECK(!strchr(image, '/'));
    CHECK(GetModuleFileNameA(NULL, short_image, sizeof(short_image)) == sizeof(short_image) &&
        short_image[0] == image[0] && !short_image[1] && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(strlen("a\0bc") == 1 && strcmp("abc", "abd") < 0);
    CHECK(snprintf(text, sizeof(text), "%s:%d:%.3f", "CRT", -73, 1.25) == 13);
    CHECK(!strcmp(text, "CRT:-73:1.250"));
    char short_text[4] = {1, 1, 1, 1};
    CHECK(snprintf(short_text, sizeof(short_text), "%s", "ABCDE") == 5);
    CHECK(!memcmp(short_text, "ABC\0", 4));
    CHECK(strtol("-123x", &end, 10) == -123 && *end == 'x');
    errno = 0;
    CHECK(strtol("2147483648", &end, 10) == 2147483647L && errno == ERANGE);
    CHECK(fabs(strtod("1.25z", &end) - 1.25) < 1e-12 && *end == 'z');
    int integer = 0; double value = 0;
    CHECK(sscanf("-19 2.75", "%d %lf", &integer, &value) == 2 && integer == -19 && value == 2.75);
    CHECK(snprintf(text, sizeof(text), "%.2Lf %d", 1.25L, -19) == 8 && !strcmp(text, "1.25 -19"));
    long double extended = 0;
    CHECK(sscanf("2.75 -17", "%Lf %d", &extended, &integer) == 2 && extended == 2.75L && integer == -17);
    int numbers[] = {19, -7, 0, 19, 4};
    const int expected[] = {-7, 0, 4, 19, 19};
    qsort(numbers, 5, sizeof(int), compare_int);
    CHECK(!memcmp(numbers, expected, sizeof(numbers)));
    const int key = 4;
    CHECK(bsearch(&key, numbers, 5, sizeof(int), compare_int) == numbers + 2);
    WCHAR wide[32];
    CHECK(swprintf(wide, 32, L"%ls:%d", L"wide", 17) == 7 && !wcscmp(wide, L"wide:17"));
    CHECK(wcslen(L"a\u03a9") == 2 && wcschr(L"abc", L'b'));
    CHECK(sqrt(81.0) == 9.0 && fabs(sin(0.5) - 0.479425538604203) < 1e-12);
    CHECK(fabs(pow(1.5, 3.0) - 3.375) < 1e-12 && fabs(log(exp(0.75)) - 0.75) < 1e-12);
    return 0;
}

static int file_checks(void)
{
    FILE* file = fopen("output\\crt.bin", "w+b");
    CHECK(file);
    const unsigned char data[] = {0, 0xff, 13, 10, 0x80, 7};
    CHECK(fwrite(data, 1, sizeof(data), file) == sizeof(data));
    CHECK(!fflush(file) && ftell(file) == (long)sizeof(data));
    CHECK(!fseek(file, 2, SEEK_SET) && fgetc(file) == 13);
    CHECK(ungetc(23, file) == 23 && fgetc(file) == 23);
    CHECK(!fseek(file, 0, SEEK_SET));
    unsigned char readback[16];
    CHECK(fread(readback, 1, sizeof(readback), file) == sizeof(data));
    CHECK(!memcmp(readback, data, sizeof(data)) && feof(file) && !ferror(file));
    clearerr(file);
    CHECK(!feof(file) && !fclose(file));
    file = fopen("output\\crt.bin", "r+b");
    CHECK(file && fread(readback, 1, sizeof(readback), file) == sizeof(data));
    CHECK(!memcmp(readback, data, sizeof(data)) && !fseek(file, 1, SEEK_SET));
    CHECK(fputc(0x53, file) == 0x53 && !fclose(file));
    file = fopen("output\\crt.bin", "rb");
    CHECK(file && fread(readback, 1, sizeof(readback), file) == sizeof(data));
    CHECK(readback[0] == data[0] && readback[1] == 0x53 && readback[5] == data[5] && !fclose(file));
    file = fopen("output\\crt.bin", "r+b");
    CHECK(file && !fseek(file, 1, SEEK_SET) && fputc(data[1], file) == data[1] && !fclose(file));
    file = fopen("output\\crt-text.txt", "w");
    CHECK(file && fputs("a\nb\n", file) >= 0 && !fclose(file));
    file = fopen("output\\crt-text.txt", "rb");
    CHECK(file);
    const size_t text_bytes = fread(readback, 1, sizeof(readback), file);
    if (text_bytes != 6) fprintf(stderr, "Text file read: %zu bytes, errno %d, eof %d, error %d\n",
        text_bytes, errno, feof(file), ferror(file));
    CHECK(text_bytes == 6);
    CHECK(!memcmp(readback, "a\r\nb\r\n", 6) && !fclose(file));
    file = fopen("output\\crt-text.txt", "r");
    CHECK(file);
    char tiny[2];
    CHECK(!setvbuf(file, tiny, _IOFBF, sizeof(tiny)));
    CHECK(fgetc(file) == 'a' && fgetc(file) == '\n' && fgetc(file) == 'b' && fgetc(file) == '\n');
    CHECK(fgetc(file) == EOF && feof(file) && !fclose(file));
    errno = 0;
    CHECK(!fopen("output\\missing-file", "r") && errno == ENOENT);
    return 0;
}

static unsigned CDECL crt_thread(void* argument)
{
    const int expected = *(int*)argument;
    if (errno) return 1;
    errno = expected;
    char* memory = malloc(131);
    if (!memory) return 2;
    strcpy(memory, "thread");
    const int equal = !strcmp(memory, "thread");
    free(memory);
    return !equal || errno != expected;
}

static void CDECL detached_crt_thread(void* argument)
{
    volatile LONG* completed = argument;
    char* memory = malloc(97);
    const LONG result = memory && !errno ? 1 : 2;
    free(memory);
    InterlockedExchange(completed, result);
}

static unsigned CDECL floating_thread(void* argument)
{
    (void)argument;
    if ((_controlfp(0, 0) & _MCW_RC) != _RC_NEAR) return 21;
    _controlfp(_RC_UP, _MCW_RC);
    return 13;
}

static int floating_checks(void)
{
    _fpreset();
    const unsigned initial = _controlfp(0, 0);
    CHECK((initial & (_MCW_EM | _MCW_RC)) == _MCW_EM);
    const unsigned rounding[] = {_RC_DOWN, _RC_UP, _RC_CHOP, _RC_NEAR};
    unsigned current;
    for (unsigned index = 0; index < 4; ++index) {
        CHECK(!_controlfp_s(&current, rounding[index], _MCW_RC));
        CHECK(current == ((initial & ~_MCW_RC) | rounding[index]));
        CHECK(_controlfp(0, 0) == current);
    }
    CHECK(!_controlfp_s(&current, _PC_24, _MCW_PC));
#ifdef _WIN64
    CHECK((current & _MCW_PC) == 0);
#else
    CHECK((current & _MCW_PC) == _PC_24);
#endif
    _fpreset();
#ifdef __wasm__
    wani_crt_float_state raw = {0x27f, 0x12, 0x1f85, sizeof(void*) * 8};
    wani_crt_float_state* previous = wani_crt_float_select(&raw);
    CHECK(_statusfp() == (sizeof(void*) == 4 ?
        (_SW_DENORMAL | _SW_UNDERFLOW | _SW_INVALID | _SW_ZERODIVIDE) :
        (_SW_INVALID | _SW_ZERODIVIDE)));
    CHECK(_clearfp() != 0 && !_statusfp());
    CHECK(raw.x87_status == (sizeof(void*) == 4 ? 0 : 0x12));
    CHECK(raw.mxcsr == 0x1f80);
    const unsigned exceptions[] = {
        _SW_INVALID, _SW_DENORMAL, _SW_ZERODIVIDE, _SW_OVERFLOW, _SW_UNDERFLOW, _SW_INEXACT
    };
    for (unsigned bits = 0; bits < 64; ++bits) {
        unsigned expected = 0;
        for (unsigned bit = 0; bit < 6; ++bit)
            if (bits & (1u << bit)) expected |= exceptions[bit];
        raw.x87_status = 0;
        raw.mxcsr = 0x1f80 | bits;
        CHECK(_statusfp() == expected && _clearfp() == expected && !_statusfp());
        if (sizeof(void*) == 4) {
            raw.x87_status = bits;
            CHECK(_statusfp() == expected && _clearfp() == expected && !_statusfp());
        }
    }
    wani_crt_float_select(previous);
#endif
    CHECK(!_statusfp() && !_clearfp());
    _controlfp(_RC_DOWN, _MCW_RC);
    HANDLE thread = (HANDLE)_beginthreadex(NULL, 0, floating_thread, NULL, 0, NULL);
    DWORD code;
    CHECK(thread && WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeThread(thread, &code) && code == 13 && CloseHandle(thread));
    CHECK((_controlfp(0, 0) & _MCW_RC) == _RC_DOWN);
    _fpreset();
    CHECK(_controlfp(0, 0) == initial);
    return 0;
}

static int thread_checks(void)
{
    errno = EDOM;
    int first = EILSEQ, second = ERANGE;
    HANDLE a = (HANDLE)_beginthreadex(NULL, 0, crt_thread, &first, 0, NULL);
    HANDLE b = (HANDLE)_beginthreadex(NULL, 0, crt_thread, &second, 0, NULL);
    CHECK(a && b);
    CHECK(WaitForSingleObject(a, INFINITE) == WAIT_OBJECT_0 && WaitForSingleObject(b, INFINITE) == WAIT_OBJECT_0);
    DWORD code;
    CHECK(GetExitCodeThread(a, &code) && !code && GetExitCodeThread(b, &code) && !code);
    CHECK(CloseHandle(a) && CloseHandle(b) && errno == EDOM);
    for (unsigned cycle = 0; cycle < 4; ++cycle) {
        volatile LONG completed = 0;
        CHECK(_beginthread(detached_crt_thread, 0, (void*)&completed) != (uintptr_t)-1);
        while (!InterlockedCompareExchange(&completed, 0, 0)) SwitchToThread();
        CHECK(completed == 1 && errno == EDOM);
    }
    return 0;
}

static int locale_checks(void)
{
    CHECK(setlocale(LC_ALL, "C"));
    CHECK(!strcmp(localeconv()->decimal_point, "."));
    CHECK(setlocale(LC_NUMERIC, "de-DE"));
    CHECK(!strcmp(localeconv()->decimal_point, ","));
    char* end;
    CHECK(strtod("1,25!", &end) == 1.25 && *end == '!');
    CHECK(setlocale(LC_NUMERIC, "German_Germany.1252") && !strcmp(localeconv()->decimal_point, ","));
    CHECK(setlocale(LC_ALL, "C"));
    WCHAR wide[8]; char narrow[8];
    CHECK(MultiByteToWideChar(1252, 0, "\x80", 1, wide, 8) == 1 && wide[0] == 0x20ac);
    CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, 1, narrow, 8, NULL, NULL) == 3);
    CHECK(!memcmp(narrow, "\xe2\x82\xac", 3));
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, "\xc0\x80", 2, wide, 8) == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION);
    return 0;
}

static int received_signal, signal_count, signal_context_clear;
#ifdef __wasm__
int CDECL _XcptFilter(LONG, EXCEPTION_POINTERS*);
static DWORD WINAPI signal_thread(void* context)
{
    (void)context;
    return signal(SIGILL, SIG_DFL) == SIG_DFL ? 13 : 14;
}
#endif

static void CDECL signal_handler(int number)
{
    received_signal = number;
    ++signal_count;
    signal_context_clear = *__pxcptinfoptrs() == NULL;
}

static int signal_checks(void)
{
    CHECK(signal(SIGTERM, signal_handler) == SIG_DFL);
    CHECK(!raise(SIGTERM) && received_signal == SIGTERM && signal_count == 1);
    CHECK(signal(SIGTERM, SIG_IGN) == SIG_DFL);
    CHECK(!raise(SIGTERM) && !raise(SIGTERM) && signal_count == 1);
    CHECK(signal(SIGTERM, SIG_DFL) == SIG_IGN);
    CHECK(signal(SIGILL, signal_handler) == SIG_DFL);
#ifdef __wasm__
    HANDLE thread = CreateThread(NULL, 0, signal_thread, NULL, 0, NULL);
    DWORD code;
    CHECK(thread && WaitForSingleObject(thread, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeThread(thread, &code) && code == 13 && CloseHandle(thread));
    void** context = __pxcptinfoptrs();
    void* previous = *context;
    *context = (void*)(uintptr_t)0x1234;
#endif
    CHECK(!raise(SIGILL) && received_signal == SIGILL && signal_count == 2 && signal_context_clear);
#ifdef __wasm__
    CHECK(*context == (void*)(uintptr_t)0x1234);
    *context = previous;
    CHECK(signal(-1, signal_handler) == SIG_ERR && raise(-1) == -1);
#endif
#ifdef __wasm__
    /* Preserve Wine's explicit fault-signal reset rule. */
    CHECK(signal(SIGILL, SIG_DFL) == SIG_DFL);
    CHECK(signal(SIGILL, SIG_IGN) == SIG_DFL);
    CHECK(_XcptFilter(EXCEPTION_ILLEGAL_INSTRUCTION, NULL) == EXCEPTION_CONTINUE_EXECUTION);
    CHECK(_XcptFilter(EXCEPTION_PRIV_INSTRUCTION, NULL) == EXCEPTION_CONTINUE_EXECUTION);
    CHECK(signal(SIGILL, SIG_DFL) == SIG_IGN);
#else
    signal(SIGILL, SIG_DFL);
#endif
    return 0;
}

#ifdef __wasm__
static int version_checks(void)
{
    OSVERSIONINFOW basic = {.dwOSVersionInfoSize = sizeof(basic)};
    OSVERSIONINFOEXW extended = {.dwOSVersionInfoSize = sizeof(extended)};
    OSVERSIONINFOEXA narrow = {.dwOSVersionInfoSize = sizeof(narrow)};
    CHECK(GetVersionExW(&basic) && GetVersionExW((OSVERSIONINFOW*)&extended));
    CHECK(GetVersionExA((OSVERSIONINFOA*)&narrow));
    CHECK(basic.dwMajorVersion >= 6 && basic.dwPlatformId == VER_PLATFORM_WIN32_NT);
    CHECK(extended.dwMajorVersion == basic.dwMajorVersion && narrow.dwMajorVersion == basic.dwMajorVersion);
    CHECK(extended.dwMinorVersion == basic.dwMinorVersion && narrow.dwMinorVersion == basic.dwMinorVersion);
    CHECK(extended.dwBuildNumber == basic.dwBuildNumber && narrow.dwBuildNumber == basic.dwBuildNumber);
    CHECK(extended.wProductType == narrow.wProductType && extended.wProductType != 0);
    CHECK((GetVersion() & 0xff) == basic.dwMajorVersion);
    memset(&basic, 0x53, sizeof(basic));
    basic.dwOSVersionInfoSize = sizeof(basic) - 1;
    const OSVERSIONINFOW before = basic;
    CHECK(!GetVersionExW(&basic) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(!memcmp(&basic, &before, sizeof(basic)));
    return 0;
}
#endif

static void exit_callback(void) { fputs("callback\n", stdout); }

int main(int argc, char** argv)
{
    CHECK(constructor_count == 1 && constructor_data && !strcmp(constructor_data, "initialized"));
#ifdef __wasm__
    CHECK(wani_initialize_guest() == (uint32_t)argc && constructor_count == 1);
#endif
    free(constructor_data);
    if (argc > 1) {
        CHECK(!atexit(exit_callback));
        CHECK(fputs("buffered\n", stdout) >= 0);
        if (!strcmp(argv[1], "exit")) exit(37);
        if (!strcmp(argv[1], "immediate")) _exit(41);
        if (!strcmp(argv[1], "signal-default")) raise(SIGTERM);
        if (!strcmp(argv[1], "signal-reset")) {
            CHECK(signal(SIGTERM, signal_handler) == SIG_DFL);
            CHECK(!raise(SIGTERM) && signal_count == 1);
            raise(SIGTERM);
            return 99;
        }
        return 43;
    }
    int result;
    if ((result = data_model_checks()) || (result = memory_checks()) || (result = string_checks()) || (result = file_checks()) ||
        (result = floating_checks()) || (result = thread_checks()) || (result = locale_checks()) || (result = signal_checks())) return result;
#ifdef __wasm__
    if ((result = version_checks())) return result;
#endif
    CHECK(time(NULL) > 1700000000);
    CHECK(puts("CRT checks passed") >= 0);
    return 0;
}
