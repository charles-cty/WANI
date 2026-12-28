#include <windows.h>
#include <winternl.h>
#include <string.h>
#include <wchar.h>

typedef DWORD (WINAPI* TitleW)(WCHAR*, DWORD);
typedef DWORD (WINAPI* TitleA)(char*, DWORD);
typedef LONG (WINAPI* DeviceIo)(HANDLE, HANDLE, void*, void*, IO_STATUS_BLOCK*, ULONG, void*, ULONG, void*, ULONG);
typedef LONG (WINAPI* OpenNativeFile)(HANDLE*, ACCESS_MASK, OBJECT_ATTRIBUTES*, IO_STATUS_BLOCK*, ULONG, ULONG);

static int emit(const void* data, DWORD bytes)
{
    DWORD written;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), data, bytes, &written, NULL) && written == bytes;
}

static int snapshot(void)
{
    WCHAR saved[1024];
    if (!GetConsoleTitleW(saved, ARRAYSIZE(saved))) return 1;
    const WCHAR* titles[] = {L"WANI title", L"WANI \x03a9\x4e2d", L""};
    const DWORD capacities[] = {0, 1, 2, 5, 32, 128};
    TitleW wide[] = {GetConsoleTitleW, GetConsoleOriginalTitleW};
    TitleA ansi[] = {GetConsoleTitleA, GetConsoleOriginalTitleA};
    int result = 0;
    for (unsigned title_index = 0; title_index < ARRAYSIZE(titles) && !result; ++title_index) {
        SetLastError(0x1234);
        if (!SetConsoleTitleW(titles[title_index])) { result = 2; break; }
        if (GetLastError() != 0x1234) { result = 36; break; }
        for (unsigned kind = 0; kind < ARRAYSIZE(wide) && !result; ++kind) {
            for (unsigned index = 0; index < ARRAYSIZE(capacities) && !result; ++index) {
                WCHAR buffer[128];
                memset(buffer, '?', sizeof(buffer));
                SetLastError(0x1234);
                DWORD count = wide[kind](buffer, capacities[index]);
                DWORD record[] = {count, GetLastError()};
                if (!emit(record, sizeof(record)) || !emit(buffer, sizeof(buffer))) { result = 3; break; }
                char narrow[128];
                memset(narrow, '?', sizeof(narrow));
                SetLastError(0x1234);
                count = ansi[kind](narrow, capacities[index]);
                record[0] = count;
                record[1] = GetLastError();
                if (!emit(record, sizeof(record)) || !emit(narrow, sizeof(narrow))) result = 4;
            }
        }
    }
    SetLastError(0x1234);
    if (!SetConsoleTitleA("WANI ANSI") || GetLastError() != 0x1234) result = 5;
    WCHAR converted[32];
    if (GetConsoleTitleW(converted, ARRAYSIZE(converted)) != 9 || wcscmp(converted, L"WANI ANSI")) result = 6;
    if (!SetConsoleTitleW(saved)) result = 7;
    return result;
}

static int no_console(void)
{
    WCHAR title[32];
    SetLastError(0);
    const DWORD length = GetConsoleTitleW(title, ARRAYSIZE(title));
    const DWORD error = GetLastError();
    if (length || error != ERROR_INVALID_HANDLE) return 10;
    const BOOL changed = SetConsoleTitleW(L"denied");
    if (changed || GetLastError() != ERROR_INVALID_HANDLE) return 11;
    return 0;
}

static int launch_child(const WCHAR* command, DWORD flags)
{
    WCHAR arguments[128];
    wcscpy_s(arguments, ARRAYSIZE(arguments), command);
    STARTUPINFOW startup = {sizeof(startup)};
    PROCESS_INFORMATION child;
    WCHAR image[1024];
    if (!GetModuleFileNameW(NULL, image, ARRAYSIZE(image))) return 12;
    if (!CreateProcessW(image, arguments, NULL, NULL, FALSE,
        flags, NULL, NULL, &startup, &child)) return 12;
    DWORD code = 1;
    if (WaitForSingleObject(child.hProcess, 10000) || !GetExitCodeProcess(child.hProcess, &code)) code = 13;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return code;
}

static int shared_child(void)
{
    WCHAR saved[1024], original[1024] = {0}, after[1024] = {0};
    GetConsoleTitleW(saved, ARRAYSIZE(saved));
    GetConsoleOriginalTitleW(original, ARRAYSIZE(original));
    int result = launch_child(L"native-console-title.exe child", 0);
    if (!result && (GetConsoleTitleW(after, ARRAYSIZE(after)) != 16 || wcscmp(after, L"WANI child title"))) result = 14;
    if (!result) result = launch_child(L"native-console-title.exe child-detached", DETACHED_PROCESS);
    if (!result) result = launch_child(L"native-console-title.exe child-detached", CREATE_NO_WINDOW);
    GetConsoleOriginalTitleW(after, ARRAYSIZE(after));
    if (!result && wcscmp(after, original)) result = 15;
    GetConsoleTitleW(after, ARRAYSIZE(after));
    if (!result && wcscmp(after, L"WANI child title")) result = 16;
    SetConsoleTitleW(saved);
    return result;
}

static int ioctl_titles(void)
{
    HMODULE native = GetModuleHandleW(L"ntdll.dll");
    DeviceIo control = (DeviceIo)GetProcAddress(native, "NtDeviceIoControlFile");
    OpenNativeFile open_file = (OpenNativeFile)GetProcAddress(native, "NtOpenFile");
    WCHAR path[] = L"\\Device\\ConDrv";
    UNICODE_STRING name = {(USHORT)(sizeof(path) - 2), sizeof(path), path};
    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), NULL, &name, 0x40, NULL, NULL};
    IO_STATUS_BLOCK io;
    HANDLE handle;
    if (open_file(&handle, 0x12019f, &attributes, &io, 3, 0x20)) return 20;
    WCHAR saved[1024];
    GetConsoleTitleW(saved, ARRAYSIZE(saved));
    WCHAR wanted[] = L"WANI IOCTL";
    int result = 0;
    if (control(handle, NULL, NULL, NULL, &io, 0x508048, wanted, sizeof(wanted) - 2, NULL, 0)) result = 21;
    struct { ULONG length; WCHAR text[64]; } reply;
    BOOL current = TRUE;
    if (!result && (control(handle, NULL, NULL, NULL, &io, 0x504044, &current, sizeof(current), &reply, sizeof(reply)) ||
        reply.length != ARRAYSIZE(wanted) - 1 || memcmp(reply.text, wanted, sizeof(wanted) - 2))) result = 22;
    WCHAR original[1024] = {0};
    const DWORD original_length = GetConsoleOriginalTitleW(original, ARRAYSIZE(original));
    current = FALSE;
    if (!result && (control(handle, NULL, NULL, NULL, &io, 0x504044, &current, sizeof(current), &reply, sizeof(reply)) ||
        reply.length != original_length || memcmp(reply.text, original,
            (original_length < ARRAYSIZE(reply.text) - 1 ? original_length : ARRAYSIZE(reply.text) - 1) * sizeof(WCHAR)))) result = 35;
    current = TRUE;
    typedef struct { ULONG bytes; void* data; } Buffer;
    struct { HANDLE client; ULONG inputs, outputs; Buffer buffers[3]; } message;
    struct { ULONG code, size; BYTE flags; } set = {0x2000015, 1, 1};
    BYTE set_result;
    message.client = NULL;
    message.inputs = 2;
    message.outputs = 1;
    message.buffers[0] = (Buffer){9, &set};
    message.buffers[1] = (Buffer){sizeof(wanted) - 2, wanted};
    message.buffers[2] = (Buffer){1, &set_result};
    if (!result && control(handle, NULL, NULL, NULL, &io, 0x500016, &message, sizeof(message), NULL, 0)) result = 23;
    ULONG get[] = {0x2000014, 8, 0, 1};
    ULONG description[2];
    WCHAR text[64];
    message.inputs = 1;
    message.outputs = 2;
    message.buffers[0] = (Buffer){sizeof(get), get};
    message.buffers[1] = (Buffer){sizeof(description), description};
    message.buffers[2] = (Buffer){sizeof(text), text};
    if (!result && (control(handle, NULL, NULL, NULL, &io, 0x500016, &message, sizeof(message), NULL, 0) ||
        description[0] != sizeof(wanted) - 2 || wcscmp(text, wanted))) result = 24;
    HANDLE duplicate;
    if (!DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) result = 25;
    else {
        CloseHandle(handle);
        handle = duplicate;
        if (control(handle, NULL, NULL, NULL, &io, 0x504044, &current, sizeof(current), &reply, sizeof(reply))) result = 26;
    }
    CloseHandle(handle);
    if (control(handle, NULL, NULL, NULL, &io, 0x504044, &current, sizeof(current), &reply, sizeof(reply)) != (LONG)0xc0000008) result = 27;
    if (open_file(&handle, 0x100001, &attributes, &io, 3, 0x20)) result = 28;
    else {
        if (control(handle, NULL, NULL, NULL, &io, 0x508048, wanted, sizeof(wanted) - 2, NULL, 0) != (LONG)0xc0000022) result = 29;
        message.inputs = 2;
        message.outputs = 1;
        message.buffers[0] = (Buffer){9, &set};
        message.buffers[1] = (Buffer){sizeof(wanted) - 2, wanted};
        message.buffers[2] = (Buffer){1, &set_result};
        if (control(handle, NULL, NULL, NULL, &io, 0x500016, &message, sizeof(message), NULL, 0) != (LONG)0xc0000022) result = 30;
        CloseHandle(handle);
    }
    SetConsoleTitleW(saved);
    return result;
}

int main(void)
{
    const WCHAR* command = GetCommandLineW();
    if (wcsstr(command, L" child-detached") || wcsstr(command, L" detached")) return no_console();
    if (wcsstr(command, L" child")) return SetConsoleTitleW(L"WANI child title") ? 0 : 31;
    if (wcsstr(command, L" parent")) return shared_child();
    if (wcsstr(command, L" ioctl")) return ioctl_titles();
    if (wcsstr(command, L" basic")) {
        WCHAR title[1024];
        if (!GetConsoleTitleW(title, ARRAYSIZE(title))) return 32;
        return SetConsoleTitleW(title) ? 0 : 33;
    }
    return snapshot();
}
