#include <windows.h>
#include <wtsapi32.h>

int main(void)
{
    HMODULE library = LoadLibraryW(L"wtsapi32.dll");
    if (!library) return 1;
    BOOL (WINAPI* query)(HANDLE, DWORD, WTS_INFO_CLASS, WCHAR**, DWORD*) =
        (void*)GetProcAddress(library, "WTSQuerySessionInformationW");
    void (WINAPI* release)(void*) = (void*)GetProcAddress(library, "WTSFreeMemory");
    if (!query || !release) return 2;
    const DWORD sessions[] = {42, WTS_CURRENT_SESSION};
    for (unsigned index = 0; index < ARRAYSIZE(sessions); ++index) {
        WCHAR* buffer = NULL;
        DWORD bytes = 0;
        if (!query(WTS_CURRENT_SERVER_HANDLE, sessions[index], (WTS_INFO_CLASS)25, &buffer, &bytes)) return 3;
        if (!buffer || bytes != 232) return 4;
        const DWORD* fields = (const DWORD*)buffer;
        const DWORD expected = sessions[index] == WTS_CURRENT_SESSION ? 1 : sessions[index];
        const BOOL valid = fields[0] == 1 && fields[2] == expected && fields[3] == WTSActive && fields[4] == 1;
        release(buffer);
        if (!valid) return 5;
    }
    FreeLibrary(library);
    return 0;
}
