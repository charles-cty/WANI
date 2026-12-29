/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

typedef struct VirtualWtsInfoExLevel1 {
    DWORD SessionId;
    DWORD SessionState;
    LONG SessionFlags;
    WCHAR WinStationName[33];
    WCHAR UserName[21];
    WCHAR DomainName[18];
    int64_t LogonTime;
    int64_t ConnectTime;
    int64_t DisconnectTime;
    int64_t LastInputTime;
    int64_t CurrentTime;
    DWORD IncomingBytes;
    DWORD OutgoingBytes;
    DWORD IncomingFrames;
    DWORD OutgoingFrames;
    DWORD IncomingCompressedBytes;
    DWORD OutgoingCompressedBytes;
} VirtualWtsInfoExLevel1;

typedef struct VirtualWtsInfoEx {
    DWORD Level;
    union {
        VirtualWtsInfoExLevel1 WTSInfoExLevel1;
    } Data;
} VirtualWtsInfoEx;

_Static_assert(sizeof(VirtualWtsInfoEx) == 232, "WTSINFOEXW x64 size");
_Static_assert(offsetof(VirtualWtsInfoEx, Data) == 8, "WTSINFOEXW x64 data offset");
_Static_assert(offsetof(VirtualWtsInfoExLevel1, SessionFlags) == 8, "WTSINFOEX_LEVEL1_W flags offset");

DLL_EXPORT BOOL WINAPI WTSQuerySessionInformationW(HANDLE server, DWORD session_id, ULONG info_class,
    LPWSTR* buffer, DWORD* bytes)
{
    (void)server;
    if (!buffer || !bytes) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const wani_machine* machine = vdll_machine();
    if (info_class == 16) { /* WTSClientProtocolType: 0 = console */
        USHORT* out = (USHORT*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(USHORT));
        if (!out) return FALSE;
        *out = 0;
        *buffer = (LPWSTR)out;
        *bytes = sizeof(USHORT);
        return TRUE;
    }
    if (info_class == 8) { /* WTSConnectState: 0 = WTSActive */
        DWORD* out = (DWORD*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DWORD));
        if (!out) return FALSE;
        *out = 0;
        *buffer = (LPWSTR)out;
        *bytes = sizeof(DWORD);
        return TRUE;
    }
    if (info_class == 25) { /* WTSSessionInfoEx */
        VirtualWtsInfoEx* out = (VirtualWtsInfoEx*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*out));
        if (!out) return FALSE;
        out->Level = 1;
        out->Data.WTSInfoExLevel1.SessionId = session_id == 0xffffffffu ? 1u : session_id;
        out->Data.WTSInfoExLevel1.SessionState = 0;
        out->Data.WTSInfoExLevel1.SessionFlags = 1;
        *buffer = (LPWSTR)out;
        *bytes = (DWORD)sizeof(*out);
        return TRUE;
    }
    if (info_class == 5 || info_class == 7) { /* WTSUserName / WTSDomainName */
        const WCHAR* src = info_class == 5
            ? (machine && machine->user_name[0] ? (const WCHAR*)machine->user_name : L"User")
            : (machine && machine->computer_name[0] ? (const WCHAR*)machine->computer_name : L"WORKSTATION");
        const size_t len = vdll_wcslen(src) + 1;
        WCHAR* out = (WCHAR*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len * sizeof(WCHAR));
        if (!out) return FALSE;
        vdll_copy(out, src, len * sizeof(WCHAR));
        *buffer = out;
        *bytes = (DWORD)(len * sizeof(WCHAR));
        return TRUE;
    }
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

DLL_EXPORT void WINAPI WTSFreeMemory(void* memory)
{
    if (memory) HeapFree(GetProcessHeap(), 0, memory);
}
