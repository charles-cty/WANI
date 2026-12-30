#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct MachineFileId {
    ULONGLONG VolumeSerialNumber;
    BYTE FileId[16];
} MachineFileId;

int main(int argc, char** argv)
{
    if (argc < 2) return 1;
    FILETIME idle, kernel, user;
    if (!GetSystemTimes(&idle, &kernel, &user)) return 29;
    if (!strcmp(argv[1], "default")) {
        return GetSystemDefaultLCID() == 0x0409 && GetUserDefaultLCID() == 0x0409 &&
            GetACP() == 1252 && GetOEMCP() == 437 ? 0 : 20;
    }
    const UINT page = (UINT)strtoul(argv[1], NULL, 10);
    if (GetSystemDefaultLCID() != 0x0804) return 21;
    if (GetUserDefaultLCID() != 0x0407) return 22;
    if (GetACP() != page) return 23;
    if (GetOEMCP() != page) return 24;
    if (GetUserDefaultUILanguage() != 0x0411) return 25;
    WCHAR text[128];
    if (!GetUserDefaultLocaleName(text, 128) || wcscmp(text, L"de-DE")) return 3;
    if (!GetSystemDefaultLocaleName(text, 128) || wcscmp(text, L"zh-CN")) return 4;
    if (!GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT, LOCALE_SDECIMAL, text, 128) || wcscmp(text, L",")) return 5;
    if (!SetThreadLocale(0x0411) || GetThreadLocale() != 0x0411) return 6;
    const char japanese[] = "\x82\xa0";
    if (MultiByteToWideChar(CP_THREAD_ACP, 0, japanese, 2, text, 128) != 1 || text[0] != 0x3042) return 7;
    DYNAMIC_TIME_ZONE_INFORMATION zone;
    if (GetDynamicTimeZoneInformation(&zone) == TIME_ZONE_ID_INVALID || zone.Bias || wcscmp(zone.TimeZoneKeyName, L"UTC")) return 8;
    const FILETIME utc = {1234, 0x01da0000};
    FILETIME local;
    if (!FileTimeToLocalFileTime(&utc, &local) || memcmp(&utc, &local, sizeof(utc))) return 13;
    TIME_ZONE_INFORMATION year;
    if (!GetTimeZoneInformationForYear(2024, NULL, &year) || year.Bias) return 14;
    const SYSTEMTIME calendar = {2024, 7, 1, 15, 12, 34, 56, 0};
    SYSTEMTIME converted;
    if (!SystemTimeToTzSpecificLocalTimeEx(NULL, &calendar, &converted) ||
        converted.wHour != calendar.wHour || converted.wDay != calendar.wDay) return 15;
    const HANDLE file = CreateFileW(L"C:\\data", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 9;
    MachineFileId identity;
    BY_HANDLE_FILE_INFORMATION summary;
    DWORD serial;
    if (!GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity)) ||
        !GetFileInformationByHandle(file, &summary) ||
        !GetVolumeInformationW(L"C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0) ||
        serial != (DWORD)identity.VolumeSerialNumber || serial != summary.dwVolumeSerialNumber) return 10;
    if (!GetFinalPathNameByHandleW(file, text, 128, VOLUME_NAME_GUID)) return 11;
    const HANDLE reopened = CreateFileW(text, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    MachineFileId again;
    if (reopened == INVALID_HANDLE_VALUE || !GetFileInformationByHandleEx(reopened, FileIdInfo, &again, sizeof(again)) ||
        memcmp(&identity, &again, sizeof(identity))) return 12;
    CloseHandle(reopened);
    CloseHandle(file);
    puts("Machine guest tests passed");
    return 0;
}
