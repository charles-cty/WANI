# WANI bootstrap ABI, appended to Wine's ntdll specification.
@ cdecl wani_native_main(ptr)
@ cdecl wani_thread_start(ptr ptr)
@ cdecl wani_native_guest_teb()
@ cdecl wani_native_api_set(ptr)
@ cdecl wani_native_runtime_ready()
@ cdecl wani_native_image_base(ptr ptr)
@ cdecl wani_native_register_module(ptr long ptr)
@ cdecl wani_finish_guest()
@ cdecl wani_native_sdk_identity()
@ stdcall wani_native_console_start()
@ stdcall wani_native_CreateFileW(ptr long long ptr long long ptr) guest_CreateFileW
@ stdcall wani_native_ReadFile(ptr ptr long ptr ptr) guest_ReadFile
@ stdcall wani_native_CloseHandle(ptr) guest_CloseHandle
@ stdcall wani_native_GetFileSizeEx(ptr ptr) guest_GetFileSizeEx
@ stdcall wani_native_GetLastError() guest_GetLastError
@ stdcall wani_native_GetDriveTypeW(ptr) guest_GetDriveTypeW
@ stdcall wani_native_GetConsoleTitle(ptr long long) wani_get_console_title
@ stdcall wani_native_SetConsoleTitle(ptr long) wani_set_console_title
@ stdcall wani_native_computer_name(long ptr ptr)
@ stdcall wani_native_GetDynamicTimeZoneInformation(ptr) guest_GetDynamicTimeZoneInformation
@ stdcall wani_native_EnumDynamicTimeZoneInformation(long ptr) guest_EnumDynamicTimeZoneInformation
@ stdcall wani_native_GetTimeZoneInformationForYear(long ptr ptr) guest_GetTimeZoneInformationForYear
@ stdcall wani_native_GetDynamicTimeZoneInformationEffectiveYears(ptr ptr ptr) guest_GetDynamicTimeZoneInformationEffectiveYears
@ stdcall wani_native_SystemTimeToTzSpecificLocalTime(ptr ptr ptr) guest_SystemTimeToTzSpecificLocalTime
@ stdcall wani_native_TzSpecificLocalTimeToSystemTime(ptr ptr ptr) guest_TzSpecificLocalTimeToSystemTime
@ stdcall wani_native_SystemTimeToTzSpecificLocalTimeEx(ptr ptr ptr) guest_SystemTimeToTzSpecificLocalTimeEx
@ stdcall wani_native_TzSpecificLocalTimeToSystemTimeEx(ptr ptr ptr) guest_TzSpecificLocalTimeToSystemTimeEx
