/* SPDX-License-Identifier: Apache-2.0 */
#include "execution.h"
#include "pe.h"
#include "nls-profile.h"
#include "common/native_bridge.h"

extern void* wani_native_tls_base(void);

#define WANI_TEB_FIELD(name, offset, bytes) \
    _Static_assert(offsetof(TEB, name) == offset && sizeof(((TEB*)0)->name) == bytes, "Native TEB " #name);
#include "common/native_teb.inc"
#undef WANI_TEB_FIELD

void* wani_native_guest_teb(void) { return NtCurrentTeb(); }
void wani_native_api_set(void* schema) { NtCurrentTeb()->Peb->ApiSetMap = schema; }
BOOL wani_native_image_base(void* base, const WCHAR* image)
{
    PEB* peb = NtCurrentTeb()->Peb;
    RTL_USER_PROCESS_PARAMETERS* parameters = peb->ProcessParameters;
    peb->ImageBaseAddress = base;
    parameters->AllocationSize = parameters->Size = sizeof(*parameters);
    parameters->Flags |= PROCESS_PARAMS_FLAG_NORMALIZED;
    if (!RtlCreateUnicodeString(&parameters->ImagePathName, image) ||
        !RtlCreateUnicodeString(&parameters->CommandLine, GetCommandLineW())) return FALSE;
    return TRUE;
}

ULONG wani_native_register_module(void* base, ULONG size, const WCHAR* path)
{
    return wani_pe_register_image((uintptr_t)base, size, path);
}

/* The worker loader owns the SDK static TLS block. */
void wani_runtime_stack(TEB* teb, void** modules)
{
    wani_stack_bounds stack;
    wani_thread_stack_bounds(&stack);
    teb->Tib.StackBase = (void*)(uintptr_t)stack.top;
    teb->Tib.StackLimit = (void*)(uintptr_t)stack.limit;
    teb->DeallocationStack = (void*)(uintptr_t)stack.reservation;
    modules[0] = wani_native_tls_base();
}

void wani_runtime_init(void)
{
    static RTL_BITMAP tls_bitmap, expansion_bitmap;
    PEB* peb = NtCurrentTeb()->Peb;
    RtlInitializeBitMap(&tls_bitmap, peb->TlsBitmapBits, 64);
    RtlInitializeBitMap(&expansion_bitmap, peb->TlsExpansionBitmapBits, 1024);
    peb->TlsBitmap = &tls_bitmap;
    peb->TlsExpansionBitmap = &expansion_bitmap;
    wani_crt_initialize();
}
void wani_native_runtime_ready(void)
{
    extern void locale_init(void);
    locale_init();
}
void wani_runtime_ready(void) {}
void wani_runtime_detach(void) { wani_crt_thread_detach(); }

uint32_t wani_native_main(int (*application)(int, char**))
{
    extern void CDECL wani_native_version_init(const wani_os_version*);
    wani_native_version_init(&wani_machine_profile()->os);
    const int count = (int)wani_initialize_guest();
    const uint32_t result = application(count, wani_guest_arguments());
    extern int wani_native_pe_enabled(void);
    if (!wani_native_pe_enabled()) wani_finish_guest();
    return result;
}

void wani_runtime_thread_leave(void)
{
    extern void wani_native_thread_notifications(void);
    wani_native_thread_notifications();
}

EXCEPTION_DISPOSITION WINAPI __C_specific_handler(EXCEPTION_RECORD* record, void* frame,
    CONTEXT* context, DISPATCHER_CONTEXT* dispatch)
{
    extern EXCEPTION_DISPOSITION wani_native_seh(EXCEPTION_RECORD*, void*, CONTEXT*, DISPATCHER_CONTEXT*);
    return wani_native_seh(record, frame, context, dispatch);
}

static uint32_t CDECL native_bridge_system_info(uint32_t kind, uint32_t query,
    void* buffer, uint32_t capacity, uint32_t* required)
{
    return wani_system_info(kind, query, buffer, capacity, required);
}

static uint32_t CDECL native_bridge_firmware_type(uint32_t* type)
{
    const wani_machine* machine = wani_machine_profile();
    if (machine->firmware_error) return machine->firmware_error;
    *type = machine->firmware_type;
    return 0;
}

void* CDECL wani_native_bridge(uint32_t id)
{
    extern uint32_t wani_thread_start(uint32_t, uintptr_t);
    extern const char* wani_native_sdk_identity(void);
    extern NTSTATUS WINAPI wani_native_console_start(void);
    extern DWORD WINAPI wani_get_console_title(void*, DWORD, DWORD);
    extern BOOL WINAPI wani_set_console_title(const void*, BOOL);
    extern BOOL WINAPI wani_native_computer_name(COMPUTER_NAME_FORMAT, WCHAR*, DWORD*);
    extern const WCHAR* WINAPI wani_native_user_name(void);
    extern EXCEPTION_DISPOSITION CDECL wani_native_exception_handler(PEXCEPTION_ROUTINE,
        EXCEPTION_RECORD*, void*, CONTEXT*, DISPATCHER_CONTEXT*);
    extern EXCEPTION_DISPOSITION CDECL wani_native_seh(EXCEPTION_RECORD*, void*, CONTEXT*, DISPATCHER_CONTEXT*);

    switch (id) {
    case WANI_BRIDGE_MAIN: return (void*)wani_native_main;
    case WANI_BRIDGE_THREAD_START: return (void*)wani_thread_start;
    case WANI_BRIDGE_GUEST_TEB: return (void*)wani_native_guest_teb;
    case WANI_BRIDGE_API_SET: return (void*)wani_native_api_set;
    case WANI_BRIDGE_RUNTIME_READY: return (void*)wani_native_runtime_ready;
    case WANI_BRIDGE_IMAGE_BASE: return (void*)wani_native_image_base;
    case WANI_BRIDGE_REGISTER_MODULE: return (void*)wani_native_register_module;
    case WANI_BRIDGE_FINISH_GUEST: return (void*)wani_finish_guest;
    case WANI_BRIDGE_SDK_IDENTITY: return (void*)wani_native_sdk_identity;
    case WANI_BRIDGE_CONSOLE_START: return (void*)wani_native_console_start;
    case WANI_BRIDGE_CREATE_FILE_W: return (void*)CreateFileW;
    case WANI_BRIDGE_READ_FILE: return (void*)ReadFile;
    case WANI_BRIDGE_CLOSE_HANDLE: return (void*)CloseHandle;
    case WANI_BRIDGE_GET_FILE_SIZE_EX: return (void*)GetFileSizeEx;
    case WANI_BRIDGE_GET_LAST_ERROR: return (void*)GetLastError;
    case WANI_BRIDGE_GET_DRIVE_TYPE_W: return (void*)GetDriveTypeW;
    case WANI_BRIDGE_GET_CONSOLE_TITLE: return (void*)wani_get_console_title;
    case WANI_BRIDGE_SET_CONSOLE_TITLE: return (void*)wani_set_console_title;
    case WANI_BRIDGE_COMPUTER_NAME: return (void*)wani_native_computer_name;
    case WANI_BRIDGE_USER_NAME: return (void*)wani_native_user_name;
    case WANI_BRIDGE_GET_DYNAMIC_TZ: return (void*)GetDynamicTimeZoneInformation;
    case WANI_BRIDGE_ENUM_DYNAMIC_TZ: return (void*)EnumDynamicTimeZoneInformation;
    case WANI_BRIDGE_GET_TZ_FOR_YEAR: return (void*)GetTimeZoneInformationForYear;
    case WANI_BRIDGE_GET_TZ_EFFECTIVE_YEARS: return (void*)GetDynamicTimeZoneInformationEffectiveYears;
    case WANI_BRIDGE_SYS_TO_TZ_LOCAL: return (void*)SystemTimeToTzSpecificLocalTime;
    case WANI_BRIDGE_TZ_LOCAL_TO_SYS: return (void*)TzSpecificLocalTimeToSystemTime;
    case WANI_BRIDGE_SYS_TO_TZ_LOCAL_EX: return (void*)SystemTimeToTzSpecificLocalTimeEx;
    case WANI_BRIDGE_TZ_LOCAL_TO_SYS_EX: return (void*)TzSpecificLocalTimeToSystemTimeEx;
    case WANI_BRIDGE_EXCEPTION_HANDLER: return (void*)wani_native_exception_handler;
    case WANI_BRIDGE_SEH: return (void*)wani_native_seh;
    case WANI_BRIDGE_MACHINE_PROFILE: return (void*)wani_machine_profile;
    case WANI_BRIDGE_SYSTEM_INFO: return (void*)native_bridge_system_info;
    case WANI_BRIDGE_FIRMWARE_TYPE: return (void*)native_bridge_firmware_type;
    default: return NULL;
    }
}
