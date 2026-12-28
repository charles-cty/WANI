// SPDX-License-Identifier: Apache-2.0
#include "native_context.hpp"
#include <windows.h>
#include <intrin.h>
#include <cstring>

namespace {
// Offsets are checked against Wine's x64 TEB in guest/native-entry.c.
struct View {
#define WANI_TEB_FIELD(name, offset, bytes) unsigned char name[bytes];
#include "common/native_teb.inc"
#undef WANI_TEB_FIELD
};
thread_local View host_view{}, guest_view{};
thread_local bool prepared = false, guest = false;

void read(void* teb, View& view)
{
#define WANI_TEB_FIELD(name, offset, bytes) memcpy(view.name, static_cast<unsigned char*>(teb) + offset, bytes);
#include "common/native_teb.inc"
#undef WANI_TEB_FIELD
}
void write(void* teb, const View& view)
{
#define WANI_TEB_FIELD(name, offset, bytes) memcpy(static_cast<unsigned char*>(teb) + offset, view.name, bytes);
#include "common/native_teb.inc"
#undef WANI_TEB_FIELD
}
void switch_view(bool target)
{
    auto* teb = reinterpret_cast<void*>(__readgsqword(0x30));
    read(teb, guest ? guest_view : host_view);
    write(teb, target ? guest_view : host_view);
    guest = target;
}
}

namespace wani::host::native {
HostScope::HostScope() : changed_(guest) { if (changed_) switch_view(false); }
HostScope::~HostScope() { if (changed_) switch_view(true); }
GuestScope::GuestScope() : changed_(prepared && !guest) { if (changed_) switch_view(true); }
GuestScope::~GuestScope() { if (changed_) switch_view(false); }
void prepare_thread(void* teb, void** tls)
{
    if (guest || prepared) __fastfail(7);
    read(teb, guest_view);
    if (tls) memcpy(guest_view.ThreadLocalStoragePointer, &tls, sizeof(tls));
    prepared = true;
}
void clear_thread()
{
    if (guest) switch_view(false);
    prepared = false;
}
}

extern "C" void* wani_native_current_teb()
{
    return guest ? reinterpret_cast<void*>(__readgsqword(0x30)) : nullptr;
}

extern "C" EXCEPTION_DISPOSITION __cdecl __C_specific_handler(EXCEPTION_RECORD*, void*, CONTEXT*, DISPATCHER_CONTEXT*);
extern "C" EXCEPTION_DISPOSITION wani_native_exception_handler(PEXCEPTION_ROUTINE handler,
    EXCEPTION_RECORD* record, void* frame, CONTEXT* context, DISPATCHER_CONTEXT* dispatch)
{
    const wani::host::native::GuestScope guest;
    return handler(record, frame, context, dispatch);
}
extern "C" EXCEPTION_DISPOSITION wani_native_seh(EXCEPTION_RECORD* record, void* frame,
    CONTEXT* context, DISPATCHER_CONTEXT* dispatch)
{
    const wani::host::native::GuestScope guest;
    return __C_specific_handler(record, frame, context, dispatch);
}
extern "C" void wani_native_raise_exception(DWORD code, DWORD flags, DWORD count, const ULONG_PTR* arguments)
{
    const wani::host::native::HostScope host;
    RaiseException(code, flags, count, arguments);
}
extern "C" void wani_native_raise_record(EXCEPTION_RECORD* record)
{
    const wani::host::native::HostScope host;
    RtlRaiseException(record);
}
extern "C" __declspec(noreturn) void wani_native_raise_status(LONG status)
{
    wani_native_raise_exception(status, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    __fastfail(7);
}

extern "C" void wani_native_capture_context(CONTEXT* context) { RtlCaptureContext(context); }
extern "C" PRUNTIME_FUNCTION wani_native_lookup_function(DWORD64 pc, DWORD64* base, UNWIND_HISTORY_TABLE* history)
{
    const wani::host::native::HostScope host;
    return RtlLookupFunctionEntry(pc, base, history);
}
extern "C" PEXCEPTION_ROUTINE wani_native_virtual_unwind(DWORD type, DWORD64 base, DWORD64 pc,
    RUNTIME_FUNCTION* function, CONTEXT* context, void** data, DWORD64* frame, KNONVOLATILE_CONTEXT_POINTERS* pointers)
{
    const wani::host::native::HostScope host;
    return RtlVirtualUnwind(type, base, pc, function, context, data, frame, pointers);
}
extern "C" void wani_native_unwind(void* frame, void* target, EXCEPTION_RECORD* record, void* result,
    CONTEXT* context, UNWIND_HISTORY_TABLE* history)
{
    const wani::host::native::HostScope host;
    RtlUnwindEx(frame, target, record, result, context, history);
}
extern "C" LONG NTAPI NtContinue(CONTEXT*, BOOLEAN);
extern "C" LONG wani_native_continue(CONTEXT* context, BOOLEAN alertable)
{
    // Context restoration continues guest execution with the guest TEB active.
    return NtContinue(context, alertable);
}
