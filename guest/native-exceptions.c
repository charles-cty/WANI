/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

/* Native register contexts use the host unwinder with guest callbacks. */
void WINAPI RtlRaiseException(EXCEPTION_RECORD* record)
{
    extern void wani_native_raise_record(EXCEPTION_RECORD*);
    wani_native_raise_record(record);
}

void WINAPI RtlCaptureContext(CONTEXT* context)
{
    extern void wani_native_capture_context(CONTEXT*);
    wani_native_capture_context(context);
}
PRUNTIME_FUNCTION WINAPI RtlLookupFunctionEntry(ULONG_PTR pc, ULONG_PTR* base, UNWIND_HISTORY_TABLE* history)
{
    extern PRUNTIME_FUNCTION wani_native_lookup_function(ULONG_PTR, ULONG_PTR*, UNWIND_HISTORY_TABLE*);
    return wani_native_lookup_function(pc, base, history);
}
PEXCEPTION_ROUTINE WINAPI RtlVirtualUnwind(ULONG type, ULONG_PTR base, ULONG_PTR pc, RUNTIME_FUNCTION* function,
    CONTEXT* context, void** data, ULONG_PTR* frame, KNONVOLATILE_CONTEXT_POINTERS* pointers)
{
    extern PEXCEPTION_ROUTINE wani_native_virtual_unwind(ULONG, ULONG_PTR, ULONG_PTR, RUNTIME_FUNCTION*,
        CONTEXT*, void**, ULONG_PTR*, KNONVOLATILE_CONTEXT_POINTERS*);
    return wani_native_virtual_unwind(type, base, pc, function, context, data, frame, pointers);
}
void WINAPI RtlUnwindEx(void* frame, void* target, EXCEPTION_RECORD* record, void* result,
    CONTEXT* context, UNWIND_HISTORY_TABLE* history)
{
    extern void wani_native_unwind(void*, void*, EXCEPTION_RECORD*, void*, CONTEXT*, UNWIND_HISTORY_TABLE*);
    wani_native_unwind(frame, target, record, result, context, history);
}
void WINAPI RtlUnwind(void* frame, void* target, EXCEPTION_RECORD* record, void* result)
{
    CONTEXT context;
    RtlUnwindEx(frame, target, record, result, &context, NULL);
}
void* WINAPI RtlPcToFileHeader(void* pc, void** base)
{
    MEMORY_IMAGE_INFORMATION info;
    *base = wani_image_snapshot(pc, &info, NULL) ? NULL : info.ImageBase;
    return *base;
}
static LPTOP_LEVEL_EXCEPTION_FILTER unhandled_filter;
LPTOP_LEVEL_EXCEPTION_FILTER WINAPI SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER filter)
{
    return __atomic_exchange_n(&unhandled_filter, filter, __ATOMIC_ACQ_REL);
}
LONG WINAPI UnhandledExceptionFilter(EXCEPTION_POINTERS* exception)
{
    const LPTOP_LEVEL_EXCEPTION_FILTER filter = __atomic_load_n(&unhandled_filter, __ATOMIC_ACQUIRE);
    return filter ? filter(exception) : EXCEPTION_EXECUTE_HANDLER;
}
