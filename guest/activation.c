/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"

HANDLE WINAPI CreateActCtxW(const ACTCTXW* description)
{
    struct _ACTIVATION_CONTEXT* context;
    return set_ntstatus(RtlCreateActivationContext(&context, description)) ? context : INVALID_HANDLE_VALUE;
}

void WINAPI AddRefActCtx(HANDLE context) { RtlAddRefActivationContext(context); }
void WINAPI ReleaseActCtx(HANDLE context) { RtlReleaseActivationContext(context); }
BOOL WINAPI ActivateActCtx(HANDLE context, ULONG_PTR* cookie)
{
    return set_ntstatus(RtlActivateActivationContext(0, context, cookie));
}
BOOL WINAPI DeactivateActCtx(DWORD flags, ULONG_PTR cookie)
{
    RtlDeactivateActivationContext(flags, cookie);
    return TRUE;
}
BOOL WINAPI QueryActCtxW(DWORD flags, HANDLE context, void* subinstance,
    ULONG kind, void* output, SIZE_T bytes, SIZE_T* required)
{
    return set_ntstatus(RtlQueryInformationActivationContext(flags, context, subinstance, kind, output, bytes, required));
}
BOOL WINAPI FindActCtxSectionStringW(DWORD flags, const GUID* extension, ULONG section,
    const WCHAR* key, ACTCTX_SECTION_KEYED_DATA* output)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, key);
    return set_ntstatus(RtlFindActivationContextSectionString(flags, extension, section, &name, output));
}

