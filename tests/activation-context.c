/* SPDX-License-Identifier: Apache-2.0 */
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include "win32-check.h"

typedef void (WINAPI* ReferenceContext)(void*);
typedef NTSTATUS (WINAPI* QueryContext)(ULONG, void*, void*, ULONG, void*, SIZE_T, SIZE_T*);
typedef NTSTATUS (WINAPI* FindContext)(ULONG, const GUID*, ULONG, const UNICODE_STRING*, void*);
typedef struct ContextBasic { HANDLE context; DWORD flags; } ContextBasic;

int main(int argc, char** argv)
{
    CHECK(argc == 2);
    WCHAR path[1024];
    CHECK(MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, path, ARRAYSIZE(path)));
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable:4191)
#endif
    ReferenceContext addref = (ReferenceContext)GetProcAddress(nt, "RtlAddRefActivationContext");
    ReferenceContext release = (ReferenceContext)GetProcAddress(nt, "RtlReleaseActivationContext");
    QueryContext query = (QueryContext)GetProcAddress(nt, "RtlQueryInformationActivationContext");
    FindContext find = (FindContext)GetProcAddress(nt, "RtlFindActivationContextSectionString");
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    CHECK(addref && release && query && find);
    ACTCTXW description = {0};
    description.cbSize = sizeof(description);
    description.lpSource = path;
    void* context = CreateActCtxW(&description);
    CHECK(context != INVALID_HANDLE_VALUE);
    addref(context);
    release(context);
    ContextBasic basic;
    SIZE_T required = 0;
    CHECK(query(QUERY_ACTCTX_FLAG_NO_ADDREF, context, NULL, 1, &basic, sizeof(basic) - 1, &required) == (NTSTATUS)0xc0000023);
    CHECK(required == sizeof(basic));
    CHECK(!query(QUERY_ACTCTX_FLAG_NO_ADDREF, context, NULL, 1, &basic, sizeof(basic), &required));
    CHECK(basic.context == context && !basic.flags);
    CHECK(query(0, context, NULL, 2, NULL, 0, &required) == (NTSTATUS)0xc0000023 && required);
    void* information = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, required);
    CHECK(information && !query(0, context, NULL, 2, information, required, &required));
    const ACTIVATION_CONTEXT_DETAILED_INFORMATION* details = information;
    CHECK(details->ulAssemblyCount == 1 && details->ulRootManifestPathChars && details->lpRootManifestPath);
    CHECK(HeapFree(GetProcessHeap(), 0, information));
    ULONG_PTR cookie;
    CHECK(ActivateActCtx(context, &cookie));
    CHECK(QueryActCtxW(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX | QUERY_ACTCTX_FLAG_NO_ADDREF,
        NULL, NULL, 1, &basic, sizeof(basic), NULL) && basic.context == context);
    UNICODE_STRING name = {30, 32, L"wani-widget.dll"};
    ACTCTX_SECTION_KEYED_DATA data = {0};
    data.cbSize = sizeof(data);
    CHECK(!find(FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX, NULL,
        ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, &name, &data));
    CHECK(data.hActCtx == context && data.lpData && data.ulLength && data.ulAssemblyRosterIndex == 1);
    release(data.hActCtx);
    name.Buffer = L"wani-missing.dll";
    name.Length = 32;
    name.MaximumLength = 34;
    CHECK(find(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, &name, &data) == (NTSTATUS)0xc0150008);
    CHECK(DeactivateActCtx(0, cookie));
#ifdef __wasm__
    CHECK(QueryActCtxW(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX | QUERY_ACTCTX_FLAG_NO_ADDREF,
        NULL, NULL, 1, &basic, sizeof(basic), NULL) && !basic.context);
#endif
    release(context);
    return 0;
}
