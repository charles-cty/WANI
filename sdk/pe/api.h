/* SPDX-License-Identifier: Apache-2.0 */
/* Public declarations used by the PE ABI adapter and SDK export discovery. */
#ifdef WANI_PE_TRANSLATE_TYPES
/* Bit-field records become opaque in Zig's C importer. The SDK C build checks
 * their assertions; the bridge does not instantiate those opaque records. */
#define _Static_assert(expression, message)
#endif
#include "wine-host.h"
#include "wani-nt.h"
#include "pe.h"
#include "windows.h"
#include "winnls.h"
#include "wincon.h"
#include "bcrypt.h"
#include "shlwapi.h"
#include "pathcch.h"
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <float.h>
#include <wchar.h>
#include <ctype.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <locale.h>
#include <io.h>
#include <conio.h>
#include <direct.h>
#include <fcntl.h>
#include <malloc.h>
#include <process.h>
#include <corecrt_startup.h>
#include <new.h>
#include "crt-domain.h"

/* These x86 CRT declarations remain available in a wasm64 SDK for PE32. */
int CDECL __control87_2(unsigned, unsigned, unsigned*, unsigned*);
void CDECL _statusfp2(unsigned*, unsigned*);
int CDECL __stdio_common_vfprintf_p(unsigned __int64, FILE*, const char*, _locale_t, va_list);
int CDECL __stdio_common_vfwprintf_p(unsigned __int64, FILE*, const wchar_t*, _locale_t, va_list);

/* Wine implements both CRT app-type exports through this forwarding target. */
void CDECL __set_app_type(int);

typedef void (CDECL *wani_termination_handler)(void);
void CDECL terminate(void);
void CDECL unexpected(void);
wani_termination_handler CDECL set_terminate(wani_termination_handler);
wani_termination_handler CDECL _get_terminate(void);
wani_termination_handler CDECL set_unexpected(wani_termination_handler);
wani_termination_handler CDECL _get_unexpected(void);

/* Exported by the SDK's bcryptprimitives implementation. */
BOOL WINAPI ProcessPrng(unsigned char*, SIZE_T);
int CDECL _XcptFilter(NTSTATUS, EXCEPTION_POINTERS*);
int CDECL __CppXcptFilter(NTSTATUS, EXCEPTION_POINTERS*);
