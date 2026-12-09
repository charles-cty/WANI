/* SPDX-License-Identifier: Apache-2.0 */
/* Public declarations used by the PE ABI adapter and SDK export discovery. */
#ifdef WANI_PE_TRANSLATE_TYPES
/* Bit-field records become opaque in Zig's C importer. The SDK C build checks
 * their assertions; the bridge does not instantiate those opaque records. */
#define _Static_assert(expression, message)
#endif
#include "wine-host.h"
#include "pe.h"
#include "windows.h"
#include "winnls.h"
#include "wincon.h"
#include "bcrypt.h"
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <wchar.h>
#include <ctype.h>
#include <string.h>
#include <signal.h>

/* Exported by the SDK's bcryptprimitives implementation. */
BOOL WINAPI ProcessPrng(unsigned char*, SIZE_T);
