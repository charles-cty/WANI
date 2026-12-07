/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_WINE_DEBUG_H
#define WANI_WINE_DEBUG_H

#include <wine/debug.h>

/* SDK builds have no Wine debug channel sink. Keep this policy local to WANI. */
#undef __WINE_GET_DEBUGGING_ERR
#define __WINE_GET_DEBUGGING_ERR(channel) 0

#endif
