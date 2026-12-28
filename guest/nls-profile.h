/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_NLS_PROFILE_H
#define WANI_NLS_PROFILE_H

#include "common/machine.h"
const wani_machine* wani_machine_profile(void);
void wani_nls_code_pages(unsigned* ansi, unsigned* oem);

#define WANI_DEFAULT_LOCALE (wani_machine_profile()->user_lcid)
#define WANI_DEFAULT_LOCALE_NAME ((const WCHAR*)wani_machine_profile()->user_locale)
#define WANI_SYSTEM_LOCALE (wani_machine_profile()->system_lcid)
#define WANI_SYSTEM_LOCALE_NAME ((const WCHAR*)wani_machine_profile()->system_locale)
#define WANI_ANSI_CODE_PAGE (wani_machine_profile()->ansi_code_page)
#define WANI_OEM_CODE_PAGE (wani_machine_profile()->oem_code_page)

#endif
