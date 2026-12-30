/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT UINT WINAPI waveOutGetNumDevs(void)
{
    const wani_machine* machine = vdll_machine();
    if (!machine || machine->audio_error) {
        SetLastError(machine ? machine->audio_error : ERROR_NOT_SUPPORTED);
        return 0;
    }
    return machine->audio_devs;
}
