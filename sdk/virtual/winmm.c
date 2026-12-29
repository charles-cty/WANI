/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

DLL_EXPORT UINT WINAPI waveOutGetNumDevs(void)
{
    const wani_machine* machine = vdll_machine();
    return machine ? machine->audio_devs : 1u;
}
