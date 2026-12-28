/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "wine-host.h"

void wani_runtime_stack(TEB* teb, void** modules);
void wani_runtime_init(void);
void wani_runtime_ready(void);
void wani_runtime_detach(void);

void wani_runtime_thread_leave(void);
