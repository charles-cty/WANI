/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <wasm3.h>

#ifdef __cplusplus
extern "C" {
#endif

M3Result wani_m3_prepare(IM3Module module, size_t budget, IM3Function* main_function);
IM3Function wani_m3_import(IM3Module module, uint32_t index, M3ImportInfo* name);
M3Result wani_m3_link(IM3Module module, IM3Function function, M3RawCall call, const void* binding);
M3Result wani_m3_grow(IM3Module module, size_t bytes);

#ifdef __cplusplus
}
#endif
