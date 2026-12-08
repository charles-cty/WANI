/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_PE_H
#define WANI_PE_H
#include <stdint.h>

typedef uint32_t (*wani_pe_callback)(void* context, uint64_t address,
    const uint64_t* arguments, const uint8_t* widths, uint32_t count, uint64_t* result);
typedef struct {
    uint32_t version;
    uint32_t address_bits;
    void* context;
    wani_pe_callback callback;
    uint32_t callback_status;
} wani_pe_context;

/* Process-lifetime executor. Each asynchronous event gets fresh machine state
 * on the calling guest control thread. thread_enter installs per-thread code
 * bindings and TEB state; thread_leave releases them after the handler chain. */
typedef struct {
    uint32_t version, address_bits;
    void* context;
    uint32_t (*thread_enter)(void* process, void** thread);
    wani_pe_callback invoke;
    void (*thread_leave)(void* thread);
} wani_pe_control_executor;
uint32_t wani_pe_register_control_executor(const wani_pe_control_executor* executor);
uint32_t wani_pe_register_image(uint64_t base, uint64_t bytes, const uint16_t* path);
uint32_t wani_pe_unregister_image(uint64_t base);
void wani_pe_shutdown_controls(void);

uint64_t wani_pe_abi(void);
uint32_t wani_pe_invoke(wani_pe_context* context, uint32_t id,
    const uint64_t* arguments, uint32_t count, uint64_t* result);
/* File helpers return zero on success and a Win32 error on failure.
 * wani_pe_open_file returns a handle, or UINT64_MAX on failure. */
uint64_t wani_pe_open_file(const uint16_t* path);
uint32_t wani_pe_file_size(uint64_t handle, uint64_t* size);
uint32_t wani_pe_read_file(uint64_t handle, void* bytes, uint32_t capacity, uint32_t* actual);
uint32_t wani_pe_close_file(uint64_t handle);
#endif
