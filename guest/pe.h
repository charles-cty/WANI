/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_PE_H
#define WANI_PE_H
#include <stdint.h>
#include "crt-domain.h"

struct _exception;
typedef uint32_t (*wani_pe_callback)(void* context, uint64_t address,
    const uint64_t* arguments, const uint8_t* widths, uint32_t count, uint64_t* result);
typedef struct {
    uint32_t address_bits;
    void* context;
    wani_pe_callback callback;
    uint32_t callback_status;
    uint32_t (*invalid_parameter)(void* context, const uint64_t* arguments);
    uint32_t crt_domain;
    uint32_t (*read_memory)(void* context, uint64_t address, void* bytes, uint32_t count);
    uint32_t (*write_memory)(void* context, uint64_t address, const void* bytes, uint32_t count);
    /* The executor copies this SDK record into guest memory at the guest width. */
    uint32_t (*math_error)(void* context, struct _exception* error, int* handled);
} wani_pe_context;
wani_pe_context* wani_pe_select_context(wani_pe_context* context);

uint64_t wani_pe_vfprintf(wani_pe_context*, const uint64_t* arguments, int wide, int mode);
uint64_t wani_pe_vsscanf(wani_pe_context*, const uint64_t* arguments, int wide);
uint64_t wani_pe_vsprintf(wani_pe_context*, const uint64_t* arguments, int wide, int secure);

/* Process-lifetime executor. Each asynchronous event gets fresh machine state
 * on the calling guest control thread. thread_enter installs per-thread code
 * bindings and TEB state; thread_leave releases them after the handler chain. */
typedef struct {
    uint32_t address_bits;
    void* context;
    uint32_t (*thread_enter)(void* process, void** thread);
    wani_pe_callback invoke;
    void (*thread_leave)(void* thread);
    uint32_t (*signal)(void* thread, uint32_t number, uint32_t* handled);
    uint32_t (*worker)(void* process, uint64_t entry, uint64_t argument);
} wani_pe_control_executor;
uint32_t wani_pe_register_control_executor(const wani_pe_control_executor* executor);
uint32_t wani_pe_register_image(uint64_t base, uint64_t bytes, const uint16_t* path);
uint32_t wani_pe_unregister_image(uint64_t base);
void wani_pe_shutdown_controls(void);
/* Count application threads independently of console dispatcher threads. */
uint32_t wani_pe_complete_thread(void);

uint64_t wani_pe_abi(void);
/* UINT32_MAX means that the symbol is absent from this PE catalog. */
uint32_t wani_pe_find_export(const char* library, const char* name, uint32_t address_bits);
/* Opaque PE32 handles preserve identity independently of SDK pointer width. */
uint64_t wani_pe_decode_handle(uint32_t address_bits, uint64_t value);
uint32_t wani_pe_encode_handle(uint32_t address_bits, uint64_t value, uint64_t* result);
uint32_t wani_pe_invoke(wani_pe_context* context, uint32_t id,
    const uint64_t* arguments, uint32_t count, uint64_t* result);
/* File helpers return zero on success and a Win32 error on failure.
 * wani_pe_open_file returns a handle, or UINT64_MAX on failure. */
uint64_t wani_pe_open_file(const uint16_t* path);
uint32_t wani_pe_file_size(uint64_t handle, uint64_t* size);
uint32_t wani_pe_read_file(uint64_t handle, void* bytes, uint32_t capacity, uint32_t* actual);
uint32_t wani_pe_close_file(uint64_t handle);
#endif
