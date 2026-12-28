/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "device.h"

/* The handle lock protects the queue and the state shared by handle aliases. */
typedef struct {
    struct GuestObject* object;
    uint32_t id;
} WaniReference;

typedef struct {
    WaniReference port;
    ULONG_PTR key;
    unsigned pending;
    uint32_t wait_id;
} WaniAsync;

typedef enum { AsyncRead, AsyncWrite, AsyncListen, AsyncControl, AsyncTransact, AsyncNullRead, AsyncNullWrite } WaniOperation;

NTSTATUS wani_reference(HANDLE, WaniObjectType, ACCESS_MASK, WaniReference*);
void wani_dereference(WaniReference);
void wani_count_io(BOOL, ULONG_PTR);
NTSTATUS wani_io_post(uint32_t, ULONG, const wani_completion*);
NTSTATUS wani_submit(WaniAsync*, uint32_t, BOOL, WaniOperation, HANDLE, PIO_APC_ROUTINE,
    void*, IO_STATUS_BLOCK*, void*, ULONG, uint64_t, BOOL, const DeviceControl*);
BOOL wani_cancel(WaniAsync*, IO_STATUS_BLOCK*, DWORD);
void wani_redirect(WaniAsync*, uint32_t, uint32_t);
void wani_async_close(WaniAsync*);
void wani_async_shutdown(void);
NTSTATUS wani_pipe_step(uint32_t, BOOL, void*, ULONG, ULONG_PTR*, DWORD);
NTSTATUS wani_pipe_listen(uint32_t);
void wani_pipe_abort(uint32_t, DWORD);
