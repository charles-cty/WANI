// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>
#include "common/guest_abi.h"

namespace wani {
// NTSTATUS and an operation-specific count or guest handle, as in the guest ABI.
// I/O counts cannot exceed the supplied buffer. Failed reads and writes have a
// zero count; directory STATUS_BUFFER_OVERFLOW can return a partial record.
struct FileResult {
    std::uint32_t status = WANI_STATUS_SUCCESS;
    std::uint32_t value = 0;
};
}
