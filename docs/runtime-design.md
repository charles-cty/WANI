# Runtime contract

WANI runs wasm32 with standard linear memory and wasm64 with native addresses.
The [execution modes](execution-modes.md) define their memory capabilities and
worker dependencies. The `wani` command
is the per-session broker. It owns directory grants and file handles and
services guest filesystem operations through the versioned WANI imports.

The broker launches each worker with a fresh less-privileged AppContainer
(LPAC) identity and zero capabilities. It verifies the token before it resumes
the worker. Two directional pipe handles carry all broker requests and
responses. The broker gives the worker read access to the response pipe and
write access to the request pipe. It passes an empty native environment. The
guest environment is a separate broker-supplied block. A Job object enforces
the process count and memory limits, and a broker deadline terminates the Job.

Objects accessible to all restricted application packages are part of the
Windows LPAC environment. The `worker_sandbox` test checks access to that
class, access denials for private files and files granted to all application
packages, and isolation from the broker process.

The [host boundary](host-boundary.md) sits half a level above NTAPI. It keeps NT
semantics, separates common session policy
from native execution, and confines Windows mechanisms to the host implementation.
Boundary changes must preserve or improve the Windows I/O path's calls, copies,
and batching.

## Internal guest ABI

[`guest_abi.h`](../src/common/guest_abi.h) declares 76 `wani_v3` function imports.
The C++ worker binds 68 and the Rust thread module binds eight. A module can
also import shared memory as `wani_v3.memory` and export it as `memory`.
Modules that import `thread_spawn` require this shared memory. See
[native address memory](native-address-memory.md) for the module and thread
startup requirements.

Rebuild modules that use the earlier import module with the current SDK.
Startup uses `arguments_size`, `arguments_get`, and `environment_get`. The
guest NT and Win32 adapters use the other imports for file, directory, stream,
clock, process, virtual memory, thread, synchronization, entropy, and text
operations.
Direct-ABI tests and benchmarks also use these imports. Applications use
the [Win32 SDK](win32-sdk.md), whose startup exports `wani_main() -> i32` and
returns the result of the application's `main`. Status results use NTSTATUS
encoded as an unsigned 32-bit value.

| Import | Authority and behavior |
| --- | --- |
| `open` | Open a relative UTF-8 path from a grant or a directory listing handle with the selected access and disposition |
| `read` | Read at an explicit unsigned byte offset into a validated guest buffer |
| `write` | Write from an owned copy of a validated guest buffer at an explicit offset |
| `file_copy_range` | Copy a byte range between authorized file handles at explicit offsets |
| `close` | Release the session-local handle |
| `file_duplicate` | Issue another handle with the same authority to an open file or directory |
| `file_reopen` | Reopen the same ordinary file for authorized reads or metadata with independent state |
| `arguments_size` | Read the argument count and encoded block size |
| `arguments_get` | Copy the NUL-separated UTF-8 argument block |
| `environment_get` | Query or copy the UTF-8 environment block supplied by the launcher |
| `process_id` | Read the identifier of the current guest process |
| `process_exit` | End the current guest with a 32-bit exit code |
| `process_times` | Read creation time and cumulative CPU time for the current guest process |
| `process_cycles` | Read cumulative CPU cycles and the host cycle counter at the sample for the current guest process |
| `memory_usage` | Read the session's linear-memory quota and backed bytes |
| `memory_peak` | Read the maximum charge to guest mappings over the session |
| `vm_allocate` | Reserve or commit pages in the guest address space |
| `vm_free` | Decommit pages or release a reservation |
| `vm_offer` | Offer complete unused private pages for reclamation under commitment pressure. Commit before reuse |
| `vm_protect` | Change page protection and report the previous protection |
| `vm_pin` | Pin or unpin a guest page range. Return the page-rounded bounds on success |
| `vm_reset` | Reset or discard pages while preserving their allocation |
| `vm_query` | Query page state, protection, and allocation bounds |
| `vm_readable` | Check whether the complete guest range is readable |
| `vm_copy` | Copy between two guest ranges after checking both complete ranges. Overlapping ranges are allowed |
| `address_wait` | Compare a guest word and wait for a wake or timeout if it matches |
| `address_wake` | Wake up to the specified number of waiters at one guest address |
| `thread_spawn` | Start a secondary thread at a guest function with one argument |
| `thread_id` | Return the current guest thread ID |
| `thread_yield` | Ask the host scheduler to yield the calling worker thread's time slice |
| `thread_stack_bounds` | Write the secondary thread's reservation base, stack limit, and stack top as 64-bit values. Write zeroes for the main thread |
| `thread_wait` | Wait for a thread to exit, with an optional timeout in NT ticks |
| `thread_exit_code` | Read a thread's exit code or `STILL_ACTIVE` |
| `thread_join` | Wait for a thread, read its exit code, and close its handle |
| `thread_close` | Close a guest thread handle. A running thread continues until it exits |
| `thread_exit` | End the calling thread with the supplied exit code |
| `random_bytes` | Fill a validated guest buffer with bytes from the host's system random number generator |
| `stream_write` | Write bytes to broker-owned stdout or stderr |
| `stream_read` | Read bytes sequentially from standard input granted by the launcher |
| `stream_kind` | Query whether a standard stream is a disk file, character device, or pipe |
| `terminal_query` | Read the mode, code page, input event count, or screen state of a granted terminal |
| `terminal_read` | Read text or read or peek input events from a granted standard input terminal |
| `terminal_write` | Write text to a granted standard output terminal under the shared stream budget |
| `file_name` | Query the normalized path of an open file or directory relative to its grant |
| `path_info` | Query a fixed-size metadata record for a relative path under either grant |
| `path_info_at` | Query the same records for a path relative to a directory listing handle |
| `file_query` | Query fixed-size metadata for an open file or directory |
| `volume_query` | Query fixed-size metadata for the volume of an open file or directory |
| `file_set_basic` | Update basic attributes and timestamps together on a live writable output file |
| `file_delete_pending` | Set or clear a deletion mark on an output object with delete access |
| `file_rename` | Move an output object with delete access within the output grant |
| `resize` | Change the EOF of a writable file within the session quota |
| `file_allocate` | Change a writable file's storage allocation within the session quota |
| `file_make_sparse` | Enable sparse allocation on a writable output file |
| `file_clear_sparse` | Clear sparse allocation on a writable output file |
| `file_zero_range` | Zero the part of a byte range that lies inside a writable output file |
| `file_allocated_ranges` | List allocated ranges of an ordinary file with data read access |
| `section_create` | Create an anonymous section or request a map-read capability backed by an open file |
| `section_map`, `section_unmap` | Map and release a view in the guest address space |
| `section_close` | Release a guest section handle |
| `section_query` | Query the backing type and byte length of a live section with query access |
| `view_flush` | Flush a byte range within one mapped file view |
| `flush` | Flush a writable file |
| `file_flush_cache` | Flush data or data and metadata for a writable file with a selected cache scope |
| `file_lock` | Try to lock a byte range immediately, or release an exact range |
| `directory_query` | Read NT records from a granted directory using a bounded UTF-16 mask, with optional cursor updates |
| `clock_read` | Read UTC, monotonic time, or uptime and its tick rate |
| `clock_wait` | Suspend guest execution for a duration or until a UTC deadline |
| `clock_adjustment` | Read the host clock's periodic adjustment and interval |
| `clock_convert` | Convert UTC ticks to or from local ticks using the host's current offset |
| `clock_zone` | Read the host's current time zone rules and names |
| `clock_zone_lookup` | Read time zone catalog entries, annual rules, or effective years |
| `clock_calendar` | Convert calendar fields between UTC and a selected time zone |
| `text_convert` | Convert counted text between UTF-16 and UTF-8, ANSI, or OEM |
| `text_compare` | Compare counted UTF-16 strings in ordinal order, with optional invariant case folding |

Paths have at most 4096 bytes. Transfers through the channel payload have at most 65536 bytes. Native handles and host pointers never appear in guest memory. Broker-issued handles and guest-local object handles use disjoint numeric ranges. Each range advances monotonically within a session. Exhaustion is an operation error.

The following signatures use wasm32 pointers. For wasm64, pointer arguments
use `i64`. Handles, function selectors, and fixed-width counts keep their
listed types.

```text
open(directory:i32, path:i32, path_bytes:i32, mode:i32, handle_out:i32) -> i32
read(handle:i32, offset:i64, buffer:i32, capacity:i32, transferred_out:i32) -> i32
write(handle:i32, offset:i64, buffer:i32, length:i32, transferred_out:i32) -> i32
file_copy_range(source:i32, destination:i32, source_offset:i64, destination_offset:i64, length:i32, transferred_out:i32) -> i32
close(handle:i32) -> i32
file_duplicate(handle:i32, handle_out:i32) -> i32
file_reopen(handle:i32, mode:i32, handle_out:i32) -> i32
arguments_size(count_out:i32, bytes_out:i32) -> i32
arguments_get(buffer:i32, capacity:i32) -> i32
environment_get(buffer:i32, capacity:i32, bytes_out:i32) -> i32
process_id(id_out:i32) -> i32
process_exit(code:i32) -> void
process_times(times_out:i32) -> i32
process_cycles(cycles_out:i32) -> i32
memory_usage(usage_out:i32) -> i32
memory_peak(bytes_out:i32) -> i32
vm_allocate(range:i32, type:i32, protect:i32) -> i32
vm_free(range:i32, type:i32) -> i32
vm_offer(address:i32, bytes:i32) -> i32
vm_protect(range:i32, protect:i32, previous_out:i32) -> i32
vm_pin(range:i32, lock:i32) -> i32
vm_reset(range:i32, discard:i32) -> i32
vm_query(address:i32, region_out:i32) -> i32
vm_readable(address:i32, bytes:i32) -> i32
vm_copy(destination:i32, source:i32, bytes:i32) -> i32
address_wait(address:i32, expected:i64, bytes:i32, timeout_ns:i64, outcome_out:i32) -> i32
address_wake(address:i32, count:i32, woken_out:i32) -> i32
thread_spawn(function:i32, argument:i32, thread_id_out:i32) -> i32
thread_id() -> i32
thread_yield() -> i32
thread_stack_bounds(bounds_out:i32) -> void
thread_wait(thread_id:i32, has_timeout:i32, ticks:i64) -> i32
thread_exit_code(thread_id:i32, exit_code_out:i32) -> i32
thread_join(thread_id:i32, exit_code_out:i32) -> i32
thread_close(thread_id:i32) -> i32
thread_exit(exit_code:i32) -> void
random_bytes(buffer:i32, length:i32) -> i32
stream_write(stream:i32, buffer:i32, length:i32, transferred_out:i32) -> i32
stream_read(buffer:i32, capacity:i32, transferred_out:i32) -> i32
stream_kind(stream:i32, kind_out:i32) -> i32
terminal_query(stream:i32, kind:i32, result_out:i32) -> i32
terminal_read(mode:i32, buffer:i32, capacity:i32, transferred_out:i32) -> i32
terminal_write(stream:i32, encoding:i32, buffer:i32, length:i32, transferred_out:i32) -> i32
file_name(handle:i32, buffer:i32, capacity_bytes:i32, name_bytes_out:i32) -> i32
path_info(options:i32, path:i32, path_bytes:i32, info_out:i32) -> i32
path_info_at(directory:i32, kind:i32, path:i32, path_bytes:i32, info_out:i32) -> i32
file_query(handle:i32, kind:i32, result_out:i32) -> i32
volume_query(handle:i32, kind:i32, result_out:i32) -> i32
file_set_basic(handle:i32, update:i32) -> i32
file_delete_pending(handle:i32, mode:i32) -> i32
file_rename(handle:i32, path:i32, length_and_flags:i32) -> i32
resize(handle:i32, size:i64) -> i32
file_allocate(handle:i32, size:i64) -> i32
file_make_sparse(handle:i32) -> i32
file_clear_sparse(handle:i32) -> i32
file_zero_range(handle:i32, begin:i64, end:i64) -> i32
file_allocated_ranges(handle:i32, offset:i64, length:i64, buffer:i32, capacity:i32, bytes_out:i32) -> i32
section_create(bytes:i64, protect:i32, access:i32, file:i32, id_out:i32) -> i32
section_map(id:i32, range:i32, offset:i64, protect:i32) -> i32
section_unmap(address:i32) -> i32
section_close(id:i32) -> i32
section_query(id:i32, info_out:i32) -> i32
view_flush(address:i32, bytes:i32) -> i32
flush(handle:i32) -> i32
file_flush_cache(handle:i32, mode:i32) -> i32
file_lock(handle:i32, offset:i64, length:i64, mode:i32) -> i32
directory_query(handle:i32, options:i32, mask:i32, mask_bytes:i32, buffer:i32, capacity:i32, transferred_out:i32) -> i32
clock_read(clock:i32, reading_out:i32) -> i32
clock_wait(mode:i32, ticks:i64) -> i32
clock_adjustment(precision:i32, adjustment_out:i32) -> i32
clock_convert(direction:i32, ticks:i64, converted_out:i32) -> i32
clock_zone(mode:i32, zone_out:i32) -> i32
clock_zone_lookup(kind:i32, index_or_year:i32, zone:i32, result_out:i32) -> i32
clock_calendar(mode:i32, time:i32, zone:i32, time_out:i32) -> i32
text_convert(direction:i32, source:i32, source_bytes:i32, destination:i32, capacity:i32, bytes_out:i32) -> i32
text_compare(ignore_case:i32, left:i32, left_units:i32, right:i32, right_units:i32, order_out:i32) -> i32
```

The `vm_offer`, `vm_readable`, `vm_copy`, and `view_flush` lengths and the
`thread_spawn` argument also use the guest pointer width. VM and section range
records hold a little-endian 64-bit address and size in both guest widths. For
`section_create`, file ID zero selects anonymous backing.

`thread_yield` issues a local scheduler request without broker traffic or a
guest buffer. The result indicates whether the scheduler performed a yield.

The native page and section operations described next apply to wasm64.
wasm32 rejects them with `STATUS_NOT_SUPPORTED`; its allocation, release and
query behavior follows the [standard memory contract](execution-modes.md).

`vm_offer` takes a nonempty, page-aligned range inside one private reservation.
The worker can decommit offered pages to recover quota. A successful commit
claims the range for reuse. A failed commit preserves its offers. See
[native memory reclamation](native-address-memory.md#reservations-and-backing).

`vm_pin` takes `1` to pin and `0` to unpin. The worker validates the complete
page-rounded range as committed and readable while holding the VM lock. It
uses the worker's process working set. OS quota errors pass through, and the
range record changes only on success. An already pinned page can produce the
informational success status `STATUS_WAS_LOCKED`.

`section_query` writes a 64-bit byte length, a 32-bit file-backed flag, and a
32-bit zero in a fixed 16-byte record. Anonymous lengths are page-rounded.
File-backed lengths are exact. A denied query or stale handle preserves the
result.

File-backed sections support read-only and copy-on-write views. Both use
the same broker-granted map-read capability. A copy-on-write view charges its
full rounded size against the worker VM budget when mapped. Private writes
stay in the view.

`view_flush` validates containment and flushes the file view under the VM lock.
Zero bytes selects the remainder of the view. For an anonymous view, the
worker returns `STATUS_NOT_MAPPED_DATA`. An unmapped address, a private
allocation, or a range beyond the view returns `STATUS_NOT_MAPPED_VIEW`.

`file_duplicate` consumes one handle slot and issues a new ID. Both IDs
share the underlying open file or directory, including the directory cursor.
Each ID can be closed separately. The last close releases the underlying
object and its authority anchors. A failed duplicate preserves the result
word. File I/O uses explicit offsets at the PAL boundary. The guest completes
synchronous file status blocks and resolves waits on idle file or directory
handles within its own handle table.

`open` accepts a grant ID (1 for input, 2 for output) or a session handle to
a directory opened for listing. A handle-relative open requires a nonempty
path. The path from the grant root to the new object is limited to 4096 UTF-8
bytes, including separators. The broker applies the original grant's access
rules and retains the starting directory and its ancestors after the guest
closes the directory handle. Metadata-only directory handles have no lookup
authority. The broker rejects parent components, alternate data streams, and
reparse points during resolution.

`file_reopen` accepts `WANI_OPEN_READ` for an input file or for an output file
when the supplied handle has data-read access. `WANI_OPEN_METADATA` works under
either grant. The call accepts the sharing and I/O flags for ordinary files.
The broker opens the same file through its existing native handle and retains
the original directory anchors. The call consumes one handle slot and leaves
the result word unchanged on error.

`random_bytes` accepts up to 65,536 bytes per call. A zero length succeeds
with a valid empty range. An excessive length returns `STATUS_INVALID_PARAMETER`.
The worker checks the complete destination before sending the request. The
broker supplies the entire result in one response. An operation error preserves
the guest buffer. No file or stream grant is required.

The argument, environment, and standard-stream limits and semantics are defined
in the [command-line contract](commandline.md). `environment_get` returns a
byte count of zero when there are no startup variables. A nonempty block
contains UTF-8 `name=value` entries separated by NUL and ends with a second
NUL. Pass zero capacity to query the byte count. A nonzero capacity smaller
than the block returns `STATUS_BUFFER_TOO_SMALL` and preserves both outputs.
A successful copy returns the exact byte count and preserves unused capacity.

Stream identifiers 1 and 2 select
stdout and stderr; they are separate from file handles and directory grants.

`process_id` writes a nonzero 32-bit identifier and preserves the result on
failure. The identifier is stable during the session. On Windows it is the
worker's process ID. It grants no process access.

`process_exit` ends execution and reports the supplied 32-bit application
code through normal session completion. The broker releases open file handles
as it does after `wani_main` returns.

`memory_usage` writes two little-endian 32-bit byte counts. The first is the
session's commitment quota. The second is the number of bytes charged to
guest mappings in wasm64, or the complete linear memory length in wasm32.
The worker reads both from the VM manager.

`memory_peak` writes one little-endian 32-bit count of bytes. The VM manager
records the highest mapping charge when an operation increases it. Releasing
or decommitting a wasm64 mapping reduces the current charge and preserves the
peak. wasm32 release returns storage for reuse and preserves both counts.

`vm_copy` runs inside the worker. It requires a readable source and a writable
destination in managed guest memory. It holds the VM lock for validation and
the copy. An inaccessible range returns `STATUS_ACCESS_VIOLATION` and preserves
the destination. A zero length succeeds without accessing either address.

`address_wait` compares a naturally aligned 1-, 2-, 4-, or 8-byte guest word
with the low bytes of an expected value and enrolls the caller if they match.
The outcome distinguishes wake, mismatch, and timeout. The timeout is a
relative duration in nanoseconds. Zero polls and a negative value waits
indefinitely. `address_wake` selects up to the requested number of enrolled
waiters at the same virtual address and returns the number selected. Each
wake applies only to enrolled waiters. After a wake, the caller checks its
condition again before proceeding.

Windows x64 validates the guest mapping while it holds the VM lock. The
wait atomically releases the lock and blocks on a waiter-local NTDLL
condition variable. The worker completes both imports locally. Linux and BSD
backends can use a host-owned wait word per waiter with a futex or the
corresponding BSD primitive. The guest ABI uses the same count and outcome
rules on each host.

`process_times` writes three signed 64-bit fields in 100 ns units. The
first is the creation time since 1601-01-01 UTC. The other two are cumulative
kernel and user CPU durations. The worker reads its own process accounting,
which includes runtime startup and guest execution. Errors preserve the
result.

`process_cycles` writes two little-endian unsigned 64-bit fields. The first
is the worker's accumulated CPU cycles. The second is the platform cycle
counter sampled with that value. The counter's origin and rate are platform
properties. Use `process_times` for CPU durations. The worker queries only
its own process and writes the record on success.

`stream_read` requires `--stdin` for a redirected input pipe or file or
`--console-input` for a console input handle.
A capacity of zero checks availability without consuming input. EOF returns
`STATUS_END_OF_FILE` and writes a zero count. Other errors preserve the buffer
and count. The worker writes the count after the bytes when they overlap.

`stream_kind` accepts stream numbers 0 (stdin), 1 (stdout), and 2 (stderr).
On success it writes 1 for a disk file, 2 for a character device, or 3 for
a pipe. Standard input requires the same grant and handle type as
`stream_read`. Errors preserve the output.

`file_query` with handle 0 and `WANI_FILE_STANDARD` queries disk stdin.
It requires the redirected input grant and writes a fixed record with file
size, allocation size, link count, and standard flags. The query operates on
the inherited handle and leaves its read position unchanged.
`WANI_FILE_POSITION` queries the initial position. The NT adapter keeps the
position for subsequent operations. `read` and `section_create` accept
`WANI_DISK_STDIN` for the same disk input grant. The broker verifies the grant
and stream type for each request.

The Win32 standard-handle slots belong to the guest. The guest checks the
input grant on first use and keeps the result for the session. Changing a
slot can select a handle the guest already has. It leaves the broker's
stream grants and budgets in effect.

Terminal operations require an actual terminal. Stream 0 (stdin) requires
`--console-input`. Queries accept any of the three stream numbers.
Query selector 1 returns the Windows console mode. Selector 2 returns the
input or output code page for the selected stream. Selector 3 counts pending
input events and accepts only stream 0. On failure, the result word is
preserved. `terminal_read` uses stream 0. Terminal writes accept
stream 1 (stdout) or 2 (stderr) and share the cumulative byte-stream output
budget. Terminal reads and writes use encoding 1 for bytes in the terminal
code page and 2 for UTF-16LE. Lengths, capacities, and transfer results count
bytes. UTF-16 lengths and capacities are even. The transfer limit is 65,536
bytes. The broker checks the input grant before issuing a native read.

Selectors 4 through 7 query inherited console output handles. Selector 4
returns a 24-byte screen record with the buffer extent, cursor position,
maximum window extent for the buffer, viewport edges, and text attributes.
Each coordinate and edge is a signed 16-bit value in character cells.
The viewport edges describe an inclusive rectangle. The text attributes
and reserved zero that follow are unsigned 16-bit fields. Selector 5
extends that record with 16-bit popup attributes and a 16-bit fullscreen
flag followed by sixteen 32-bit palette entries in Windows `COLORREF`
format. Selector 6 returns two 32-bit values for cursor size in percent
and visibility. Selector 7 returns the maximum window extent as two
signed 16-bit coordinates. The worker validates the complete output
record before dispatch. Errors preserve that record.

For event input, set bit 2 (4) in the read mode. Set bit 3 (8) to peek
without blocking or consuming records. The capacity and transfer result must
be multiples of 20 bytes. Each event has a little-endian 16-bit type, a zero
16-bit reserved field, and a 16-byte payload. The payload uses the Windows
`INPUT_RECORD` fields for key, mouse, resize, menu, and focus events. Unused
bytes are zero. For ANSI key events the character is in the first byte of
the character field. Without the peek bit, a read with nonzero capacity
waits for a record under the session deadline.

`file_query` and `volume_query` take an open session handle and a selector
from `guest_abi.h`. Selectors are specific to each import. An unknown selector
returns `STATUS_INVALID_PARAMETER`. For a known selector, the worker checks the
entire fixed-size destination before sending the request. The buffer can be
unaligned. A failed request preserves it.

| File selector | Result | Bytes |
| --- | --- | ---: |
| `WANI_FILE_BASIC` (1) | `wani_file_info` with allocation, size, NT timestamps, attributes, and link count | 56 |
| `WANI_FILE_IDENTITY` (2) | `wani_file_identity` with an opaque 64-bit volume ID and 128-bit file ID | 24 |
| `WANI_FILE_INDEX` (3) | 64-bit index used by Win32 handle information | 8 |
| `WANI_FILE_ALIGNMENT` (4) | `wani_file_storage` with alignment in bytes | 24 |
| `WANI_FILE_COMPRESSION` (5) | `wani_file_storage` with stored size, compression format, and unit, chunk, and cluster shifts | 24 |
| `WANI_FILE_SUMMARY` (6) | `wani_file_summary` with basic metadata, index, and alignment | 80 |
| `WANI_FILE_SUMMARY_WITH_VOLUME` (7) | Same summary with the 32-bit volume serial number when available | 80 |
| `WANI_FILE_STAT` (8) | `wani_file_stat` with sizes, timestamps, attributes, link count, file IDs, and volume and device information | 104 |
| `WANI_FILE_CASE_SENSITIVITY` (9) | A 32-bit flags word with bit 0 set for a case-sensitive directory | 4 |
| `WANI_FILE_STAT_LX` (10) | `wani_file_stat_lx` with file stat fields and optional Linux metadata | 96 |
| `WANI_FILE_REMOTE` (11) | One byte set to 1 for a remote device or 0 for a local device | 1 |
| `WANI_FILE_LINKS` (12) | `wani_file_links` with accessible and total link counts, deletion and directory flags, and a zero reserved field | 12 |
| `WANI_FILE_EA_SIZE` (13) | A 32-bit size in bytes for the file's extended attribute records | 4 |
| `WANI_FILE_REMOTE_PROTOCOL` (14) | `wani_file_remote_protocol` with protocol identifier, versions, flags, and SMB server and share capabilities | 28 |

The remote protocol selector forwards the filesystem's status for local
files and unsupported providers. When the provider reports SMB protocol
details, the record includes the server capabilities, share capabilities,
and share flags. Other providers supply only the common fields.

Unused storage fields are zero. Summary queries require the index, basic
metadata, and alignment to succeed. The serial field is zero when omitted or
when the optional volume query fails. The guest uses the summary for
`FileAllInformation` and includes the volume serial for
`GetFileInformationByHandle`, with one broker round trip for each call.
The stat records each carry metadata from one native query and have a zero
reserved field. The guest supplies its access mask when it constructs
`FileStatInformation` or `FileStatLxInformation`. In the LX record, flag
bits 0 through 3 indicate the presence of UID, GID, mode, and device IDs,
respectively. Bit 4 indicates a case-sensitive directory. Absent fields
are zero. To query LX data, the Windows backend opens the same object with
EA read access for the duration of the query.

| Volume selector | Result | Bytes |
| --- | --- | ---: |
| `WANI_VOLUME_INFO` (1) | `wani_volume_info` with creation time, serial, object support, and counted UTF-16 label | 528 |
| `WANI_VOLUME_FILESYSTEM` (2) | `wani_filesystem_info` with attribute flags, maximum component length, and counted UTF-16 name | 524 |
| `WANI_VOLUME_SPACE` (3) | `wani_volume_space` with total and available allocation units and sector geometry | 24 |
| `WANI_VOLUME_USAGE` (4) | `wani_volume_usage` with volume and caller views, quota, reserve and pool counts, and sector geometry | 96 |
| `WANI_VOLUME_DEVICE` (5) | `wani_volume_device` with NT device type and characteristic bits | 8 |
| `WANI_VOLUME_SECTORS` (6) | `wani_volume_sectors` with logical and physical sector sizes, NT storage flags, and sector and partition alignment offsets | 28 |
| `WANI_VOLUME_ATTRIBUTES` (7) | `wani_volume_attributes` with volume information, filesystem attributes, and the separate filesystem query status | 1056 |
| `WANI_VOLUME_FULL_SPACE` (8) | `wani_volume_full_space` with total units, caller-available units, actual free units, and sector geometry | 32 |

Volume labels and filesystem names fit up to 256 UTF-16 code units. Sector
sizes and offsets are in bytes. An unknown offset is `UINT32_MAX`. Available
space and filesystem features describe the backing volume. The broker enforces
the session write budget separately. The combined attributes query requires
volume information to succeed and reports a separate NTSTATUS for filesystem
attributes. Wine uses this result when `GetVolumeInformationByHandleW` asks
for both groups, so it can preserve the first group's outputs if the second
group fails or has a short buffer.

`path_info` uses bits 0 through 15 of `options` for the grant ID. Bits 16
through 31 select `WANI_PATH_BASIC` (0), `WANI_FILE_COMPRESSION` (5),
`WANI_FILE_STAT` (8), `WANI_FILE_CASE_SENSITIVITY` (9), or
`WANI_FILE_STAT_LX` (10). Basic returns
`wani_file_info`. The other selectors return the same records as `file_query`.
`path_info_at` takes a full session handle ID and the same selector in a
separate argument. The handle must name a directory opened for listing.
The broker keeps that directory and its ancestors open without delete sharing
for the lifetime of the handle. A metadata-only directory handle can query
its own records through `file_query` and `volume_query`.

Both imports use the same broker request. UTF-8 paths use the same components
as `open`. An empty path selects the starting directory. A trailing slash or
backslash requires a directory. The broker opens the object with metadata
access, queries it, and closes it within the request. The query consumes no
session handle. The worker validates both buffers and copies the path before
writing the result. A failed query preserves the destination.

Resize extension consumes the cumulative write budget. Shrinking does not
refund it. Resize and both flush calls require output-file write authority.

`flush` requests a full native file flush. `file_flush_cache` selects one
of three alternatives on the same file handle. Mode 1 writes data out of the
operating system cache. Mode 2 writes data and metadata out of that cache.
Mode 3 writes data and requests a storage-device flush, with reduced
timestamp updates where the filesystem supports them. The broker routes both
imports through the same request type and checks the handle before dispatch.

`file_allocate` takes a byte count on a writable output handle. Allocation
growth charges the requested size above the current allocation against the
same cumulative budget. The maximum extent bounds the requested byte count.
The filesystem can round storage up to its allocation unit. Releasing space
does not refund the budget. Allocation alone does not extend EOF. Reducing
allocation can truncate data. Use `resize` to set the exact EOF.

`file_make_sparse` enables sparse allocation where the backing filesystem can
provide it. `file_clear_sparse` clears the attribute through the same native
control. On a sparse file, the broker charges the logical file length before
dispatch because the filesystem can allocate storage for its holes. The charge
is in logical bytes and applies even if the native call fails. An empty or
already dense file consumes no quota. Clearing preserves EOF and the guest
file position. Both operations require an output file with full
write access.

`file_zero_range` takes inclusive start and exclusive end byte
offsets, each a nonnegative signed 64-bit value. An empty interval or one
entirely beyond EOF succeeds without consuming quota. The broker clips other
intervals at EOF and charges their length to the cumulative write budget
before dispatch. A failed host call retains that charge because it can modify
the file. The call preserves EOF and the guest file position. It requires a
new writable output file.

`file_allocated_ranges` queries an interval given by its offset and length.
Their sum must fit a nonnegative signed 64-bit value. The call requires an
ordinary file handle with data read access. It returns the backing filesystem's
allocation ranges as pairs of little-endian 64-bit byte offsets and lengths.
The filesystem determines allocation boundaries. Each result fits a whole
16-byte record. The capacity is at most 65,536 bytes per call. If the interval
contains allocated bytes and a record cannot fit, the call returns
`STATUS_BUFFER_TOO_SMALL`. If only some records fit, `STATUS_BUFFER_OVERFLOW`
returns those records. Success can return zero bytes. Other errors preserve
both outputs. The query preserves the file position.

`file_lock` accepts an ordinary session handle with file read or write
authority. Mode 1 requests a shared lock, mode 2 requests an exclusive lock,
and mode 3 releases an exact range on the same open object. Length must be
positive. The offset and
the sum of offset and length must fit a nonnegative signed 64-bit value.
Conflicts return immediately. The host resolves conflicts and exact unlocks
against its file object. Duplicate handles share locks. Closing the last
handle for that open object releases its locks. The session admits at most
`--handles` simultaneous locks, with separate quotas for locks and handles.

`file_name` returns a counted UTF-16 name beginning with a backslash. The root
name is a single backslash. The broker gets the normalized names of the file
and the grant root from their existing handles, verifies the root prefix at a
component boundary, and returns the suffix. The capacity is an even byte count
up to 65,534. A short buffer receives the prefix that fits and the full byte
count with `STATUS_BUFFER_OVERFLOW`. Other errors preserve both outputs.

`file_set_basic` reads a 40-byte record with four little-endian signed 64-bit
NT timestamps for creation, access, write, and change time, followed by a
32-bit attribute mask and a reserved zero. Positive values set their
timestamps. Zero leaves a field unchanged. An access or write timestamp of
−1 suppresses automatic updates for that field on the open file. All other
negative values fail. The allowed NT
attribute bits are read-only, hidden, system, archive, normal, and temporary.
`NORMAL` is valid on its own. A zero attribute mask leaves the attributes
unchanged. The broker checks the entire request before applying the update
to the writable output handle.

Open mode 3 opens existing directories under either grant; an empty path opens
the grant root with a new independent cursor. Directory queries accept a mask
of at most 510 UTF-16 bytes and at most 65,536 output bytes. Options encode
the NT record class in bits 8–15 and use bits 0–3 for single-entry, restart,
mask presence, and querying without updating the cursor. Returned records
contain no host pointers. Success and buffer-overflow results copy the
returned bytes. Other dispatched errors preserve the buffer and write a zero
count. See [directory enumeration](directory-enumeration.md) for the twelve
supported record classes and cursor semantics.

`clock_read` writes two little-endian signed 64-bit fields, ticks and ticks
per second. Modes 1 and 2 read standard and precise UTC respectively, at
10,000,000 ticks per second since 1601-01-01 UTC. Mode 3 reads a monotonic
counter with an unspecified origin and a fixed host tick rate. Modes 4, 5,
and 6 read elapsed time since host boot at 10,000,000 ticks per second.
Mode 4 includes sleep. Modes 5 and 6 exclude sleep and use standard and
precise readings respectively. The worker reads these clocks locally. An invalid mode returns
`STATUS_INVALID_PARAMETER` and preserves the output.

`clock_wait` accepts unsigned 100 ns ticks up to `INT64_MAX`. Mode 1 waits
for a relative duration. Mode 2 waits until a UTC time measured from
1601-01-01 UTC. Zero or an expired deadline does not request a timed wait.
The worker waits locally. The broker's session deadline still applies while
the worker is waiting.

`clock_adjustment` uses precision 1 for the standard query and 2 for the
precise query. It writes a 24-byte record with the adjustment per interval
and interval length in 100 ns units, both unsigned 64-bit fields. Two 32-bit
fields follow. The first is 1 when periodic adjustment is disabled and 0
otherwise. The second is reserved and zero. The worker reads these values
locally. Errors preserve the record.

`clock_convert` takes signed 100 ns ticks. Direction 1 converts UTC ticks to
local ticks. Direction 2 converts local ticks to UTC. The worker uses the
host's current UTC offset. Historical time zone rules are outside this
operation. The result is one little-endian signed 64-bit value, preserved on
failure.

`clock_zone` writes a 436-byte little-endian record. It contains signed
32-bit bias values in minutes, 32-unit UTF-16 standard and daylight names,
and transition dates with eight 16-bit calendar fields each. With mode bit
0 set, it also returns the 128-unit UTF-16 time zone key and the one-byte
dynamic daylight-disable flag. Mode bit 1 requests localized display names
and an active rule at byte offset 432. The rule is a 32-bit value with zero
for no active switch rule, one for standard time, and two for daylight time.
The worker reads system records through NT. The broker reads localized
records through the host time-zone service. The reserved bytes and unused
fields are zero. Errors preserve the output.

`clock_zone_lookup` reads the backing host's time zone catalog through the
broker. It uses the following selectors and fixed-size results.

| Selector | Value | Zone input | Result |
| --- | --- | --- | --- |
| `WANI_ZONE_ENUMERATE` | Zero-based 32-bit index | Unused | 436-byte zone record with the active rule field zero |
| `WANI_ZONE_CURRENT_YEAR_RULES` | 16-bit year | Unused | 172-byte standard zone record |
| `WANI_ZONE_NAMED_YEAR_RULES` | 16-bit year | Dynamic zone record | 172-byte standard zone record |
| `WANI_ZONE_EFFECTIVE_YEARS` | Zero | Dynamic zone record | First and last effective year as two little-endian 32-bit values |

The dynamic zone input uses the first 429 bytes of a `wani_time_zone` record
and the same key restrictions as `clock_calendar`. The worker copies the
input before dispatch. A failed query preserves the output. The Windows
backend returns the host catalog's Win32 errors through the NTWIN32 facility.

`clock_calendar` reads and writes 16-byte little-endian calendar records.
The fields are year, month, weekday, day, hour, minute, second, and
millisecond, in that order, with two bytes per field. Mode bit 0 converts
from local time to UTC. Clear it to convert from UTC to local time. Mode
bit 1 selects dynamic rules. With mode bit 2 clear, the host selects its
current time zone and the zone pointer is unused. Set bit 2 to pass
explicit rules in the first 172 bytes of a `wani_time_zone` record, or the
first 429 bytes for a dynamic zone. The Windows backend accepts a NUL-terminated
time zone key without path separators in a dynamic record. The worker copies
the input and zone before the broker call, so buffers may overlap. Only a
successful call writes the output. Windows errors use the NTWIN32 facility.

Directions 1 and 2 of `text_convert` convert the host ANSI and OEM code
pages to UTF-16LE. Directions 3 and 4 reverse those conversions. The broker
handles these four directions so the guest uses the launcher's code pages.
Directions 5 and 6 convert UTF-8 to UTF-16LE and UTF-16LE to UTF-8, respectively.
The UTF-8 modes use the replacement character for malformed input. Set
bit 8 to reject malformed input with `STATUS_NO_UNICODE_TRANSLATION`.
Input lengths and output capacities count bytes and are limited to 65,535.
UTF-16 lengths and capacities must be even. A zero capacity returns the full
size. Other calls report the bytes converted within capacity. Include any
required terminator in the input. The worker copies the input before conversion
and writes the result count last. Errors preserve both outputs.

`text_compare` accepts two UTF-16LE buffers, each at most 32,768 code units.
Embedded NULs count as ordinary units. Set `ignore_case` to 0 or 1. On success,
the signed 32-bit result is −1, 0, or 1 for less than, equal, or greater than.
The worker copies both inputs before writing the result, so the inputs and
result can overlap. Invalid count or flag values preserve the result.

Pointer arguments are unsigned linear memory offsets (`i32`) in wasm32 and
native guest virtual addresses (`i64`) in wasm64. File handles, byte counts, and operation selectors remain
`i32` in both guest widths. Fixed-width transfer records use the same layout
in both widths. Result count pointers identify four writable little-endian
bytes at any alignment. A nonempty buffer must fit in accessible guest
mappings. An empty buffer performs no access. Invalid ranges trap before file
dispatch, including invalid result pointers on operations that would otherwise
fail.

Paths contain exactly `path_bytes` UTF-8 bytes, without a terminator. Embedded
NUL bytes are rejected. Both slash forms separate components. Mode 1 opens an
ordinary file for reading under either grant. It can create an empty output
file with the open-or-create disposition. Mode 2 grants write access to an
output file. Parent directories must exist. Opens are case-insensitive and
default to read sharing.

Mode 4 opens an existing file under either grant for metadata queries. The
resulting handle cannot read or write file contents. This mode requires a
nonempty path.

Modes 1 and 4 also accept an explicit sharing mask. Set bit 11 to enable
it. Bits 12, 13, and 14 then allow concurrent read, write, and delete access
respectively. The mask only affects sharing for the opened file. Set just
bit 11 to pass a zero share mask to the host.

Mode 5 exclusively creates a single directory at a nonempty relative path
under the output grant and returns a directory handle. Its parent must exist.

Mode 6 opens an existing directory for metadata under either grant. An empty
path selects the grant root. Mode 6 also accepts the explicit sharing mask
described for modes 1 and 4. The handle can query file and volume metadata.
Enumeration requires mode 3 or a newly created directory handle.

Mode 7 grants read and write access. Modes 2 and 7 create exclusively when
the disposition field is zero. The other dispositions open an existing file,
open or create, create or truncate, or truncate an existing file. An explicit
disposition sets the high bit of the returned handle word when it creates a
file. Mask the bit before using the ID. All writable output handles use the
same write budget and extent limit.

Modes 8, 9, and 10 open an existing output file, directory, or either object
type for deletion or rename. They require a nonempty path. Mode 8 also
accepts delete-on-close. The highest bit of `file_rename`'s last argument
permits replacing a destination entry. The remaining bits give the path length.

Modes 2 and 7 accept `WANI_CREATE_APPEND_ONLY` (bit 27). The Windows handle
has append access. For a nonempty PAL write, the requested offset must equal
the current EOF. The broker checks the offset before writing and charges the
ordinary cumulative write budget. Resize, allocation changes, zeroing, sparse
marking, and basic metadata updates require a full write handle. Duplicates
retain the append restriction.

Ordinary file modes 1, 2, 4, and 7 accept `WANI_OPEN_WRITE_THROUGH` (bit 24),
`WANI_OPEN_SEQUENTIAL` (bit 25), and `WANI_OPEN_RANDOM` (bit 26). The first
flag requests write-through I/O. The other flags give the filesystem cache
hints. These flags apply to one open and convey no access rights. A duplicate
shares the flags. A reopen selects its own flags.

Modes 2 and 7 accept independent creation flags. Bit 8 requests
delete-on-close, bit 9 requests no sharing, bit 10 sets the temporary
attribute, and bit 15 grants delete access. Delete-on-close also grants delete
access. For read-only, hidden, system, and archive, shift the supported
NT attribute bits left by 16. On Windows, the broker applies these flags in
the native create call. Normal closure and session cleanup both release
the host handle. Writes to temporary files count toward the same cumulative
budget.
The guest NT adapter accepts all three share flags for writable output files.
It selects zero sharing or read sharing at the PAL according to the caller's
`FILE_SHARE_READ` bit. The broker excludes other writers and delete opens.

`file_copy_range` requires data-read access on the source and full data-write
access on the destination. Each offset plus the requested length must fit a
nonnegative signed 64-bit file offset. The broker checks the requested length
against the output extent and remaining write budget, then charges the actual
bytes copied. A short successful copy writes its actual byte count. An empty
range succeeds with a zero count. Errors preserve the result word. The Windows
backend copies data between native file handles without staging it in guest
memory.

`file_delete_pending` accepts mode 0 to clear the deletion mark, mode 1 to
remove the name when the final open reference closes, and mode 2 to remove
the name when the marked open and its duplicates have all closed. With
mode 2, independent opens retain their access to the original object after
its name becomes available for reuse. The broker checks delete access on the
supplied handle. Clearing the mark leaves the creation-time delete-on-close
option in effect.

`file_rename` takes a nonempty relative UTF-8 path in the output grant. The
broker checks delete access. The host resolves the existing destination parent
under the grant and moves the file through the open handle. The move is atomic
and fails if another object occupies the destination. The original handle and
its duplicates keep their open state and use the destination directory anchors
after success. A failed move keeps the source directory anchors.

Results are written only on `STATUS_SUCCESS` (zero), except `read` also writes a zero count for `STATUS_END_OF_FILE` (`0xc0000011`). Other errors preserve result words and read buffers. Short reads and writes are permitted. Zero-length I/O checks the handle, rights, offset, and quota, then succeeds with a zero count. There is no implicit shared file position. Callers must check returned counts. When a read buffer overlaps its count word, the count is written last. Write data and open paths are copied before the result word is changed.

The header names common status values. Other host NTSTATUS errors can pass through unchanged, including missing files, name collisions, and sharing violations. Guests must handle unknown failure values. Grants 1 and 2 are directory capabilities, not file handles. Closing a file invalidates its handle for the rest of that session.

Output creation uses `FILE_CREATE`: existing files are not truncated or overwritten. This prevents existing hard links from redirecting output writes. Failed runs can leave partial new output files; transactional output publication is outside this interface.

Offsets and lengths must fit a nonnegative signed 64-bit NT file offset. Both cumulative bytes written and individual file extent are limited. Input and output handle rights remain separate even if the operator grants the same directory for both.

## Path resolution

The operator selects trusted root directories. The broker holds root directory handles without delete sharing. Guest paths are split into UTF-8-decoded components; absolute paths, empty components, `.` and `..`, alternate stream syntax, control characters, and ambiguous trailing dots/spaces are rejected.

Each component is opened relative to its parent handle through `NtCreateFile`, with reparse traversal disabled. Every intermediate directory remains open without delete sharing during resolution. File and directory attribute checks reject reparse points. Final file handles remain authoritative after resolution. Root path selection is a trusted operator action; access beneath those roots is controlled by the guest contract.

## Transport

`src/common/protocol.hpp` defines fixed-width little-endian records. Startup
carries the module size, linear-memory limit, instruction budget, argument
count, and byte counts for the argument and environment blocks. The module
and both blocks follow that record. Requests contain a magic number,
transport version, sequence number, operation, guest handle, offset, and
payload length. The broker rejects unknown operations, reserved bits,
out-of-order requests, oversized payloads, and arithmetic overflow before
dispatch.

The transport must handle partial reads and writes, disconnected peers, and worker death. Guest metadata and write buffers are copied before broker dispatch. Reads copy validated response bytes back only after the reply is checked. Malformed guest memory traps the worker; ordinary file errors return status values.

## Verification

The [verification guide](verification.md) maps runtime requirements to the
test suites and describes how to run them.

## Current commands

The runtime executable accepts:

```text
wani run module.wasm input-directory output-directory [options]
wani --version
```

The bundled `build/win32/uppercase.wasm` example reads `input.bin` and creates `output.bin`, converting ASCII lowercase bytes and preserving all other bytes.

| Option | Default | Maximum |
| --- | --- | --- |
| `--gas` | 10,000,000,000 engine gas units | Signed 64-bit maximum |
| `--memory-mib` | 16 | 256 |
| `--handles` | 64 | 4,096 |
| `--write-mib` | 64 | 4,096 |
| `--timeout-ms` | 30,000 | 3,600,000 |
| `--stdin` | Off | Allow redirected standard input |
| `--console-input` | Off | Allow inherited console input |
| `--env NAME=VALUE` | Empty environment | 32,767 UTF-8 bytes across all entries and terminators |

Numeric options require positive decimal values. Gas is an engine-specific weighted execution budget, not a raw WASM instruction count. Worker process memory also has a 512 MiB job limit. The broker preserves application exit codes without adding diagnostics. Engine failures produce a bounded error string returned by the trusted worker. Arguments, environment grants, and standard streams are described in the [command-line contract](commandline.md).

The Windows build has file-authority, worker-dependency, stack-cookie, unprivileged-runtime, end-to-end runtime, and process-lifecycle test targets. They cover binary transformation across multiple transfers, preservation of existing outputs, guest-handle lifetime, invalid guest memory, memory growth limits, unknown imports, malformed module headers/sections, instruction-budget exhaustion, wall-clock deadlines, abrupt worker and broker death, unrelated sessions, reparse points, and concurrent path replacement.

The unprivileged test runs the broker at medium integrity under a restricted version of the test user's token. Administrator membership is disabled, enabled privileges are limited to directory traversal, and the default DACL and owner are assigned to the user SID. This checks execution without administrative authority. It does not test installation or filesystem permissions under a separately provisioned Windows account.

The standard worker uses CRT startup and stack protection. The native worker
and engine code use MSVC stack protection. A minimal unprotected bootstrap initializes a 48-bit cookie generated by the broker's system cryptographic RNG before calling protected code. Cookie mismatch, native exceptions in protected frames, and compiler-detected range failures terminate through fast-fail. WASM traps remain ordinary engine return values. The build verifies the cookie symbols, NTDLL-only imports, ASLR, DEP, and absence of writable executable PE sections.

Leaf guest-memory access helpers use local SEH to convert faults in guest
operands to access errors. Those helpers have no local buffers or C++ owners
and are compiled without stack cookies or LTCG so exceptions stay inside the
helper. Protected callers and Rust frames do not participate in that unwind.
See [Wasm semantics](wasm-semantics.md) for the failure contract.

Workers are created suspended with inheritance disabled. wasm32 uses
`CreateProcessAsUserW` with a lowbox token; wasm64 uses `NtCreateUserProcess`.
Both paths assign the worker to its job atomically through the job-list creation attribute. This closes the orphan window between process creation and job assignment. The broker duplicates two pipe handles into the child and writes their values into the reserved command-line buffer before resuming it. Exception cleanup terminates and waits for a live worker; job closure also terminates the worker if the broker dies abruptly. The native process-creation structure layout is validated on x64 Windows build 26100; other Windows builds require validation before support is claimed.
