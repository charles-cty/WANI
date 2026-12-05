# Guest heap reclamation

The Win32 guest heap uses WANI virtual allocations for its arenas. wasm64 can
return their committed backing without changing `memory.size`. wasm32 keeps
standard linear memory semantics and reuses free blocks inside that memory.
Rebuild applications with the updated SDK to use this allocator policy.

## Allocation and reclamation

`HeapReAlloc` splits a sufficiently large unused tail into a free block. Growth
can consume an adjacent free block from the same arena and owner. Live addresses
stay fixed when that growth succeeds. A failed reallocation preserves the
original allocation and its contents.

Free and shrink operations merge adjacent free blocks with the same owner.
Only the changed block and its neighbors need to be checked. Private heap
destruction merges the full list because it changes several blocks' owners.
In wasm64, reclamation scans run after 64 KiB of cumulative returned block
capacity. Small operations share a scan instead of each scanning the full list.
Private heap destruction and allocation pressure trigger immediate scans.
Each scan applies these limits:

- Completely free arenas with no private heap owner can stay reserved with
  their payload pages decommitted. This sparse cache holds at most 32 arenas
  and 32 MiB of address capacity. Each arena retains one 4 KiB header page.
  Excess arenas are released. This avoids rebuilding reservations on reuse.
- In other free blocks, complete pages inside the payload can be decommitted.
  Block headers and partial boundary pages remain committed.
- A total of up to 256 KiB of reclaimable free backing can stay committed for
  reuse. This limit excludes metadata pages and partial pages shared with live
  data. It is an internal policy constant, not a limit on total heap overhead.

The sparse cache is separate from the 256 KiB committed cache. A scan can keep
up to another 128 KiB of header pages in the sparse cache. Between scans, newly
returned small blocks can temporarily increase retained backing. Pressure
reclamation releases both caches; it does not wait for the batch threshold.

Private free blocks retain their owner until `HeapDestroy`. Decommit preserves
their reservation and logical capacity, including a fixed-capacity heap's
storage. An arena can contain blocks from several heaps. Destruction of one
heap preserves the other owners' live blocks.

Before allocation from a sparse block, the allocator commits the payload and
any new block header. The unused suffix stays sparse. Failed allocation gets
one retry after reclamation with no free-backing cache. In-place growth also
retries a failed commit after reclamation. Heap operations hold the guest heap
lock while they update metadata and backing. They use explicit commit calls;
page faults remain errors.

Reclamation occurs during heap operations. There is no background timer. Live
objects remain at their original addresses, so a page that contains live data
cannot be reclaimed. Many small live allocations can therefore retain more
memory than the cache limit. Application-owned caches must release their
objects before the heap can recover that storage.

The policy operates on heap arenas. Module linear memory, static data, and
thread stacks keep their own lifetime rules. Applications that manage their own
allocators or call `memory.grow` directly need their own reuse policy.

## Validation and measurement

The SDK integration suites run `tests/sdk-heap.c` as actual wasm32 and wasm64
programs. Checks cover:

- Bounded sparse reservation reuse and eviction across repeated bursts, and
  partial-page retention after shrink.
- Fixed-capacity heap reuse after decommit and in-place regrowth.
- Independent heap owners within one arena.
- Zero-fill and preservation of live bytes across reallocations.
- Deterministic mixed allocations at 16-byte, 4 KiB, and 64 KiB boundaries.
- Cache reclamation under quota pressure and recovery after failed recommit.

Run the optional benchmark from a Windows-local checkout after building:

```powershell
$options = @{
    BuildDirectory = '.\build'
    WasiSdkDirectory = 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
    Samples = 5
}
.\tests\heap-benchmark.ps1 @options
```

Each sample starts a new wasm64 process with a 64 MiB guest commitment budget.
It performs 16 bursts of 32 allocations, from 32 KiB to 1 MiB, touches each
page, shrinks every allocation to 65 bytes, then frees them. A second phase
performs 20,000 pairs of small allocations and frees. The CSV reports initial
commitment, commitment after the first burst and shrink, final commitment after
the bursts, and elapsed milliseconds for each phase. Compilation and process
startup are outside the timing interval. The binary result record is an
internal test format of seven little-endian 64-bit values.

Commitment comes from WANI's guest VM accounting. It excludes host allocator
storage and AOT code and does not measure the Windows resident working set.
Lower retained commitment can increase repeated-burst time because pages must
be recommitted and touched again. Compare both phases with the same workload
and toolchain when changing the cache policy.

### Measurement

The following results use Windows Server 2025 x64, Windows WASI SDK 34, Release
builds, and five fresh-process samples per version. The baseline is `74109ee`,
with the same benchmark source linked against its SDK. Times are medians;
commitment values were identical across all five samples for each version.

| Metric | Baseline | Immediate arena release | Bounded sparse cache and batched scans |
| --- | ---: | ---: | ---: |
| Initial guest commitment | 262,144 B | 262,144 B | 262,144 B |
| After first allocation burst | 17,694,720 B | 17,694,720 B | 17,694,720 B |
| After shrinking live blocks | 17,694,720 B | 589,824 B | 589,824 B |
| After all burst allocations are freed | 17,694,720 B | 471,040 B | 589,824 B |
| 16 allocation/shrink/free bursts | 2.571 ms | 55.428 ms | 39.757 ms |
| 20,000 small allocation/free pairs | 6.543 ms | 1.833 ms | 1.407 ms |

The bounded sparse cache reduced large-burst time by 28.3% compared with
immediate arena release. It retained 116 KiB more backing for headers in this
workload. The current implementation retains 96.7% less guest commitment than
the baseline after the bursts. Large-burst time still exceeds the baseline by
about 15.5 times: each cycle returns backing and must recommit and touch it
again. Small operations benefit from local coalescing and batched reclamation.
These samples describe this synthetic workload; they do not establish an
application-wide speedup.
