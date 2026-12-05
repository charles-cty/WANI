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
- Up to 256 KiB of reclaimable free backing can stay committed for ordinary
  reuse. In addition, previously used storage that has been allocated again
  can enter a committed reuse cache after it becomes ownerless. That cache is
  limited to one eighth of the guest commitment budget, with an 8 MiB maximum.
  A fresh allocation does not qualify on its first free. Private free blocks
  retain their owner's capacity and do not enter the additional reuse cache.
  Limits exclude metadata pages and partial pages shared with live data.

The sparse cache is separate from the 256 KiB committed cache. A scan can keep
up to another 128 KiB of header pages in the sparse cache. Between scans, newly
returned small blocks can temporarily increase retained backing. Pressure
reclamation releases all three caches; it does not wait for the batch threshold.

Native private heap creation reserves its capacity and commits only the requested
initial payload and metadata. The reserve size can exceed the guest commitment
budget. wasm32 keeps its linear allocation policy.

Private free blocks retain their owner until `HeapDestroy`. Decommit preserves
their reservation and logical capacity, including a fixed-capacity heap's
storage. An arena can contain blocks from several heaps. Destruction of one
heap preserves the other owners' live blocks.

Before allocation from a sparse block, the allocator commits the payload and
any new block header. If the unused suffix is at most 64 KiB, it can be committed
as well so that an almost exact reuse becomes a fully committed block. If that
extra commitment fails, the allocator retries only the required payload and
header. Larger suffixes stay sparse. Failed allocation gets one retry after
reclamation with no free-backing cache. In-place growth also
retries a failed commit after reclamation. Heap operations hold the guest heap
lock while they update metadata and backing. They use explicit commit calls;
page faults remain errors.

Cached complete free pages are offered to the VM manager. Other VM consumers,
including `VirtualAlloc`, section view mapping, thread stacks and `memory.grow`,
can reclaim this backing when their commitments would exceed the quota. Before
reuse, the heap claims the payload and any new header through an explicit commit.
An already committed claim preserves its contents and cancels the offer; a
reclaimed claim restores zeroed backing. The VM lock serializes claims and
reclamation without taking the guest heap lock. Metadata and partial pages stay
committed. If offer metadata cannot be allocated, the heap decommits those free
pages immediately. Cache admission is conservative after external reclamation;
an offered block can count against the cache limit until it is reused or trimmed.

The VM also has a separate bounded Placeholder address pool. It batches automatic
reservations below 2 MiB and retains at most 32 MiB across 64 free extents. The heap
sparse-cache limit applies to heap arenas; the VM pool limit applies to free host
address extents. Neither limit measures the resident working set.

Reclamation occurs during heap operations. There is no background timer.
Committed cache entries can remain after a workload stops allocating; there is
no idle-time decay. This is a bounded memory-for-speed tradeoff. Live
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
- Reuse cache bounds under 8, 32, 64, and 128 MiB budgets, first-use reclamation,
  zero-fill on cached storage, pressure eviction, and exact commitment budgets.

Run the optional benchmark from a Windows-local checkout after building:

```powershell
$options = @{
    BuildDirectory = '.\build'
    WasiSdkDirectory = 'C:\Tools\wasi-sdk-34.0-x86_64-windows'
    OutputDirectory = '.\out\heap-current'
    Samples = 5
    MemoryMiB = 64
    AddressBits = 64
}
.\tests\heap-benchmark.ps1 @options
```

Use a new output directory for each run. `Scenarios` accepts a subset of the
names below. The runner rotates scenario order between samples. Each scenario
starts a separate guest process and performs 16 cycles. Cycle zero is reported
as cold; cycles 1 through 15 include reuse and cache admission. The default
suite uses five independent processes per scenario, or 800 recorded cycles.

| Scenario | Work per cycle |
| --- | --- |
| `shrink` | Allocate 32 blocks from 32 KiB to 1 MiB, touch each page, shrink to 65 bytes, free |
| `free` | Same sizes and page touches, free without shrink |
| `single` | Allocate, touch and free one 4 MiB block |
| `untouched` | Allocate and free 32 blocks without guest payload access |
| `zero` | Request zero-filled blocks; verify every byte before page touches and free |
| `full` | Write and verify every payload byte before free |
| `survivors` | Keep even slots alive across cycles; vary odd-slot sizes and permute release order |
| `private` | Create a private heap, allocate and touch blocks, destroy the heap |
| `small` | 20,000 pairs of 32-byte and 33-byte allocation/free operations |
| `pressure` | Reserve most of the budget outside the heap; attempt twelve 1 MiB allocations with 8 MiB left |

Every touched location is checked. The survivor workload checks retained data
before writing it again. Allocation failures are allowed only in the pressure
scenario, which requires both successes and failures on each cycle. The suite
also checks the heap after each normal cycle. A failed guest stops the run;
completed raw samples remain in the output directory.

Phase timers separate allocation, touching, shrinking, and freeing. Compilation,
startup, commitment queries and bulk verification are outside the timing
intervals. Required success checks remain within operations. The small scenario
reports its combined loop in the allocation column. The full-write loop includes
pattern generation; it is not a memory-bandwidth benchmark.

Outputs include `cycles.csv`, `summary.csv`, binary records, and `metadata.json`
with environment, compiler and artifact identities. Each binary record holds
16 little-endian 64-bit fields defined by `Record` in `tests/heap-workloads.c`.
The summary reports the median of per-process mean warm-cycle times, the range
of those means, pooled warm-cycle P95, phase medians, observed commitment and
allocation failures. P95 includes cache admission in cycle one. Do not add phase
medians to derive a total median. The maximum commitment is sampled at phase
boundaries, not a continuously observed peak.

Commitment comes from WANI's guest VM accounting. It excludes host allocator
storage and AOT code and does not measure the Windows resident working set.
The suite measures single-thread workloads; existing SDK tests check concurrent
heap correctness, but these results do not establish scalability or idle-time
behavior. The wasm32 option retains standard linear memory, so its results
serve as a reference with a different memory contract.

## Measured results

The table below predates the VM offer protocol and Placeholder batch pool. It
records the committed-cache change only; it is not a measurement of the current
combined implementation.

The baseline uses allocator commit `d0105be` (documentation head `1717915`).
Both versions use the same expanded workload and runner, Windows Server 2025
x64 build 26100, Windows WASI SDK 34 and Release builds. Each scenario uses five
fresh processes with a 64 MiB guest commitment budget. Retained evidence is in
[evidence/heap](evidence/heap/README.md).

Times below are milliseconds per warm cycle: the median across five process
means, each mean taken over cycles 1 through 15. The small row covers 20,000
pairs per cycle. All other rows cover the operations listed above.

| Scenario | Before | After | Time reduction |
| --- | ---: | ---: | ---: |
| Shrink and free | 2.400 | 1.264 | 47.3% |
| Free without shrink | 2.413 | 1.268 | 47.4% |
| Single 4 MiB block | 0.543 | 0.035 | 93.6% |
| Untouched payload | 0.331 | 0.157 | 52.4% |
| Zero-filled allocation | 5.642 | 4.186 | 25.8% |
| Full payload writes | 18.236 | 16.994 | 6.8% |
| Mixed lifetimes | 1.290 | 0.597 | 53.7% |
| Private heap destruction | 2.363 | 1.265 | 46.5% |
| Small allocations | 1.279 | 1.281 | Approximately unchanged |
| Quota pressure | 0.988 | 0.066 | 93.3% |

The pressure case has the same 400 expected allocation failures across 80 cycles
in each version. Retained usable blocks avoid repeated commitment on the
successful requests. Failed requests still trigger pressure reclamation.

This improvement costs memory. In the shrink and free scenarios, final guest
commitment increases from 589,824 B (0.56 MiB) to 8,683,520 B (8.28 MiB). Initial
commitment and the first burst's peak remain 262,144 B and 17,694,720 B. The
single-block case retains 4,460,544 B after repeated use instead of 266,240 B.
The mixed-lifetime case's maximum observed commitment rises from 17,784,832 B
to 20,865,024 B. Full-write work is dominated by guest computation and gains
less from the cache. Cold-cycle times remain close to the baseline.

At a 32 MiB budget, the additional cache is limited to 4 MiB. The shrink and
free scenarios retain 4,325,376 B (4.13 MiB), with less speed improvement. A
4 MiB payload plus its header does not fit that cache, so the single-block case
continues to decommit. The wasm32 reference retains its grown linear memory;
its faster reuse does not provide native page reclamation.

These results support bounded caching for repeated large allocations. They do
not establish an application-wide speedup or reduced physical RAM consumption.

## VM recovery and address-pool measurement

The subsequent VM offer protocol and Placeholder pool were measured with the
same 64 MiB workload, five processes per scenario and 800 cycles. The complete
results are in [vm-pool-64m](evidence/heap/vm-pool-64m/summary.csv). The earlier
measurement was recorded separately; these are not interleaved paired samples.

| Scenario | Previous cache implementation, ms | VM recovery and pool, ms |
| --- | ---: | ---: |
| Shrink and free | 1.264 | 1.304 |
| Free without shrink | 1.268 | 1.304 |
| Single 4 MiB block | 0.035 | 0.031 |
| Untouched payload | 0.157 | 0.192 |
| Zero-filled allocation | 4.186 | 4.278 |
| Full payload writes | 16.994 | 17.007 |
| Mixed lifetimes | 0.597 | 0.622 |
| Private heap destruction | 1.265 | 1.280 |
| Small allocations | 1.281 | 1.476 |
| Quota pressure | 0.066 | 0.089 |

Final guest commitment is unchanged in these workloads, and the pressure
scenario has the same 400 expected allocation failures. Registering and claiming
free pages adds work. The small-loop time increased by about 15%, and untouched
and pressure cases also slowed down. The single-block cache keeps its large
improvement over the original decommit policy. These changes fix shared-budget
allocation failures and bound retained placeholders; they do not provide a
general throughput increase. The native VM integration test separately confirms
that 64 allocations of 64 KiB use at most two system placeholder reservations,
and that a complete warm repeat needs no further system reservation. Placeholder
splits, replacement calls and physical page work still have costs.
