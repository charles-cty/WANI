@{
    # Ids match workloads.c and oracle.cs. Count is work per measured cycle.
    Workloads = @(
        @{ Id = 0; Name = 'empty'; Count = 1; Unit = 'session' }
        @{ Id = 1; Name = 'integer'; Count = 200000; Unit = 'iterations' }
        @{ Id = 2; Name = 'float'; Count = 200000; Unit = 'iterations' }
        @{ Id = 3; Name = 'branch-call'; Count = 100000; Unit = 'calls' }
        @{ Id = 4; Name = 'memory-sequential'; Count = 1048576; Unit = 'bytes' }
        @{ Id = 5; Name = 'memory-permuted'; Count = 1048576; Unit = 'bytes' }
        @{ Id = 6; Name = 'host-call'; Count = 50000; Unit = 'calls' }
        @{ Id = 7; Name = 'file-64b'; Count = 256; Unit = 'reads'; BytesPerUnit = 64 }
        @{ Id = 8; Name = 'file-64k'; Count = 16; Unit = 'reads'; BytesPerUnit = 65536 }
        @{ Id = 9; Name = 'file-random'; Count = 64; Unit = 'reads'; BytesPerUnit = 4096 }
        @{ Id = 10; Name = 'mapping'; Count = 1048576; Unit = 'bytes'; Runtimes = @('native', 'wasm64') }
        @{ Id = 11; Name = 'heap'; Count = 16; Unit = 'allocations' }
        @{ Id = 12; Name = 'threads-1'; Count = 100000; Unit = 'iterations' }
        @{ Id = 13; Name = 'threads-2'; Count = 100000; Unit = 'iterations' }
        @{ Id = 14; Name = 'threads-4'; Count = 100000; Unit = 'iterations' }
        @{ Id = 15; Name = 'thread-start'; Count = 4; Unit = 'threads' }
        @{ Id = 16; Name = 'lock-uncontended'; Count = 10000; Unit = 'acquisitions' }
        @{ Id = 17; Name = 'lock-contended'; Count = 10000; Unit = 'acquisitions' }
        @{ Id = 18; Name = 'text-histogram'; Count = 16; Unit = 'reads'; BytesPerUnit = 65536 }
        @{ Id = 19; Name = 'allocate-idle'; Count = 16; Unit = 'allocations' }
        @{ Id = 20; Name = 'write-64b'; Count = 256; Unit = 'writes'; BytesPerUnit = 64 }
        @{ Id = 21; Name = 'write-64k'; Count = 16; Unit = 'writes'; BytesPerUnit = 65536 }
        @{ Id = 22; Name = 'file-metadata'; Count = 256; Unit = 'queries' }
        @{ Id = 23; Name = 'wait-wake'; Count = 256; Unit = 'round-trips' }
    )
}
