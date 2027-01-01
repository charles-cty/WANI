# Session mount namespace

A session contains an ordered table of mounts. Each mount maps an absolute
guest path to a host directory and specifies read-only or read-write access.
No host directory is visible by default. `input` and `output` have no special
meaning, and no drive letters are reserved.

```powershell
.\wani.exe run program.wasm --mount-ro 'C:\' C:\Apps\Base --mount 'C:\work' C:\Jobs\Current --cwd 'C:\work' -- argument
```

The mount table provides `work` as a directory. The base directory does not
need a matching entry. Missing intermediate directories are also visible as
virtual directories, so a mount at `C:\tools\sdk` can be reached when `tools`
does not exist in the base directory. Mount setup creates no host directories.
Every exposed drive or NT volume starts with a root mount.

A numbered NT volume exists only when it is mounted explicitly. For example,
`--mount '\Device\HarddiskVolume3' 'D:\foobar'` exposes that host directory at
`\Device\HarddiskVolume3`. It creates no DOS drive alias. A DOS drive mount
creates no numbered NT volume. Device numbers are independent of host disks.

Lookup uses path components and case-insensitive Windows ordinal comparison.
A more specific mount owns its complete subtree. At the same point, the last
mount wins. Missing entries return the selected provider's error. Lookup never
retries a hidden provider, including after access denial. Directory enumeration
reports the mounted root's metadata and identity at each mount point.
The broker merges namespace entries with the backing directory, removes hidden
duplicates, and applies the search mask to virtual entries with Windows ordinal
case and DOS wildcard rules. A virtual directory has a session-local identity.
An intermediate namespace directory can retain unrelated backing children.
Mount points and their namespace ancestors cannot be deleted or renamed.
Creating ordinary children requires a writable backing directory; a purely
virtual intermediate directory provides traversal and listing only.

Mounts are fixed when the session starts. Open handles retain their object and
access rights. Duplicate handles share open state; reopening a file creates
independent open state. Renames within one mount retain object identity.
Cross-mount renames return `STATUS_NOT_SAME_DEVICE`, including two mounts of
the same host directory.

The [machine profile](machine-profile.md#storage-identity) selects backing or
scoped file identity. Scoped identity treats each guest volume root as a composite
virtual volume, including its nested mounts. GUID paths, file metadata,
directory entries, and volume serial queries use the same family namespace.
Provider capacity, sector constraints, and mount access remain unchanged.

## Paths

The Win32 adapter accepts absolute drive paths, paths relative to the current
directory, paths beginning at the current drive's root, and extended drive
paths such as `\\?\C:\work\file`. The initial current directory is `C:\`;
`--cwd` selects another absolute DOS directory. Ordinary DOS paths accept both
separators.
Ordinary DOS paths resolve dot components and remove DOS name suffixes before
selecting a mount. A directory-handle-relative lookup cannot leave that directory.
DOS reserved device names are recognized in the final component, with optional
trailing dots, spaces, or a terminal colon. An extension such as `NUL.txt` is an
ordinary file name, as on current Windows. An unavailable device returns an error.

NT callers can use `\??\C:\work\file`, `\??\Volume{GUID}\work\file`, or an
explicitly mounted path such as `\Device\HarddiskVolume3\file`. The DOS object
directory exposes the mounted drive letters. Each drive link targets its volume
GUID alias. A numbered NT volume has no implicit DOS or GUID alias.
`\\?\GLOBALROOT\Device\HarddiskVolume3\file` reaches the same explicit mount
from Win32. UTF-16 guest paths convert to validated UTF-8 at the broker boundary.
Absolute PAL paths use `/` separators and an uppercase drive or
`/Device/HarddiskVolumeN/` root. The limit is 4,096 UTF-8 bytes including the root.

Extended `\\?\` paths and native NT paths preserve trailing dots and spaces.
They bypass DOS device-name and dot-component normalization. Native file lookup
rejects `.` and `..` components and `/` separators. The DOS device prefix
`\\.\` uses ordinary DOS normalization. `GetFullPathName` performs textual
normalization; DOS-to-NT conversion preserves an extended path's contents.

Alternate data streams, wildcard components in ordinary opens, control
characters, and reparse traversal are rejected. A trailing separator requires
a directory. Directory masks remain a separate operation. UNC, drive-relative
paths such as `C:file`, registry mounts,
and additional filesystem providers need their own contracts and implementations.

## Authority and accounting

Mount visibility and object access are separate. `--mount-ro GUEST HOST` allows
reads and queries. `--mount GUEST HOST` also allows the supported mutations.
Opening selects access, creation disposition, object type, attributes, sharing
and options independently. The broker checks these requests against the selected
mount and issues a session-local handle.

The existing cumulative file-write budget, maximum file extent, handle limit
and range-lock limit still apply. Inherited stdout and stderr share a separate
budget of the same configured size. Rebinding a standard-handle slot does not
move an object between budgets.

## I/O objects

Files, directories and inherited streams share the broker handle table. Startup
provides stdin, stdout and stderr IDs; zero means unavailable. Closing one
duplicate leaves the other duplicates alive. Standard-handle slots remain
guest state and can refer to any suitable guest handle.

`io_read` and `io_write` transfer bytes. They specify explicit-offset, sequential,
or append positioning; reads accept the first two. Pipe and terminal byte I/O
requires sequential positioning. Duplicates share sequential state. NT file
positions remain in the guest adapter, which uses explicit PAL offsets.

`io_query` selects object, file or volume information. `directory_query`
enumerates records with its own mask and cursor rules. `terminal_read`,
`terminal_write` and `terminal_query` provide terminal text and state.
`terminal_read` also carries console input event records; `terminal_set_mode`
changes a granted console's input or output mode. The byte
interface performs no text conversion.

See [the runtime contract](runtime-design.md) for ABI details and
[execution modes](execution-modes.md) for memory differences.

## Local devices

The SDK resolves device names before mount lookup. A null device discards
writes and reports EOF on reads. Console input and output aliases duplicate
a live console stream. Local control handles share an object across duplicate
handles. Child startup carries the local identity, type and access mask.
The broker does not interpret these identities as file grants.
The process console association is independent of its three standard handles.
Startup installs a local console device handle only when the broker grants an
attached console. Title operations use that association and the broker's
Windows title APIs. Redirecting or disabling standard streams keeps the
association; detached children have no console title access.

A virtual volume represents one exposed drive letter or explicit NT volume
root. A drive's GUID is selected by the machine profile. Its DOS link targets
that GUID alias. An explicit NT volume uses its configured numeric device name
and number. These names do not reveal host disk names. A volume handle permits
metadata queries only. A file handle selects its own backing mount for capacity, sector and
write-policy queries. One broker record supplies the backing volume's NT
device type, characteristics and Windows `GetDriveTypeW` result. The broker
locates the host volume through the granted file handle. Guest and Wine
`GetDriveType` share the same guest entry and return the host result without
local classification. NT device queries return the original two-field record.
Each query reads current host information; drive types are not cached at mount
setup. An external USB hard disk can report `DRIVE_FIXED`, as on Windows.
A volume handle selects the root mount. Geometry uses
one track per allocation unit. Disk length equals the reported unit count
times the allocation unit size. A writable mount still enforces write quotas.
