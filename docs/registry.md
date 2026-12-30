# Registry

Each `wani run` has a private Windows application hive. The root guest process
and its descendants share the hive. Each guest process has its own open key
handles and predefined root overrides. A change to a value is visible to all
processes in the family when they read the key.

The broker creates a temporary hive on the first registry access and removes
it after the family exits. To retain the hive across runs, specify its file:

```powershell
.\wani.exe run .\app.wasm --registry-hive C:\state\app.hiv
```

The broker creates the file if it is absent. The broker opens the hive for
exclusive use while the family runs. The path is a host path and is independent
of the guest file mounts.

On initialization, the broker fills missing hardware and OS profile values
from its host whitelist. Values already in the hive keep their type and data.
The whitelist includes security and service state. Missing or unreadable host
values remain absent. Security health APIs query the host directly.

## Roots and access

| Predefined root | Path inside the guest NT registry |
| --- | --- |
| `HKEY_LOCAL_MACHINE` | `\Registry\Machine` |
| `HKEY_USERS` | `\Registry\User` |
| `HKEY_CURRENT_USER` | `\Registry\User\S-1-5-21-0-0-0-1000` |
| `HKEY_CLASSES_ROOT` | `\Registry\Machine\Software\Classes` |
| `HKEY_CURRENT_CONFIG` | `\Registry\Machine\System\CurrentControlSet\Hardware Profiles\Current` |

The guest starts with these roots and can populate them. The fixed SID in
the default user path matches `TokenUser` and `TokenOwner` in the guest token.
Win32 and NT use the same hive, and `RegOverridePredefKey` changes Win32
root resolution in the calling guest process. The override keeps the key open
with the access of the supplied handle. A null target restores the original
root mapping.

The broker loads the hive with `NtLoadKeyEx` and retains the native key handles.
It resolves paths relative to granted roots, rejects registry links, and
checks access and handle limits. Guest `\Registry` paths resolve within the
private hive. Registry operations add no native imports to the worker. Native
Windows requests from the worker process remain subject to its LPAC token.

## API coverage

The SDK exposes open, create, query, enumeration, set, delete, close, flush,
and predefined root override operations. The Win32 registry functions are
available through `advapi32.dll` in the PE SDK. ANSI functions use the guest
ANSI code page. The NT interface supports the basic, node, full, and name
information records for keys, as applicable to the operation, and the basic,
full, partial, and aligned value information records.

The broker counts open key grants and retained overrides toward `--handles`.
Registry create and set requests have a family-wide byte budget initialized
from `--write-mib`. This budget is separate from file writes. Each request and
response fits within the 64 KiB transport limit, including its headers.

The two WOW64 flags select the same guest view. The SDK supports the machine
classes subtree for HKCR. Merging per-user classes, APC notifications,
transactions, custom security descriptors, registry links, guest hive
load/unload, and inherited key handles are outside the supported subset.

## Handle tags and change events

`NtSetInformationKey` class 5 stores a 32-bit tag on an open key grant.
`NtQueryKey` class 7 reads it. Duplicates share the tag.

`NtNotifyChangeKey` supports one asynchronous event per open key grant.
The key must grant `KEY_NOTIFY`. Select name changes, last-set changes or
both. A watch can include subkeys. The guest accepts the thread-agnostic
flag. Supply a writable I/O status block and omit APCs and data buffers.

The broker registers a Windows change event inside the private hive.
A guest thread polls the event, writes the status and signals the supplied
guest event. A completed watch must be registered again. Closing the last
guest handle ends an outstanding watch with `STATUS_NOTIFY_CLEANUP`.
Keep the status block valid until the guest event is signaled.
