# Machine profiles and resource identity

Use a machine profile to select the guest system environment. The broker
validates the profile before it starts the root worker. The root and its
children share one resolved machine and one resource identity namespace.

The profile selects defaults. Mounted resources still supply their actual I/O
constraints and live state. A profile grants no file, registry, or device access.

## Commands

```powershell
.\wani.exe machine template --output private.machine
.\wani.exe machine validate private.machine
.\wani.exe machine effective private.machine
.\wani.exe run .\program.wasm --machine private.machine --mount-ro 'C:\' $PWD
.\wani.exe run-pe .\program.exe --machine private.machine --mount-ro 'C:\' $PWD
```

`template` selects scoped storage identity and UTC. Without `--machine`, WANI
keeps its previous defaults: en-US, ANSI 1252, OEM 437, the host time zone, and
backing file identity. `--machine` works with `run`, `run-native`, and `run-pe`.
The compile-only command does not accept it.

`effective` prints the resolved code pages. It keeps `storage.namespace=session`
as a policy value; it never exports the session key. A fixed namespace remains
in the profile output. Protect that file when the namespace must remain private.

## Declarative schema

`src/common/machine_fields.inc` defines field names, types, defaults, text
capacities, and supported numeric ranges. It drives the C++ profile, the
fixed-width guest snapshot, parsing, writing, validation, and comparison.
`src/common/nls_code_pages.inc` defines the packaged legacy code pages and drives
both NLS embedding and NT section lookup.

The file format starts with `WANI-MACHINE 1`. Subsequent lines contain
`property=value`. Blank lines and lines that start with `#` are allowed. Spaces
around a property or value are removed. Values have no quotes or escape syntax.
LF and CRLF are accepted. Property values use ASCII identifiers, which are a
subset of UTF-8. Unknown fields, duplicate fields, embedded NULs, bad integers,
and files larger than 64 KiB are rejected. Output uses ASCII and LF, without a BOM.
`--output` creates a new file and fails if the path already exists.

| Property | Default | Meaning |
| --- | --- | --- |
| `identity.computer` | `WORKSTATION` | Guest NetBIOS/DNS computer name (1–15 ASCII identifier chars) |
| `identity.user` | `User` | Guest local user account name |
| `storage.volume_label` | `Windows` | Guest volume label reported by volume queries |
| `nls.system_locale` | `en-US` | System default locale name |
| `nls.user_locale` | `en-US` | User default locale name |
| `nls.ui_locale` | `en-US` | Initial install and default UI language |
| `nls.ansi_code_page` | `0` | ANSI code page; 0 derives it from the system locale |
| `nls.oem_code_page` | `0` | OEM code page; 0 derives it from the system locale |
| `time.zone` | `host` | `host`, or a Windows time zone key such as `UTC` |
| `storage.identity` | `backing` | `backing` or `scoped` |
| `storage.namespace` | `session` | `session`, or 32 lowercase hexadecimal digits |
| `network.ip` | `192.168.1.100` | Virtual IPv4 address reported by `iphlpapi` |
| `network.dns` | `8.8.8.8` | Virtual DNS server IPv4 address reported by `iphlpapi` |
| `network.mac` | `auto` | `auto` (derived locally-administered MAC) or `xx-xx-xx-xx-xx-xx` |

The locale resolver requires a Windows LCID supported by the current adapter.
Custom locales and an initial UI language name longer than 38 characters are
rejected. Supported legacy code pages are 437, 850, 866, 874, 932, 936, 949, 950,
1250 through 1258, and 20127. UTF-8 uses code page 65001. Unsupported profiles
fail. WANI keeps the selected encodings.

CPU counts, processor masks, core and cache topology, NUMA nodes, and CPU sets
come directly from the host. These properties are outside the profile schema.
The PEB and system information use the host processor count and active mask.
The wasm32 adapter converts pointer-sized topology fields to the 32-bit ABI.

OS version, product type, suite and service pack, page size, and allocation
granularity also come from a read-only host snapshot. The broker rejects a
host memory geometry that the runtime cannot implement. Version APIs, the PEB,
and Wine version helpers use the same snapshot, including applications without
OS compatibility manifests. These properties have no profile overrides or
fabricated defaults.

Firmware queries preserve host errors. An unavailable platform role is
unspecified; an unavailable audio query reports zero devices and its error.
The broker reads network interface models, MTUs, types, link speeds and state
from the host. Interface indices, aliases, GUIDs and physical addresses use
guest identities. Virtual IP and DNS settings remain application configuration.
Network interface queries and security health queries return host query errors.

Guest memory capacity and usage still come from the family resource budget.
`--memory-mib` sets that budget. The profile does not duplicate live memory state.

## Probe a machine

Run the same binary on the authorized source machine:

```powershell
.\wani.exe machine probe --output observed.machine
.\wani.exe machine diff observed.machine private.machine
.\wani.exe machine validate observed.machine
```

The probe records system and user locales, one default UI language, ANSI and
OEM code pages, and the time zone key.
It selects scoped identity for later use.
It excludes hardware serial numbers, host paths, usernames, SIDs, credentials,
and transient state. It probes the machine where the command runs. To inspect
another machine, run the command there and transfer the output file.

An observation can exceed WANI's execution support. Parsing and `diff` retain
such values; `validate`, `effective`, and execution reject them. The probe does
not change the source machine.

The observed file is a configuration sample. It does not copy drivers,
language resources, NLS tables, registry contents, or storage devices.

## NLS scopes and encoding

The system locale, user locale, and initial UI language are separate fields.
Code pages derive from the system locale, not from the UI language. Explicit
code page numbers can override these defaults, including UTF-8.

Win32 and NT default locale queries use the same snapshot. The native Wine
NTDLL receives the profile code pages before it applies the application's
existing `activeCodePage` manifest rules. Thread locale changes remain thread
state. `CP_THREAD_ACP` resolves through the thread locale. Each Wine CRT keeps
its existing `setlocale` state and category rules.

| Boundary | Encoding or data source |
| --- | --- |
| Profile | ASCII identifiers in UTF-8 |
| NT and Win32 W strings | UTF-16 |
| Win32 A conversion wrappers | Resolved code page for the API |
| CRT narrow text | CRT locale and the API's CRT rules |
| Console A I/O | Actual bound console input or output code page |
| Files, redirected standard streams, and pipes | Unchanged bytes |

Console code pages belong to the bound console. The profile cannot claim a
different console encoding while keeping the same byte I/O implementation.

The packaged Wine tables provide native NLS data and guest NLS sections.
The broker text service still uses Windows conversion, classification, and
locale data. Guest locale-info requests skip host user format overrides.
This version exposes one initial UI language and locale default formats.
Profile fields for preferred-language lists, custom date and currency overrides,
keyboard layouts, and geographic region are unsupported and rejected.
Applications can continue to use the implemented Wine thread and CRT APIs.

A locale name does not pin a database version. Use the native package identity
and the host OS version when recording comparison results. Full cross-host NLS
reproducibility requires a common text-service data implementation.

## Storage identity

The existing host file adapter is the storage provider. A mount binds a guest
path to an authorized directory. In `scoped` mode, each guest drive is one
composite virtual volume. Nested providers remain separate mount authorities
inside that volume. Mount boundaries still restrict rename and other operations.

The broker derives guest identities with Windows CNG HMAC-SHA-256. Separate
domains identify volumes, volume GUID paths, and files. The namespace key stays
in the broker. A file identity includes the backing volume and 128-bit file ID
as inputs; it does not depend on the filename or handle number.

The mapping applies to file ID, index, stat, combined handle metadata, directory
enumeration, volume serial, volume attributes, and volume GUID path queries.
The 64-bit file index is the first eight bytes of the mapped 128-bit file ID.
The 32-bit volume serial is the low 32 bits of the mapped 64-bit volume identity.
Directory fast paths and synthetic mount directories use the same mapping.

These rules preserve hard-link identity, open-handle identity after rename,
and consistency between path and handle queries within the same guest drive.
The same backing file exposed through different guest drives has a distinct
guest volume identity. File deletion and replacement retain the backing file
system's identity lifetime and ID reuse limits.

`storage.namespace=session` creates a random 128-bit namespace for each process
family. All descendants share it. A fixed 32-digit namespace makes identities
repeatable across runs with the same drive layout and backing objects. A fixed
namespace permits linking those runs. Use separate random namespaces for
separate privacy domains. Shortened identifiers have finite collision space.

In `backing` mode, file and volume metadata retain the existing provider
identities. Volume GUID paths still name WANI's virtual drives. They do not
grant access to Windows host volume GUID paths.

## Physical constraints and access

Identity policy never changes data, capacity, free space, sector sizes,
alignment, file-system capabilities, drive type, access checks, or I/O results.
These values remain tied to the actual provider. They can still reveal host
properties. The host descriptor and the virtual storage descriptor have
different roles: the latter reports a virtual bus and supplies no physical
manufacturer serial number.

Physical disks, firmware, SMART, and hardware identity services require a
separate device authority model. This implementation exposes the existing
supported virtual-device controls and returns their existing errors for other
requests. A directory mount grants no raw-device access. A probe file cannot
substitute for a bound physical device or a hardware-backed operation.

## Execution boundary

The snapshot uses `WANI_STARTUP_MACHINE` over the existing `startup_read`
service. It contains fixed-width values and UTF-16 arrays, with no pointers or
namespace key. Transport version 31 carries the snapshot in `Startup`.
Rebuild the broker, workers, and SDKs together.

The machine profile controls supported WANI APIs. Native code still executes
native CPU instructions. Timers, scheduling, shared resources, explicit host
mount contents, and backend capabilities remain observable. Use the profile
with WANI's existing LPAC, mount grants, and resource limits.

## Verification

`machine_profile` tests schema parsing, serialization, comparison, observations,
unsupported values, duplicate fields, invalid text, and input bounds.
It also builds on Linux with a C++17 compiler and `-Isrc`.

`machine_resources` tests scoped identities, hard links, inherited handles,
directory entries, cross-run namespaces, volume metadata consistency,
unchanged sector constraints, locale separation, code-page conversion, and UTC.

`machine_native_guest`, `machine_guest_wasm32`, and `machine_guest_wasm64`
exercise the CLI and guest APIs with Chinese system locale, German user locale,
Japanese UI language, code pages 936 and 65001, and scoped volume GUID reopening.

The adapter also routes NT UTC/local tick conversion through the selected
zone's current bias. Calendar conversion uses dated rules through the broker.
The native Wine bridge uses the same provider for current zones, enumeration,
annual rules, effective years, and standard and dynamic calendar conversion.
