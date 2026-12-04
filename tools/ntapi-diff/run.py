# SPDX-License-Identifier: Apache-2.0
"""Build, record, and compare a Win32 workload on Windows and WANI."""

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

TOOL = Path(__file__).resolve().parent
ROOT = TOOL.parent.parent
NT_NAME = re.compile(r"Nt[A-Z][A-Za-z0-9]*")
CASE_KEYS = {
    "sources", "main", "arguments", "input", "stdin", "native_flags", "guest_flags",
    "native_libraries", "ignore_ntapi", "ignore_streams", "text_streams", "environment",
}
GUEST_RECORD = re.compile(rb"\x1eWANI-NT ([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{8})!\n")
NATIVE_RECORD = re.compile(r"(\d+) (begin|end|return) (\d+)(?: (Nt\w+) ([0-9a-fA-F]{8}))?")


@dataclass(frozen=True)
class Call:
    thread: int
    name: str
    status: str


def execute(argv, cwd, **kwargs):
    return subprocess.run(argv, cwd=cwd, check=True, **kwargs)


def stdout(argv, cwd):
    return execute(argv, cwd, stdout=subprocess.PIPE, text=True, encoding="utf-8").stdout


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_case(path):
    with path.open("rb") as file:
        case = tomllib.load(file)
    if unknown := case.keys() - CASE_KEYS:
        raise ValueError(f"unknown case keys: {', '.join(sorted(unknown))}")
    for key, value in case.items():
        if key in {"main", "input", "stdin"}:
            if not isinstance(value, str) or not value:
                raise ValueError(f"{key} must be a nonempty string")
        elif key == "environment":
            if not isinstance(value, dict) or any(
                not name or "=" in name or "\0" in name or not isinstance(entry, str) or "\0" in entry
                for name, entry in value.items()
            ):
                raise ValueError("environment must map names to strings")
            if len({name.upper() for name in value}) != len(value):
                raise ValueError("environment names must be unique ignoring case")
        elif not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise ValueError(f"{key} must be an array of strings")
    if not case.get("sources"):
        raise ValueError("sources must name at least one C or C++ file")
    if case.get("main", "argv") not in {"argv", "void"}:
        raise ValueError("main must be argv or void")
    if any(not NT_NAME.fullmatch(name) for name in case.get("ignore_ntapi", [])):
        raise ValueError("ignore_ntapi requires exact Nt API names")
    streams = set(case.get("ignore_streams", [])) | set(case.get("text_streams", []))
    if streams - {"stdout", "stderr"}:
        raise ValueError("stream options accept stdout and stderr")
    return case


def build_workload(args, case):
    out = args.output
    sdk = args.build / f"win{args.bits}" / "sdk"
    wasi = args.wasi_sdk
    library = sdk / "lib" / "wani-win32.a"
    sources = [(args.case.parent / source).resolve(strict=True) for source in case["sources"]]
    suffixes = {".c", ".cc", ".cpp", ".cxx"}
    if any(source.suffix.lower() not in suffixes for source in sources):
        raise ValueError("sources must have .c, .cc, .cpp, or .cxx extensions")
    main = case.get("main", "argv")

    native_objects = []
    native_common = ["/nologo", "/c", "/O2", "/utf-8", "/DWIN32_LEAN_AND_MEAN"]
    native_main = "_main" if args.bits == 32 else "main"
    marker_main = "_wani_diff_main" if args.bits == 32 else "wani_diff_main"
    for index, source in enumerate(sources):
        obj = out / f"native-{index}.obj"
        flags = [*native_common, *case.get("native_flags", [])]
        if source.suffix.lower() != ".c":
            flags += ["/TP", "/EHsc", "/std:c++17"]
        execute(["cl.exe", *flags, f"/Fo{obj}", source], out)
        # Compile a real main first so the C and C++ frontends keep their main semantics.
        wrapped_obj = out / f"native-workload-{index}.obj"
        execute([wasi / "bin/llvm-objcopy.exe", "--redefine-sym",
                 f"{native_main}={marker_main}", obj, wrapped_obj], out)
        native_objects.append(wrapped_obj)
    for name in ("marker", "native-main"):
        obj = out / f"native-{name}.obj"
        flags = [*native_common]
        if main == "void":
            flags.append("/DWANI_DIFF_MAIN_VOID")
        execute(["cl.exe", *flags, f"/Fo{obj}", TOOL / f"{name}.c"], out)
        native_objects.append(obj)
    executable = out / "workload.exe"
    execute(["link.exe", "/nologo", "/subsystem:console", f"/out:{executable}",
             *native_objects, "kernel32.lib", "ntdll.lib", *case.get("native_libraries", [])], out)
    pe = executable.read_bytes()
    pe_offset = int.from_bytes(pe[0x3C:0x40], "little")
    machine = int.from_bytes(pe[pe_offset + 4:pe_offset + 6], "little")
    if machine != {32: 0x14C, 64: 0x8664}[args.bits]:
        raise ValueError(f"native linker emitted unexpected PE machine 0x{machine:04x}")

    if args.bits == 32:
        target = ["--target=wasm32-wasip1", f"--sysroot={wasi / 'share/wasi-sysroot'}"]
    else:
        target = ["--target=wasm64-unknown-unknown", "-nostdlibinc", "-D_WIN64",
                  "-D_NO_CRT_STDIO_INLINE", "-isystem", sdk / "include/msvcrt"]
    common = [*target, "-O2", "-matomics", "-mbulk-memory", "-fno-builtin", "-fshort-wchar",
              "-D_WIN32", "-DWIN32_LEAN_AND_MEAN", f"-I{sdk / 'include'}", f"-I{ROOT / 'src'}"]
    guest_objects = []
    for index, source in enumerate([*sources, TOOL / "marker.c"]):
        obj = out / f"guest-{index}.o"
        flags = [*common]
        if index < len(sources):
            flags += case.get("guest_flags", [])
        if source.suffix.lower() != ".c":
            flags += ["-x", "c++", "-std=c++17", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"]
        execute([wasi / "bin/clang.exe", *flags, "-c", source, "-o", obj], out)
        guest_objects.append(obj)
    entry = {"argv": "__main_argc_argv", "void": "__main_void"}[main]
    # The WASI C++ frontend can emit a regular main symbol that calls the
    # internal entry. The SDK startup calls the internal entry directly.
    symbols = stdout([wasi / "bin/llvm-nm.exe", "--defined-only", "--format=posix", *guest_objects], out)
    entries = re.findall(r"^(__main_(?:argc_argv|void)) T ", symbols, re.MULTILINE)
    if entries != [entry]:
        raise ValueError(f"expected one guest {entry} entry, found {entries}")

    module = out / "workload.wasm"
    carrier = out / "workload-carrier.wasm"
    link = [wasi / "bin/wasm-ld.exe", "-m", f"wasm{args.bits}", "--no-entry", "--export=wani_main",
            "--export-memory", "--shared-memory", "--import-memory=wani_v3,memory",
            "--max-memory=268500992", "--export-if-defined=wani_thread_start", "--export=__stack_pointer",
            "--export=__wasm_init_tls", "--export=__tls_size", "--export=__tls_align",
            "--global-base=65536", "--no-stack-first", "-z", "stack-size=65536"]
    execute([*link, *guest_objects[:-1], library, "-o", module], out)
    execute([*link, f"--export={entry}", "--export=wani_diff_emit", "--export=wani_diff_enter",
             "--export=wani_diff_leave", *guest_objects, library, "-o", carrier], out)

    symbols = stdout([wasi / "bin/llvm-nm.exe", "--defined-only", "--format=posix", library], out)
    names = set(re.findall(r"^(Nt[A-Z][A-Za-z0-9]*) T ", symbols, re.MULTILINE))
    candidates = out / "guest-probes.txt"
    candidates.write_text("\n".join(sorted(names)) + "\n", encoding="ascii")
    native_probes = stdout(["dtrace.exe", "-ln", "syscall::Nt*:return"], out)
    native_names = set(re.findall(r"\b(Nt[A-Z][A-Za-z0-9]*)\s+return\s*$", native_probes, re.MULTILINE))
    if not {"NtClose", "NtSetEvent"} <= native_names:
        raise ValueError("DTrace syscall inventory is incomplete")
    (out / "native-probes.txt").write_text("\n".join(sorted(native_names)) + "\n", encoding="ascii")

    instrument = TOOL / "instrument" / "Cargo.toml"
    binary_dir = instrument.parent / "target"
    execute(["cargo.exe", "build", "--locked", "--quiet", "--manifest-path", instrument,
             "--target-dir", binary_dir], out)
    traced = out / "workload-trace.wasm"
    mapping = out / "events.txt"
    execute([binary_dir / "debug/wani-ntapi-instrument.exe", carrier, candidates, traced, mapping], out)
    events = {}
    for line in mapping.read_text(encoding="ascii").splitlines():
        event, name = line.split()
        events[int(event, 16)] = name
    return executable, module, traced, events, native_names


def native_trace(raw):
    records = []
    for line in raw.splitlines():
        if not line.strip() or line.strip() == "ready":
            continue
        match = NATIVE_RECORD.fullmatch(line.strip())
        if not match:
            raise ValueError(f"unexpected DTrace record {line!r}")
        tick, kind, thread, name, status = match.groups()
        if (kind == "return") != (name is not None):
            raise ValueError(f"unexpected DTrace record {line!r}")
        records.append((int(tick), kind, int(thread), name, status))
    records.sort(key=lambda record: record[0])
    bounds = [record for record in records if record[1] != "return"]
    if len(bounds) != 2 or [item[1] for item in bounds] != ["begin", "end"] or bounds[0][2] != bounds[1][2]:
        raise ValueError("native main did not produce one complete trace scope")
    calls = [
        Call(thread, name, status.lower())
        for tick, kind, thread, name, status in records
        if kind == "return" and bounds[0][0] < tick < bounds[1][0]
    ]
    return bounds[0][2], calls


def guest_trace(raw, events):
    records = [tuple(int(field, 16) for field in item.groups()) for item in GUEST_RECORD.finditer(raw)]
    application_stderr = GUEST_RECORD.sub(b"", raw)
    if b"\x1eWANI-NT " in application_stderr:
        raise ValueError("invalid guest trace record")
    markers = [(index, thread, event) for index, (thread, event, _) in enumerate(records) if event < 2]
    if len(markers) != 2 or [item[2] for item in markers] != [0, 1] or markers[0][1] != markers[1][1]:
        raise ValueError("guest main did not produce one complete trace scope")
    first, last = markers
    return first[1], [Call(tid, events[event], f"{status:08x}")
                      for tid, event, status in records[first[0] + 1:last[0]]], application_stderr


def prepare_workload(directory, args, case):
    directory.mkdir()
    inputs = directory / "input"
    if fixture := case.get("input"):
        shutil.copytree(args.case.parent / fixture, inputs)
    else:
        inputs.mkdir()
    (directory / "output").mkdir()


def observation(directory, exit_code, stderr, case):
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def stream(data, key):
        if key in case.get("ignore_streams", []):
            return None
        if key in case.get("text_streams", []):
            data = data.replace(b"\r\n", b"\n")
        return {"size": len(data), "sha256": digest(data)}

    return {
        "exit_code": exit_code & 0xFFFFFFFF,
        "stdout": stream((directory / "stdout.bin").read_bytes(), "stdout"),
        "stderr": stream(stderr, "stderr"),
        "output": {
            path.relative_to(directory / "output").as_posix():
                {"size": path.stat().st_size, "sha256": digest(path.read_bytes())}
            for path in sorted((directory / "output").rglob("*")) if path.is_file()
        },
    }


def capture_native(args, case, executable, directory):
    prepare_workload(directory, args, case)
    stdin = str((args.case.parent / case["stdin"]).resolve(strict=True)) if "stdin" in case else "NUL"
    request = directory / "request.json"
    write_json(request, {"executable": str(executable), "stdin": stdin, "timeout": args.timeout,
                         "arguments": case.get("arguments", []),
                         "environment": case.get("environment", {})})
    execute(["pwsh.exe", "-File", TOOL / "capture-native.ps1", request], directory)
    process = json.loads((directory / "process.json").read_text(encoding="utf-8"))
    if process["timed_out"]:
        raise ValueError("native workload timed out")
    main, calls = native_trace((directory / "trace.txt").read_text(encoding="ascii"))
    observed = observation(directory, process["exit_code"], (directory / "stderr.bin").read_bytes(), case)
    save_calls(directory, main, calls)
    return main, calls, observed


def capture_guest(args, case, module, directory, events=None):
    prepare_workload(directory, args, case)
    argv = [args.build / "wani.exe", "run", module, directory / "input", directory / "output",
            "--timeout-ms", str(args.timeout * 1000)]
    if "stdin" in case:
        argv += ["--stdin"]
    for name, value in case.get("environment", {}).items():
        argv += ["--env", f"{name}={value}"]
    argv += ["--", *case.get("arguments", [])]
    stdin_path = args.case.parent / case["stdin"] if "stdin" in case else Path("NUL")
    with (stdin_path.open("rb") as stdin, (directory / "stdout.bin").open("wb") as out,
          (directory / "stderr.bin").open("wb") as err):
        result = subprocess.run(argv, cwd=directory, stdin=stdin, stdout=out, stderr=err,
                                timeout=args.timeout + 10, check=False)
    stderr = (directory / "stderr.bin").read_bytes()
    if events is None:
        return observation(directory, result.returncode, stderr, case)
    main, calls, app_stderr = guest_trace(stderr, events)
    (directory / "application-stderr.bin").write_bytes(app_stderr)
    save_calls(directory, main, calls)
    return main, calls, observation(directory, result.returncode, app_stderr, case)


def save_calls(directory, main, calls):
    write_json(directory / "calls.json", {"main_thread": main, "calls": [asdict(call) for call in calls]})


def signatures(main, calls, skipped):
    """Keep main-thread ordering and disregard scheduling between worker threads."""
    by_api = defaultdict(list)
    workers = defaultdict(Counter)
    for call in calls:
        if call.name in skipped:
            continue
        if call.thread == main:
            by_api[call.name].append(call.status)
        else:
            workers[call.name][call.status] += 1
    return {name: {"main": by_api[name], "workers": dict(workers[name])}
            for name in by_api.keys() | workers.keys()}


def stable(values):
    return all(value == values[0] for value in values)


def same_call_counts(left, right):
    return (len(left["main"]) == len(right["main"])
            and sum(left["workers"].values()) == sum(right["workers"].values()))


def compare(native, guest, plain, events, native_probes, skipped):
    native_signatures = [signatures(main, calls, skipped) for main, calls, _ in native]
    guest_signatures = [signatures(main, calls, skipped) for main, calls, _ in guest]
    native_seen = set().union(*(run.keys() for run in native_signatures))
    guest_seen = set().union(*(run.keys() for run in guest_signatures))
    comparable = native_probes & set(events.values()) & (native_seen | guest_seen)
    traces = {}
    for name in sorted(comparable):
        absent = {"main": [], "workers": {}}
        left = [run.get(name, absent) for run in native_signatures]
        right = [run.get(name, absent) for run in guest_signatures]
        if not stable(left) or not stable(right):
            verdict = "unstable"
        elif left[0] == right[0]:
            verdict = "match"
        elif name not in native_seen or name not in guest_seen:
            verdict = "path_difference"
        else:
            verdict = ("status_difference" if same_call_counts(left[0], right[0])
                       else "count_difference")
        traces[name] = {"verdict": verdict, "native": left if not stable(left) else left[0],
                        "guest": right if not stable(right) else right[0]}

    effects = {}
    for key in plain[0]:
        left = [observed[key] for _, _, observed in native]
        right = [observed[key] for _, _, observed in guest]
        control = [observed[key] for observed in plain]
        if not (stable(control) and stable(right) and stable(left)):
            verdict = "unstable"
        elif control[0] != right[0]:
            verdict = "instrumentation_difference"
        else:
            verdict = "match" if left[0] == right[0] else "difference"
        effects[key] = {"verdict": verdict, "native": left[0], "guest": right[0],
                        "plain_guest": control[0]}
        if verdict == "unstable":
            effects[key].update(native_runs=left, guest_runs=right, plain_guest_runs=control)

    effect_verdicts = {record["verdict"] for record in effects.values()}
    trace_verdicts = {record["verdict"] for record in traces.values()}
    if "instrumentation_difference" in effect_verdicts:
        outcome = "inconclusive"
    elif "difference" in effect_verdicts or "status_difference" in trace_verdicts:
        outcome = "difference"
    elif not comparable or "unstable" in trace_verdicts | effect_verdicts:
        outcome = "inconclusive"
    elif {"path_difference", "count_difference"} & trace_verdicts:
        outcome = "path_difference"
    else:
        outcome = "match"
    return {
        "outcome": outcome,
        "ntapi": traces,
        "observations": effects,
        "native_without_guest_probe": sorted(native_seen - set(events.values())),
        "guest_without_native_probe": sorted(guest_seen - native_probes),
        "ignored_ntapi": sorted(skipped),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bits", required=True, type=int, choices=(32, 64))
    parser.add_argument("--wasi-sdk", required=True, type=Path)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--case", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--repeats", default=3, type=int, choices=range(2, 31), metavar="2..30")
    parser.add_argument("--timeout", default=30, type=int)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("run on Windows via run.ps1")
    if not 1 <= args.timeout <= 3600:
        parser.error("--timeout must be in 1..3600 seconds")
    args.output = args.output.resolve()
    try:
        args.case = args.case.resolve(strict=True)
        args.build = args.build.resolve(strict=True)
        args.wasi_sdk = args.wasi_sdk.resolve(strict=True)
        args.output.mkdir(parents=True)
    except OSError as error:
        parser.error(str(error))
    try:
        case = load_case(args.case)
        executable, plain, traced, events, native_probes = build_workload(args, case)
        native, guest, baseline = [], [], []
        for iteration in range(1, args.repeats + 1):
            native.append(capture_native(args, case, executable, args.output / f"native-{iteration}"))
            guest.append(capture_guest(args, case, traced, args.output / f"guest-{iteration}", events))
            baseline.append(capture_guest(args, case, plain, args.output / f"guest-plain-{iteration}"))
        report = compare(native, guest, baseline, events, native_probes, set(case.get("ignore_ntapi", [])))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        write_json(args.output / "report.json", {"outcome": "error", "error": str(error)})
        print(error, file=sys.stderr)
        return 3
    report.update(address_bits=args.bits, repetitions=args.repeats, case=str(args.case))
    write_json(args.output / "report.json", report)
    print(f"{args.case.stem} ({args.bits}-bit): {report['outcome']} - {args.output / 'report.json'}")
    return {"match": 0, "difference": 1, "path_difference": 2, "inconclusive": 2}[report["outcome"]]


if __name__ == "__main__":
    sys.exit(main())
