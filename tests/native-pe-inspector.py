import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
specification = importlib.util.spec_from_file_location("native_pe", Path(__file__).resolve().parents[1] / "sdk/native-pe.py")
native_pe = importlib.util.module_from_spec(specification)
specification.loader.exec_module(native_pe)


def fixture(path, exports=None, imports=None, delayed=None, api_sets=None, dll=True):
    data = bytearray(0x2200)
    cursor = 0x1400

    def write(format_string, offset, *values):
        struct.pack_into("<" + format_string, data, offset, *values)

    def allocate(value):
        nonlocal cursor
        address = cursor
        offset = address - 0xe00
        data[offset:offset + len(value)] = value
        cursor += (len(value) + 7) & ~7
        return address

    def text(value):
        return allocate(value.encode("ascii") + b"\0")

    def directory(index, address, size):
        write("II", 0x98 + 112 + index * 8, address, size)

    data[:2] = b"MZ"
    write("I", 60, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    write("HHIIIHH", 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2002 if dll else 2)
    write("H", 0x98, 0x20b)
    write("Q", 0x98 + 24, 0x180000000)
    write("II", 0x98 + 32, 4096, 512)
    write("II", 0x98 + 56, 0x4000, 512)
    write("H", 0x98 + 68, 3)
    write("I", 0x98 + 108, 16)
    data[0x188:0x190] = b".apiset\0" if api_sets is not None else b".rdata\0\0"
    write("IIII", 0x190, 0x2000, 0x1000, 0x2000, 0x200)
    if api_sets is not None:
        write("IIIIIII", 0x200, 6, 1024, 0, len(api_sets), 28, 0, 0)
        position = 28 + len(api_sets) * 44
        for index, (contract, host) in enumerate(api_sets.items()):
            name = contract.encode("utf-16le")
            target = host.encode("utf-16le")
            value_offset = 28 + len(api_sets) * 24 + index * 20
            write("IIIIII", 0x200 + 28 + index * 24, 0, position, len(name),
                  len(contract.rsplit("-", 1)[0]) * 2, value_offset, 1)
            data[0x200 + position:0x200 + position + len(name)] = name
            position += len(name)
            write("IIIII", 0x200 + value_offset, 0, 0, 0, position, len(target))
            data[0x200 + position:0x200 + position + len(target)] = target
            position += len(target)
    if exports:
        start = allocate(bytes(40))
        entries = {}
        names = {}
        next_ordinal = max([value for value in exports if isinstance(value, int)], default=0) + 1
        for symbol, target in exports.items():
            ordinal = symbol if isinstance(symbol, int) else next_ordinal
            if isinstance(symbol, str):
                next_ordinal += 1
                names[symbol] = ordinal
            entries[ordinal] = text(target) if isinstance(target, str) else 0x2f00
        count = max(entries)
        functions = allocate(struct.pack("<" + "I" * count, *(entries.get(index + 1, 0) for index in range(count))))
        name_table = allocate(struct.pack("<" + "I" * len(names), *(text(name) for name in names))) if names else 0
        ordinals = allocate(struct.pack("<" + "H" * len(names), *(ordinal - 1 for ordinal in names.values()))) if names else 0
        write("IIHHIIIIIII", start - 0xe00, 0, 0, 0, 0, 0, 1, count, len(names), functions, name_table, ordinals)
        directory(0, start, cursor - start)
    for dependencies, delay in ((imports, False), (delayed, True)):
        if not dependencies:
            continue
        width = 32 if delay else 20
        start = allocate(bytes((len(dependencies) + 1) * width))
        for index, (library, symbols) in enumerate(dependencies.items()):
            values = [(1 << 63) | symbol if isinstance(symbol, int) else allocate(b"\0\0" + symbol.encode("ascii") + b"\0")
                      for symbol in symbols]
            thunk = allocate(struct.pack("<" + "Q" * (len(values) + 1), *values, 0))
            name = text(library)
            if delay:
                write("IIIIIIII", start - 0xe00 + index * width, 1, name, allocate(bytes(8)), thunk, thunk, 0, 0, 0)
            else:
                write("IIIII", start - 0xe00 + index * width, thunk, 0, 0, name, thunk)
        directory(13 if delay else 1, start, (len(dependencies) + 1) * width)
    path.write_bytes(data)


class InspectorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wani-native-inspector-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "wine"
        self.application = self.root / "app"
        self.runtime.mkdir()
        self.application.mkdir()
        fixture(self.runtime / "apisetschema.dll", api_sets={"api-ms-test-l1-1-0": "base.dll"})
        fixture(self.runtime / "base.dll", exports={"value": None, 7: None})
        fixture(self.application / "app.exe", imports={"base.dll": ["value"]}, dll=False)

    def inspect(self):
        return native_pe.Inspector(self.runtime, [("C:\\", self.application)]).inspect(self.application / "app.exe")

    def test_package_precedes_explicit_guest_path(self):
        fixture(self.application / "base.dll", exports={"wrong": None})
        fixture(self.application / "app.exe", imports={"C:\\base.dll": ["value"]}, dll=False)
        report = self.inspect()
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["bindings"][0]["selected"], str(self.runtime / "base.dll"))

    def test_reports_limited_service_contracts(self):
        manifest = {"modules": {"base.dll": {
            "sha256": native_pe.hashlib.sha256((self.runtime / "base.dll").read_bytes()).hexdigest(),
            "limits": {"value": "Local query only"}}}}
        (self.runtime / "native-package.json").write_text(json.dumps(manifest))
        report = self.inspect()
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["bindings"][0]["limit"], "Local query only")

    def test_names_ordinals_api_sets_and_forwarding(self):
        fixture(self.runtime / "forward.dll", exports={"named": "base.value", "ordinal": "base.#7"})
        fixture(self.application / "app.exe", imports={"forward": ["named", "ordinal"],
                "API-MS-TEST-L1-1-0.dll": ["value"]}, dll=False)
        self.assertEqual(self.inspect()["issues"], [])

    def test_reports_all_missing_imports(self):
        fixture(self.application / "app.exe", imports={"base.dll": ["missing", 99], "absent.dll": ["other"]}, dll=False)
        report = self.inspect()
        self.assertEqual(len(report["issues"]), 3)
        self.assertTrue(all(issue["chain"][0] == "app.exe" for issue in report["issues"]))

    def test_guest_case_and_mount_boundary(self):
        fixture(self.application / "Companion.DLL", exports={"call": None})
        fixture(self.application / "app.exe", imports={"companion.dll": ["call"]}, dll=False)
        self.assertEqual(self.inspect()["issues"], [])
        report = native_pe.Inspector(self.runtime).inspect(self.application / "app.exe")
        self.assertEqual(len(report["issues"]), 1)

    def test_platform_dependencies_stay_in_the_host_namespace(self):
        fixture(self.root / "wani-pal.dll", exports={"call": None}, imports={"host-only.dll": ["private"]})
        fixture(self.application / "app.exe", imports={"wani-pal.dll": ["call"]}, dll=False)
        report = self.inspect()
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["modules"][-1]["source"], "platform")

    def test_nested_dependency_and_forwarding_cycles(self):
        fixture(self.runtime / "first.dll", exports={"call": "second.call"}, imports={"second.dll": ["call"]})
        fixture(self.runtime / "second.dll", exports={"call": "first.call"}, imports={"first.dll": ["call"]})
        fixture(self.application / "app.exe", imports={"first.dll": ["call"]}, dll=False)
        report = self.inspect()
        self.assertTrue(any("forwarding cycle" in issue["error"] for issue in report["issues"]))

    def test_delay_import_is_deferred(self):
        fixture(self.application / "app.exe", delayed={"optional.dll": ["call"]}, dll=False)
        report = self.inspect()
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["delay_imports"][0]["chain"], ["app.exe", "optional.dll"])
        report = native_pe.Inspector(self.runtime, check_delay=True).inspect(self.application / "app.exe")
        self.assertEqual(len(report["issues"]), 1)
        self.assertTrue(report["issues"][0]["deferred"])

    def test_delay_checks_do_not_hide_required_dependencies(self):
        fixture(self.runtime / "first.dll", exports={"call": None}, delayed={"second.dll": ["call"]})
        fixture(self.runtime / "second.dll", exports={"call": None}, imports={"missing.dll": ["call"]})
        fixture(self.application / "app.exe", imports={"first.dll": ["call"], "second.dll": ["call"]}, dll=False)
        report = native_pe.Inspector(self.runtime, check_delay=True).inspect(self.application / "app.exe")
        self.assertTrue(any(not issue["deferred"] and "missing.dll" in issue["chain"] for issue in report["issues"]))

    def test_stub_and_package_identity(self):
        metadata = {"modules": {"base.dll": {"sha256": native_pe.hashlib.sha256((self.runtime / "base.dll").read_bytes()).hexdigest(),
                                            "stubs": ["value"]}}}
        (self.runtime / "native-package.json").write_text(json.dumps(metadata))
        self.assertIn("stub export", self.inspect()["issues"][0]["error"])
        fixture(self.runtime / "base.dll", exports={"changed": None})
        self.assertIn("identity mismatch", self.inspect()["issues"][0]["error"])

    def test_truncated_and_wrong_architecture(self):
        for data in (b"", b"MZ", b"MZ" + bytes(100)):
            (self.application / "invalid.exe").write_bytes(data)
            with self.assertRaises(native_pe.PeError):
                native_pe.Image(self.application / "invalid.exe")
        data = bytearray((self.application / "app.exe").read_bytes())
        struct.pack_into("<H", data, 0x84, 0x14c)
        (self.application / "invalid.exe").write_bytes(data)
        with self.assertRaisesRegex(native_pe.PeError, "x64"):
            native_pe.Image(self.application / "invalid.exe")


class PackageManifestTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wani-package-manifest-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.wine = self.root / "wine"
        self.contract = json.loads((Path(__file__).resolve().parents[1] / "sdk/native-contract.json").read_text())
        self.required = {**self.contract["required_exports"], **self.contract["virtual_exports"]}
        for library, exports in self.required.items():
            fixture(self.runtime / library, exports=dict.fromkeys(exports))
            if library not in self.contract["virtual_exports"]:
                specification = self.wine / "dlls" / Path(library).stem / (Path(library).stem + ".spec")
                specification.parent.mkdir(parents=True)
                specification.write_text("")

    def manifest(self):
        return native_pe.package_manifest(self.runtime, self.wine, "revision", "identity")

    def test_virtual_modules_need_no_wine_specification(self):
        manifest = self.manifest()
        self.assertEqual(manifest["required_exports"], self.required)
        for library in ("wscapi.dll", "slwga.dll", "mdmregistration.dll"):
            self.assertEqual(manifest["modules"][library]["stubs"], [])

    def test_virtual_exports_ignore_upstream_stub_annotations(self):
        specification = self.wine / "dlls/slc/slc.spec"
        specification.parent.mkdir(parents=True)
        specification.write_text("@ stub SLGetWindowsInformationDWORD\n")
        self.assertEqual(self.manifest()["modules"]["slc.dll"]["stubs"], [])

    def test_virtual_export_is_required(self):
        fixture(self.runtime / "wscapi.dll", exports={"unrelated": None})
        with self.assertRaisesRegex(native_pe.PeError, "wscapi.dll!WscGetSecurityProviderHealth"):
            self.manifest()

    def test_virtual_module_is_required(self):
        (self.runtime / "mdmregistration.dll").unlink()
        with self.assertRaisesRegex(native_pe.PeError, "modules are missing: mdmregistration.dll"):
            self.manifest()

    def test_wine_module_still_requires_its_specification(self):
        (self.wine / "dlls/advapi32/advapi32.spec").unlink()
        with self.assertRaises(FileNotFoundError):
            self.manifest()

    def test_wine_stub_annotations_are_preserved(self):
        (self.wine / "dlls/advapi32/advapi32.spec").write_text("@ stub LookupPrivilegeDisplayNameA\n")
        with self.assertRaisesRegex(native_pe.PeError, "Required native export is missing or a stub"):
            self.manifest()


if __name__ == "__main__":
    unittest.main()
