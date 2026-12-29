"""Inspect native PE dependencies without loading or executing guest code."""
import argparse
import hashlib
import json
import ntpath
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode = True


class PeError(ValueError):
    pass


class Image:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.exports = {}
        self.imports = []
        self.delay_imports = []
        self.sections = []
        self.directories = [(0, 0)] * 16
        if self.read(0, 2) != b"MZ":
            raise PeError("Invalid DOS header")
        header = self.unpack("I", 60)[0]
        if header < 64 or self.read(header, 4) != b"PE\0\0":
            raise PeError("Invalid PE header")
        machine, count, _, _, _, optional_size, characteristics = self.unpack("HHIIIHH", header + 4)
        optional = header + 24
        if machine != 0x8664 or optional_size != 240 or self.unpack("H", optional)[0] != 0x20b:
            raise PeError("Expected an x64 PE image")
        self.dll = bool(characteristics & 0x2000)
        self.base = self.unpack("Q", optional + 24)[0]
        self.size, self.headers = self.unpack("II", optional + 56)
        alignment = self.unpack("I", optional + 32)[0]
        directory_count = self.unpack("I", optional + 108)[0]
        subsystem = self.unpack("H", optional + 68)[0]
        if (not self.size or self.size > 256 * 1024 * 1024 or self.size % 4096 or
                self.headers > min(self.size, len(self.data)) or count > 96 or
                alignment < 4096 or alignment & (alignment - 1) or directory_count > 16 or
                subsystem not in (2, 3) or self.headers < optional + optional_size + count * 40):
            raise PeError("Invalid image size or section alignment")
        for index in range(directory_count):
            address, size = self.unpack("II", optional + 112 + index * 8)
            if index != 4 and (address > self.size or size > self.size - address):
                raise PeError("Invalid PE data directory")
            self.directories[index] = address, size
        if self.directories[14][1]:
            raise PeError("Managed PE images require a CLR")
        previous = (self.headers + 4095) & ~4095
        for index in range(count):
            offset = optional + optional_size + index * 40
            name = self.read(offset, 8).rstrip(b"\0").decode("ascii", "replace")
            virtual_size, address, raw_size, raw = self.unpack("IIII", offset + 8)
            size = max(virtual_size, raw_size)
            if address < previous or address % alignment or size > self.size - address:
                raise PeError("Invalid or overlapping PE section")
            self.read(raw, raw_size)
            self.sections.append((name, address, size, raw, raw_size))
            previous = address + size
        self.read_exports()
        self.imports = self.read_imports(False)
        self.delay_imports = self.read_imports(True)

    def read(self, offset, size):
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise PeError("Truncated PE data")
        return self.data[offset:offset + size]

    def unpack(self, format_string, offset):
        return struct.unpack("<" + format_string, self.read(offset, struct.calcsize("<" + format_string)))

    def at(self, address, size):
        if address < 0 or size < 0 or address > self.size or size > self.size - address:
            raise PeError("Image RVA is outside the image")
        if address < self.headers and size <= self.headers - address:
            return self.read(address, size)
        for _, start, length, raw, raw_size in self.sections:
            if start <= address and address - start <= length and size <= length - (address - start):
                relative = address - start
                backed = max(0, min(size, raw_size - relative))
                return self.read(raw + relative, backed) + bytes(size - backed) if backed else bytes(size)
        raise PeError("Image RVA is outside a section")

    def value(self, format_string, address):
        return struct.unpack("<" + format_string, self.at(address, struct.calcsize("<" + format_string)))

    def string(self, address):
        value = bytearray()
        for index in range(min(32769, self.size - address)):
            character = self.at(address + index, 1)[0]
            if not character:
                return value.decode("ascii")
            value.append(character)
        raise PeError("Invalid image string")

    def read_exports(self):
        address, size = self.directories[0]
        if not size:
            return
        fields = self.value("IIHHIIIIIII", address)
        base, count, names, functions, name_table, ordinal_table = fields[5:]
        if count > self.size // 4 or names > self.size // 4:
            raise PeError("Invalid export count")
        for index in range(count):
            target = self.value("I", functions + index * 4)[0]
            if not target:
                continue
            if target >= self.size:
                raise PeError("Invalid export RVA")
            self.exports[base + index] = self.string(target) if address <= target < address + size else target
        for index in range(names):
            name = self.string(self.value("I", name_table + index * 4)[0])
            ordinal = self.value("H", ordinal_table + index * 2)[0]
            if ordinal >= count:
                raise PeError("Invalid export ordinal")
            if base + ordinal in self.exports:
                self.exports[name] = self.exports[base + ordinal]

    def read_imports(self, delayed):
        address, size = self.directories[13 if delayed else 1]
        result = []
        width = 32 if delayed else 20
        if not size:
            return result
        for offset in range(0, size - width + 1, width):
            fields = self.value("I" * (width // 4), address + offset)
            if not any(fields):
                return result
            if delayed:
                attributes, name, _, destination, lookup = fields[:5]
                if attributes != 1:
                    raise PeError("Expected RVA-based delay imports")
            else:
                lookup, _, _, name, destination = fields
                if not name:
                    return result
            if not name or not destination:
                raise PeError("Invalid import descriptor")
            symbols = []
            lookup = lookup or destination
            for index in range(self.size // 8):
                target = self.value("Q", lookup + index * 8)[0]
                if not target:
                    break
                symbols.append(target & 0xffff if target & (1 << 63) else self.string(target + 2))
            else:
                raise PeError("Unterminated import table")
            result.append((self.string(name), symbols))
        raise PeError("Unterminated import directory")

    def api_sets(self):
        for name, address, size, _, _ in self.sections:
            if name != ".apiset":
                continue
            version, length, _, count, entries, _, _ = self.value("IIIIIII", address)
            if version != 6 or length > size or count > length // 24:
                raise PeError("Invalid API-set schema")

            def string(offset, count):
                if offset > length or count > length - offset or count % 2:
                    raise PeError("Invalid API-set string")
                return self.at(address + offset, count).decode("utf-16le")

            result = {}
            for index in range(count):
                _, name_offset, name_size, hashed_size, values, value_count = self.value("IIIIII", address + entries + index * 24)
                if values > length or value_count > (length - values) // 20 or hashed_size > name_size:
                    raise PeError("Invalid API-set entry")
                contract = string(name_offset, hashed_size)
                for value_index in range(value_count):
                    _, _, alias_size, host, host_size = self.value("IIIII", address + values + value_index * 20)
                    if not alias_size:
                        result[contract.lower()] = string(host, host_size).lower()
                        break
            return result
        raise PeError("Missing API-set section")


def module_name(name):
    value = ntpath.basename(name).lower()
    return value if "." in value else value + ".dll"


def package_manifest(runtime, wine, revision, identity):
    contract = json.loads((Path(__file__).with_name("native-contract.json")).read_text())
    virtual_exports = contract.get("virtual_exports", {})
    required_exports = {**contract["required_exports"], **virtual_exports}
    modules = {}
    for path in sorted(runtime.glob("*.dll")):
        image = Image(path)
        specification = "" if path.name in virtual_exports else (
            wine / "dlls" / path.stem / (path.stem + ".spec")).read_text()
        stubs = set()
        for name in re.findall(r"^\s*(?:@|\d+)\s+stub\s+(?:-\S+\s+)*(\S+)", specification, re.M):
            if name in image.exports:
                target = image.exports[name]
                stubs.update(str(symbol) for symbol, address in image.exports.items() if address == target)
        modules[path.name] = {"sha256": hashlib.sha256(image.data).hexdigest(), "stubs": sorted(stubs),
                              "unsupported": contract["unsupported_exports"].get(path.name, []),
                              "limits": contract.get("limited_exports", {}).get(path.name, {})}
        for symbol in required_exports.get(path.name, []):
            if symbol not in image.exports or str(symbol) in stubs:
                raise PeError("Required native export is missing or a stub: " + path.name + "!" + str(symbol))
    missing = set(required_exports) - set(modules)
    if missing:
        raise PeError("Required native modules are missing: " + ", ".join(sorted(missing)))
    return {"schema": 1, "wine_revision": revision, "sdk_identity": identity, "modules": modules,
            "required_exports": required_exports}


class Inspector:
    def __init__(self, runtime, mounts=(), image_path=None, check_delay=False):
        self.runtime = Path(runtime)
        self.mounts = [(ntpath.normpath(guest).lower(), Path(host)) for guest, host in mounts]
        self.image_path = image_path
        self.directory = "C:\\Windows\\System32"
        self.modules = {}
        self.bindings = []
        self.issues = []
        self.deferred = []
        self.check_delay = check_delay
        self.schema = Image(self.runtime / "apisetschema.dll").api_sets()
        self.metadata = {}
        manifest = self.runtime / "native-package.json"
        if manifest.is_file():
            self.metadata = json.loads(manifest.read_text())["modules"]

    def canonical(self, name):
        name = module_name(name)
        if name.startswith(("api-", "ext-")):
            contract = name.rsplit("-", 1)[0]
            if contract not in self.schema:
                raise PeError("Unknown API-set " + name)
            return self.schema[contract]
        return name

    def guest_file(self, path):
        path = ntpath.normpath(path).lower()
        choices = [(len(guest), index, guest, host) for index, (guest, host) in enumerate(self.mounts)
                   if path == guest.rstrip("\\") or path.startswith(guest.rstrip("\\") + "\\")]
        if not choices:
            raise PeError("Guest path has no mount: " + path)
        _, _, guest, host = max(choices)
        relative = path[len(guest.rstrip("\\")):].lstrip("\\")
        candidate = host
        for component in relative.split("\\"):
            if not component:
                continue
            if not candidate.is_dir():
                raise PeError("Guest DLL does not exist: " + path)
            matches = sorted(entry for entry in candidate.iterdir() if entry.name.lower() == component)
            if len(matches) != 1:
                raise PeError("Guest DLL does not exist or has an ambiguous name: " + path)
            candidate = matches[0]
        return candidate

    def load(self, requested, chain, deferred=False):
        name = self.canonical(requested)
        if name in self.modules:
            return self.modules[name][0]
        path = self.runtime / name
        source = "package"
        if name == "wani-pal.dll":
            path = self.runtime.parent / name
            source = "platform"
            if not path.is_file():
                definition = self.runtime.parent / "native-pal.def"
                if not definition.is_file():
                    raise PeError("Missing PAL image or import definition")
                image = type("PalExports", (), {"exports": {line.strip(): 1 for line in definition.read_text().splitlines()[2:]},
                                                "imports": [], "delay_imports": [], "path": definition})()
                self.modules[name] = image, source
                return image
        elif not path.is_file():
            source = "guest"
            path = self.guest_file(requested if any(character in requested for character in "\\/:")
                                   else ntpath.join(self.directory, name))
        image = Image(path)
        if not image.dll:
            raise PeError("Expected a DLL for " + name)
        metadata = self.metadata.get(name)
        if source == "package" and metadata and hashlib.sha256(image.data).hexdigest() != metadata["sha256"]:
            raise PeError("Package file identity mismatch: " + name)
        self.modules[name] = image, source
        if source != "platform":
            self.walk(image, chain, deferred)
        return image

    def resolve(self, image, symbol, chain, seen=(), deferred=False):
        key = str(image.path), symbol
        if len(seen) >= 32 or key in seen:
            raise PeError("Export forwarding cycle")
        target = image.exports.get(symbol)
        if target is None:
            raise PeError("Missing PE export " + module_name(image.path.name) + "!" + str(symbol))
        metadata = self.metadata.get(module_name(image.path.name), {})
        if str(symbol) in metadata.get("stubs", []):
            raise PeError("Wine stub export " + image.path.name + "!" + str(symbol))
        if isinstance(target, str):
            library, separator, forwarded = target.rpartition(".")
            if not separator or not forwarded:
                raise PeError("Invalid forwarded export")
            forwarded = int(forwarded[1:]) if forwarded.startswith("#") else forwarded
            dependency = self.load(library, chain, deferred)
            return self.resolve(dependency, forwarded, chain + [library + "!" + str(forwarded)], (*seen, key), deferred)
        return str(image.path), target

    def walk(self, image, chain, deferred=False):
        for library, symbols in image.imports:
            dependency_chain = chain + [library]
            try:
                dependency = self.load(library, dependency_chain, deferred)
            except (OSError, ValueError) as error:
                self.issues.append({"chain": dependency_chain, "error": str(error), "deferred": deferred})
                continue
            for symbol in symbols:
                binding_chain = chain + [library + "!" + str(symbol)]
                try:
                    path, target = self.resolve(dependency, symbol, binding_chain, deferred=deferred)
                    self.bindings.append({"chain": binding_chain, "selected": str(dependency.path),
                                          "target": path, "rva": target, "deferred": deferred,
                                          "limit": self.metadata.get(module_name(dependency.path.name), {}).get("limits", {}).get(str(symbol)),
                                          "unsupported": symbol in self.metadata.get(module_name(dependency.path.name), {}).get("unsupported", [])})
                except (OSError, ValueError) as error:
                    self.issues.append({"chain": binding_chain, "selected": str(dependency.path),
                                        "error": str(error), "deferred": deferred})
        for library, symbols in image.delay_imports:
            self.deferred.append({"chain": chain + [library], "symbols": symbols})

    def inspect_delays(self):
        if not self.check_delay:
            return
        for delayed in self.deferred:
            chain = delayed["chain"]
            try:
                dependency = self.load(chain[-1], chain, True)
                for symbol in delayed["symbols"]:
                    try:
                        self.resolve(dependency, symbol, chain[:-1] + [chain[-1] + "!" + str(symbol)], deferred=True)
                    except (OSError, ValueError) as error:
                        self.issues.append({"chain": chain[:-1] + [chain[-1] + "!" + str(symbol)],
                                            "error": str(error), "deferred": True})
            except (OSError, ValueError) as error:
                self.issues.append({"chain": chain, "error": str(error), "deferred": True})

    def inspect(self, path):
        image = Image(path)
        if image.dll:
            raise PeError("Expected an EXE for the main image")
        image_path = self.image_path
        if image_path is None:
            image_path = str(Path(path).resolve())
            for guest, host in self.mounts:
                try:
                    image_path = ntpath.join(guest, str(Path(path).resolve().relative_to(host.resolve())).replace("/", "\\"))
                except ValueError:
                    continue
        self.directory = ntpath.dirname(image_path)
        self.modules[module_name(Path(path).name)] = image, "main"
        self.walk(image, [Path(path).name])
        self.inspect_delays()
        return self.report(str(path), image_path)

    def report(self, image, guest_image=None):
        return {"schema": 1, "image": image, "guest_image": guest_image,
                "modules": [{"name": name, "path": str(module.path), "source": source}
                            for name, (module, source) in self.modules.items()],
                "bindings": self.bindings, "issues": self.issues, "delay_imports": self.deferred,
                "limitations": ["Dynamic LoadLibrary/GetProcAddress calls require execution tests",
                                "Resolved exports require behavior and NT service tests"]}

    def verify_package(self):
        manifest = json.loads((self.runtime / "native-package.json").read_text())
        if manifest.get("schema") != 1 or set(manifest["modules"]) != {path.name for path in self.runtime.glob("*.dll")}:
            raise PeError("Native package file set differs from its manifest")
        for name in manifest["modules"]:
            try:
                image = self.load(name, [name])
                for symbol in manifest["required_exports"].get(name, []):
                    self.resolve(image, symbol, [name + "!" + str(symbol)])
            except (OSError, ValueError) as error:
                self.issues.append({"chain": [name], "error": str(error), "deferred": False})
        self.inspect_delays()
        return self.report("native-package")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?")
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--mount-ro", nargs=2, action="append", default=[], metavar=("GUEST", "HOST"))
    parser.add_argument("--image-path")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verify-package", action="store_true")
    parser.add_argument("--check-delay", action="store_true")
    parser.add_argument("--require", action="append", default=[], metavar="DLL!EXPORT")
    args = parser.parse_args()
    try:
        inspector = Inspector(args.runtime, args.mount_ro, args.image_path, args.check_delay)
        if args.verify_package:
            result = inspector.verify_package()
        elif args.image:
            result = inspector.inspect(args.image)
        else:
            parser.error("Specify an image or --verify-package")
        for required in args.require:
            library, separator, symbol = required.partition("!")
            if not separator or not symbol:
                raise PeError("Expected --require DLL!EXPORT")
            try:
                dependency = inspector.load(library, ["dynamic", required])
                inspector.resolve(dependency, int(symbol[1:]) if symbol.startswith("#") else symbol, ["dynamic", required])
            except (OSError, ValueError) as error:
                inspector.issues.append({"chain": ["dynamic", required], "error": str(error), "deferred": False})
        result = inspector.report(result["image"], result["guest_image"])
    except (OSError, ValueError, struct.error) as error:
        print("Native PE inspection: " + str(error), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result["modules"]:
            print(f'{item["source"]}: {item["name"]} -> {item["path"]}')
        for issue in result["issues"]:
            print(" -> ".join(issue["chain"]) + ": " + issue["error"])
        for delayed in result["delay_imports"]:
            print("DELAY: " + " -> ".join(delayed["chain"]))
        print(f'{len(result["bindings"])} bindings, {len(result["issues"])} issues')
    return int(any(not issue["deferred"] for issue in result["issues"]))


if __name__ == "__main__":
    sys.exit(main())
