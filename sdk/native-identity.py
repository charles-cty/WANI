# SPDX-License-Identifier: Apache-2.0
"""Hash every source input that defines the native SDK interface and state."""
import argparse
import hashlib
from pathlib import Path


def identity(root):
    paths = set()
    for pattern in ("guest/*", "src/common/*", "src/worker/services.inc", "sdk/*.py", "sdk/*.txt", "sdk/*.def", "sdk/*.spec", "sdk/*.json",
                    "sdk/virtual/*", "sdk/pe/discover.py", "sdk/pe/policy.json", "sdk/pe/*.h", "sdk/pe/*.inc", "patches/wine/**/*.patch", "scripts/build-native-sdk*",
                    "scripts/prepare-wine.*"):
        paths.update(path for path in root.glob(pattern) if path.is_file())
    digest = hashlib.sha256(b"wani-native-sdk:llp64:x64:wine-pe:v2\0")
    for path in sorted(paths):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--sdk", type=Path)
    args = parser.parse_args()
    value = identity(args.source)
    if args.sdk:
        expected = (args.sdk / "native-identity.txt").read_text().strip()
        if value != expected:
            raise SystemExit("Native SDK inputs changed. Rebuild the SDK and runtime together.")
    else:
        print(value)
