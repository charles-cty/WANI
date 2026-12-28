# SPDX-License-Identifier: Apache-2.0
"""Build small resource-only PE fixtures without external resource tools."""
import argparse
from pathlib import Path
import struct


def align(value, boundary):
    return (value + boundary - 1) & -boundary


def config(language=None, checksum=bytes(range(16)), service=bytes(range(16, 32))):
    data = bytearray(0x88)
    def word(offset, value):
        struct.pack_into('<I', data, offset, value)
    def field(offset, value):
        word(offset, len(data))
        word(offset + 4, len(value))
        data.extend(value)
        data.extend(bytes(align(len(data), 4) - len(data)))
    word(0, 0xfecdfecd)
    word(8, 0x10000)
    word(16, 0x12 if language else 0x11)
    word(24, 0 if language else 2)
    data[28:44], data[44:60] = service, checksum
    field(0x5c, struct.pack('<I', 99))
    field(0x6c, struct.pack('<III', 6, 10, 11))
    field(0x64, 'NAMED\0\0'.encode('utf-16le'))
    field(0x74 if language else 0x7c, ((language or 'en-US') + '\0').encode('utf-16le'))
    word(4, len(data))
    return bytes(data)


def messages(text):
    value = (text + ' %1\r\n\0').encode('utf-16le')
    length = align(4 + len(value), 4)
    return struct.pack('<IIIIHH', 1, 0x7001, 0x7001, 16, length, 1) + value + bytes(length - 4 - len(value))


def strings(text):
    return b''.join(struct.pack('<H', len(text) if index == 10 else 0) +
                    (text.encode('utf-16le') if index == 10 else b'') for index in range(16))


def image(resources, pe32=False):
    tree = {}
    for (kind, name, language), value in resources.items():
        tree.setdefault(kind, {}).setdefault(name, {})[language] = value
    data = bytearray()
    def reserve(size):
        offset = len(data)
        data.extend(bytes(size))
        return offset
    def directory(node):
        keys = sorted(node, key=lambda key: (isinstance(key, int), key))
        offset = reserve(16 + 8 * len(keys))
        named = sum(isinstance(key, str) for key in keys)
        struct.pack_into('<HH', data, offset + 12, named, len(keys) - named)
        for index, key in enumerate(keys):
            if isinstance(key, str):
                encoded = key.encode('utf-16le')
                name = reserve(2 + len(encoded))
                struct.pack_into('<H', data, name, len(key))
                data[name + 2:name + 2 + len(encoded)] = encoded
                name |= 0x80000000
            else:
                name = key
            reserve(align(len(data), 4) - len(data))
            value = node[key]
            if isinstance(value, dict):
                child = directory(value) | 0x80000000
            else:
                child = reserve(16)
                payload = reserve(len(value))
                data[payload:payload + len(value)] = value
                struct.pack_into('<IIII', data, child, 0x1000 + payload, len(value), 0, 0)
            struct.pack_into('<II', data, offset + 16 + 8 * index, name, child)
        return offset
    directory(tree)
    optional_size = 224 if pe32 else 240
    headers = bytearray(512)
    headers[:2] = b'MZ'
    struct.pack_into('<I', headers, 0x3c, 0x80)
    headers[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', headers, 0x84, 0x14c if pe32 else 0x8664, 1, 0, 0, 0,
                     optional_size, 0x2102 if pe32 else 0x2022)
    optional = 0x98
    struct.pack_into('<H', headers, optional, 0x10b if pe32 else 0x20b)
    if pe32:
        struct.pack_into('<I', headers, optional + 28, 0x10000000)
    else:
        struct.pack_into('<Q', headers, optional + 24, 0x180000000)
    struct.pack_into('<II', headers, optional + 32, 0x1000, 512)
    struct.pack_into('<HH', headers, optional + 40, 6, 0)
    struct.pack_into('<HH', headers, optional + 48, 6, 0)
    struct.pack_into('<II', headers, optional + 56, align(0x1000 + len(data), 0x1000), 512)
    struct.pack_into('<H', headers, optional + 68, 3)
    struct.pack_into('<I', headers, optional + (92 if pe32 else 108), 16)
    struct.pack_into('<II', headers, optional + (96 if pe32 else 112) + 16, 0x1000, len(data))
    section = optional + optional_size
    headers[section:section + 8] = b'.rsrc\0\0\0'
    struct.pack_into('<IIII', headers, section + 8, len(data), 0x1000, align(len(data), 512), 512)
    struct.pack_into('<I', headers, section + 36, 0x40000040)
    return bytes(headers) + data + bytes(align(len(data), 512) - len(data))


def build(output):
    output.mkdir(parents=True, exist_ok=True)
    for variant in ('valid', 'missing', 'checksum', 'service', 'truncated', 'config', 'unlisted'):
        name = variant + '.dll'
        (output / name).write_bytes(image({('MUI', 1, 0x409): config(),
                                          (99, 1, 0x409): b'neutral\0',
                                          (10, 7, 0x409): b'main\0'}))
        if variant == 'missing':
            continue
        for language, langid, text in (('en-US', 0x409, 'English'), ('fr-FR', 0x40c, 'French')):
            folder = output / language
            folder.mkdir(exist_ok=True)
            metadata = config(language,
                checksum=b'X' * 16 if variant == 'checksum' else bytes(range(16)),
                service=b'X' * 16 if variant == 'service' else bytes(range(16, 32)))
            if variant == 'config':
                metadata = bytearray(metadata)
                struct.pack_into('<I', metadata, 0x74, 0xfffffff0)
            resources = {('MUI', 1, langid): metadata, (6, 3, langid): strings(text),
                         (11, 1, langid): messages(text), (10, 7, langid): text.encode() + b'\0',
                         ('NAMED', 'VALUE', langid): text.encode() + b'\0',
                         (99, 1, langid): b'satellite must not replace neutral\0'}
            if variant == 'unlisted':
                # The main configuration permits strings but this resource is absent.
                del resources[6, 3, langid]
            content = image(resources, pe32=language == 'fr-FR')
            (folder / (name + '.mui')).write_bytes(content[:300] if variant == 'truncated' else content)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    build(parser.parse_args().output)
