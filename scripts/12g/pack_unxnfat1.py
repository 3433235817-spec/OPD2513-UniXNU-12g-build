#!/usr/bin/env python3
"""Encode payload.img (raw FAT) into UNXNFAT1 uefi-chunks for UniXNURamDiskDxe.

Mirror of core scripts/unixnu/ramdisk.py encode(): 24-byte header <8sQII>
(magic, logical_size, chunk_size=1MiB, chunk_count), then chunk_count * <II> (offset, length)
entries, then for each 1 MiB chunk the output of EDK2 TianoCompress -e --uefi, 8-byte aligned.
"""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MAGIC = b"UNXNFAT1"
CHUNK = 1024 * 1024
HEADER = struct.Struct("<8sQII")
ENTRY = struct.Struct("<II")


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: pack_unxnfat1.py <payload.img> <out.packed> <TianoCompress>")
    source, output, tool = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    if not tool.is_file():
        raise SystemExit(f"TianoCompress not found: {tool}")
    size = source.stat().st_size
    if not size or size % 512 or size > 1024 ** 3:
        raise ValueError("FAT size must be sector-aligned and at most 1 GiB")
    count = (size + CHUNK - 1) // CHUNK
    output.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    with tempfile.TemporaryDirectory(prefix="unixnu-ramdisk-", dir=str(output.parent)) as directory:
        work = Path(directory)
        with source.open("rb") as incoming, (work / "result").open("wb") as result:
            result.write(HEADER.pack(MAGIC, size, CHUNK, count))
            result.write(bytes(ENTRY.size * count))
            while True:
                data = incoming.read(CHUNK)
                if not data:
                    break
                (work / "chunk").write_bytes(data)
                subprocess.run([str(tool), "-e", "--uefi", "-q", "-o", str(work / "compressed"),
                                str(work / "chunk")], check=True, capture_output=True)
                compressed = (work / "compressed").read_bytes()
                entries.append((result.tell(), len(compressed)))
                result.write(compressed)
                result.write(bytes(-result.tell() % 8))
            result.seek(HEADER.size)
            for entry in entries:
                result.write(ENTRY.pack(*entry))
        (work / "result").replace(output)
    print(f"packed {size} -> {output.stat().st_size} bytes "
          f"({output.stat().st_size / size * 100:.1f}%), {count} chunks")


if __name__ == "__main__":
    main()
