#!/usr/bin/env python3
"""Extract SILICIUM_UEFI.fd from an OPD2513 boot.img (header v4, gzip kernel = BootShim + FD [+ DTB])."""
import hashlib
import struct
import sys
import zlib
from pathlib import Path

EXPECT_SHA256 = "38cc7bd84c2e9dc7b76d9b3dd800f07a29167746c9e3292216bf8c004a122905"
FD_SIZE = 0x300000


def main():
    img_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    data = img_path.read_bytes()
    if data[:8] != b"ANDROID!":
        raise SystemExit("not an ANDROID! boot image")
    kernel_size, ramdisk_size, os_ver, header_size = struct.unpack_from("<4I", data, 8)
    version = struct.unpack_from("<I", data, 40)[0]
    page = 4096
    print(f"header_version={version} kernel_size={kernel_size} ramdisk_size={ramdisk_size} header_size={header_size}")
    start = page * max(1, -(-header_size // page))
    kernel = data[start:start + kernel_size]
    print(f"kernel blob first bytes: {kernel[:4].hex()}")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    plain = d.decompress(kernel)
    print(f"gunzip ok={d.eof} plain={len(plain)} unused={len(d.unused_data)}")
    # Find the FV header signature inside the decompressed stream.
    idx = plain.find(b"_FVH")
    print(f"_FVH at {idx}")
    fv_off = idx - 0x28
    fd = plain[fv_off:fv_off + FD_SIZE]
    sha = hashlib.sha256(fd).hexdigest()
    print(f"fd_offset_in_plain={fv_off} len={len(fd)} sha256={sha}")
    if sha != EXPECT_SHA256:
        raise SystemExit(f"sha256 mismatch (expected {EXPECT_SHA256})")
    out_path.write_bytes(fd)
    print(f"WROTE {out_path} ({len(fd)} bytes)")


if __name__ == "__main__":
    main()
