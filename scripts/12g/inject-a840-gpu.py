#!/usr/bin/env python3
"""Build the A840 user-space Metal bundle (GuangYiDing/NativeMetal opd2515 pin) and inject it into payload.img.

Why post-injection into payload.img:
  - core 484b8a6's upstream build_native_plugin() pulls UniXNU/NativeMetal which lacks Adreno 840 support;
  - keeping the normal runtime stage produces all base runtime addon files (boot-shims, bridges, power jobs);
  - we merge GPUBundles/NativeAdrenoMetal.bundle/... into that exact addon, regenerate the standard
    4-module owner trust cache (3 IPSW trust caches + 1 owner module with verified_cdhash of all addon
    executables, identical to build-boot-runtime.py), and update kernel.macho.gpuaddon +
    kernel.macho.trustcache inside payload.img's FAT filesystem before pack-opd2513-bootimg.py runs.

Pure Python FAT32 writer (no mount/sudo needed). Never touches any device partition.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

NM_REPO = 'https://github.com/GuangYiDing/NativeMetal.git'
NM_COMMIT = '5b5e2af214cdce7d382ed4331344dbbbca9658a6'


def log(msg):
    print(f'[a840-gpu] {msg}', flush=True)


def run(cmd, cwd=None, env=None):
    log('run: ' + ' '.join(str(c) for c in cmd)[:200])
    subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, check=True)


def pad8(b):
    return b + b'\0' * ((-len(b)) & 7)


def parse_addon(data):
    if data[:8] != b'NGPUADD2' or struct.unpack_from('<Q', data, 16)[0] != len(data):
        raise SystemExit('base addon is not a valid NGPUADD2 blob')
    count = struct.unpack_from('<I', data, 8)[0]
    at, out = 24, {}
    for _ in range(count):
        nl, mode, size, csz = struct.unpack_from('<IIQQ', data, at)
        at += 24
        name = data[at:at + nl - 1].decode('utf-8')
        at += (nl + 7) & ~7
        body = zlib.decompress(data[at:at + csz])
        at += (csz + 7) & ~7
        if len(body) != size:
            raise SystemExit(f'addon entry {name} size mismatch')
        out[name] = (mode, body)
    if at != len(data):
        raise SystemExit('trailing bytes in base addon')
    return out


def build_addon(entries):
    body = b''
    for name in sorted(entries):
        mode, data = entries[name]
        enc = name.encode('utf-8') + b'\0'
        if len(enc) > 160 or name.startswith('/') or '..' in name.split('/'):
            raise SystemExit('invalid addon path: ' + name)
        packed = zlib.compress(data, 9)
        body += struct.pack('<IIQQ', len(enc), mode, len(data), len(packed)) + pad8(enc) + pad8(packed)
    return b'NGPUADD2' + struct.pack('<IIQ', len(entries), 0, 24 + len(body)) + body


class Fat32:
    def __init__(self, buf):
        self.fat = buf
        self.bps = struct.unpack_from('<H', buf, 11)[0]
        self.spc = buf[13]
        self.rsvd = struct.unpack_from('<H', buf, 14)[0]
        self.nfats = buf[16]
        self.spf = struct.unpack_from('<I', buf, 36)[0] or struct.unpack_from('<H', buf, 22)[0]
        self.root_clus = struct.unpack_from('<I', buf, 44)[0]
        self.cl_sz = self.spc * self.bps

    def cluster_off(self, c):
        return (self.rsvd + self.nfats * self.spf + (c - 2) * self.spc) * self.bps

    def chain(self, c):
        out = []
        while 2 <= c < 0x0FFFFFF8:
            out.append(c)
            c = struct.unpack_from('<I', self.fat, self.rsvd * self.bps + c * 4)[0] & 0x0FFFFFFF
            if len(out) > 500000:
                raise SystemExit('FAT chain loop')
        return out

    def read_chain(self, c):
        return b''.join(bytes(self.fat[self.cluster_off(cl):self.cluster_off(cl) + self.cl_sz])
                        for cl in self.chain(c))

    def entries(self, clus):
        data = self.read_chain(clus)
        chain = self.chain(clus)
        out = []
        for i in range(0, len(data), 32):
            e = data[i:i + 32]
            if len(e) < 32 or e[0] == 0:
                break
            if e[0] == 0xE5 or e[11] == 0x0F:
                continue
            name = e[0:8].decode('ascii', 'ignore').rstrip()
            ext = e[8:11].decode('ascii', 'ignore').rstrip()
            c = (struct.unpack_from('<H', e, 20)[0] << 16) | struct.unpack_from('<H', e, 26)[0]
            sz = struct.unpack_from('<I', e, 28)[0]
            phys = self.cluster_off(chain[i // self.cl_sz]) + (i % self.cl_sz)
            out.append((name + ('.' + ext if ext else ''), c, sz, e[11], phys))
        return out

    def find_dir(self, clus, name):
        for n, c, _, a, _ in self.entries(clus):
            if a == 16 and n.upper() == name.upper():
                return c
        raise KeyError(name)

    def find_file(self, path_parts):
        clus = self.root_clus
        for p in path_parts[:-1]:
            clus = self.find_dir(clus, p)
        target = path_parts[-1].upper()
        for n, c, sz, a, e_phys in self.entries(clus):
            if a != 16 and n.upper() == target:
                return c, sz, e_phys
        raise KeyError(target)

    def write_chain(self, c, payload):
        chain = self.chain(c)
        cap = len(chain) * self.cl_sz
        if len(payload) > cap:
            raise SystemExit('payload exceeds fixed chain')
        padded = payload + b'\0' * (cap - len(payload))
        for idx, cl in enumerate(chain):
            o = self.cluster_off(cl)
            self.fat[o:o + self.cl_sz] = padded[idx * self.cl_sz:(idx + 1) * self.cl_sz]

    def _set_fat(self, cl, val):
        for i in range(self.nfats):
            off = self.rsvd * self.bps + i * self.spf * self.bps + cl * 4
            old = struct.unpack_from('<I', self.fat, off)[0]
            struct.pack_into('<I', self.fat, off, (old & ~0x0FFFFFFF) | (val & 0x0FFFFFFF))

    def _get_fat(self, cl):
        return struct.unpack_from('<I', self.fat, self.rsvd * self.bps + cl * 4)[0] & 0x0FFFFFFF

    def write_file_grow(self, path_parts, payload):
        c, sz, e_phys = self.find_file(path_parts)
        max_cl = min((self.spf * self.bps) // 4 - 1,
                     ((len(self.fat) // self.bps - (self.rsvd + self.nfats * self.spf)) // self.spc) + 1)
        need = max(1, math.ceil(len(payload) / self.cl_sz))
        old_chain = self.chain(c)
        keep = old_chain[:need]
        for extra in old_chain[need:]:
            self._set_fat(extra, 0)
        new_chain = list(keep)
        if len(new_chain) < need:
            for cl in range(2, max_cl + 1):
                if self._get_fat(cl) == 0 and cl not in new_chain:
                    new_chain.append(cl)
                    if len(new_chain) == need:
                        break
        if len(new_chain) != need:
            raise SystemExit(f'FAT has insufficient free space for {path_parts} (need {need} clusters)')
        for i, cl in enumerate(new_chain):
            self._set_fat(cl, new_chain[i + 1] if i + 1 < len(new_chain) else 0x0FFFFFFF)
            chunk = payload[i * self.cl_sz:(i + 1) * self.cl_sz]
            chunk += b'\0' * (self.cl_sz - len(chunk))
            o = self.cluster_off(cl)
            self.fat[o:o + self.cl_sz] = chunk
        struct.pack_into('<I', self.fat, e_phys + 28, len(payload))


def build_or_reuse_bundle(work: Path, cache: Path) -> Path:
    src = work / 'NativeMetal-src'
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True)
    run(['git', 'init', '-q', src])
    run(['git', '-C', src, 'fetch', '-q', '--depth=1', NM_REPO, NM_COMMIT])
    run(['git', '-C', src, 'checkout', '-q', '--detach', 'FETCH_HEAD'])
    head = subprocess.check_output(['git', '-C', str(src), 'rev-parse', 'HEAD'], text=True).strip()
    if head != NM_COMMIT:
        raise SystemExit(f'NativeMetal HEAD {head} != pinned {NM_COMMIT}')
    script_path = src / 'tools/build-bundle'
    text = script_path.read_text()
    needle = '[ "${v%%.*}" -ge 27 ]'
    if needle not in text:
        raise SystemExit('build-bundle SDK version guard pattern not found')
    script_path.write_text(text.replace(needle, '[ "${v%%.*}" -ge 26 ]', 1))
    run(['python3', 'tools/verify_mesa_pin.py'], cwd=src)

    out = cache / 'out'
    dl = cache / 'dl'
    dl.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, NM_ALLOW_DIRTY='1', NM_DOWNLOADS=str(dl))
    run(['bash', str(script_path), str(out)], cwd=src, env=env)
    bundle = out / 'NMAdrenoMetal.bundle'
    exe = bundle / 'Contents/MacOS/NMAdrenoMetal'
    if not exe.is_file():
        raise SystemExit('build-bundle finished without bundle executable')
    archs = subprocess.check_output(['xcrun', 'lipo', '-archs', str(exe)], text=True).strip()
    if archs != 'arm64e':
        raise SystemExit(f'bundle arch is {archs}, expected arm64e')
    run(['codesign', '--verify', '--strict', str(bundle)])
    run(['codesign', '--verify', '--strict', str(exe)])
    (work / 'build.txt').write_bytes((out / 'build.txt').read_bytes())
    log('bundle verified: ' + str(bundle))
    return bundle


def locate_fsync_call_site(kernel: bytes) -> int:
    """Return the file offset of the `bl VNOP_FSYNC` instruction inside native_gpu_addon_write.

    The literal 16-byte pattern used for the Xcode 26.6 build does not match the Xcode 26.3
    build (the BL displacement word differs), so locate the call site structurally instead:
    find the linked address of the `_VNOP_FSYNC` symbol from the com.apple.kernel symbol table,
    then scan for the argument setup (ldr x0,[sp,#32]; mov w1,#1; mov x2,x19) followed by a BL
    whose target is VNOP_FSYNC.
    """
    import struct as _s
    magic, _, _, filetype, ncmds, _, _, _ = _s.unpack_from('<IIIIIIII', kernel, 0)
    if magic != 0xFEEDFACF or filetype != 12:
        raise SystemExit('kernel.macho is not a 64-bit Mach-O fileset')
    segs = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = _s.unpack_from('<II', kernel, off)
        if cmd == 0x19:
            vmaddr, vmsize, fileoff, filesize = _s.unpack_from('<QQQQ', kernel, off + 24)
            if filesize:
                segs.append((vmaddr, fileoff, filesize))
        off += cmdsize

    def fo_to_vm(fo):
        for va, f0, fs in segs:
            if f0 <= fo < f0 + fs:
                return va + (fo - f0)
        raise SystemExit(f'file offset {fo:#x} is not inside a mapped segment')

    fs_off = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = _s.unpack_from('<II', kernel, off)
        if cmd == 0x80000035:
            eid = kernel[off + 32: off + 32 + 64].split(b'\0')[0].decode('utf-8', 'replace')
            if eid == 'com.apple.kernel':
                fs_off = _s.unpack_from('<Q', kernel, off + 16)[0]
                break
        off += cmdsize
    if fs_off is None:
        raise SystemExit('com.apple.kernel fileset entry not found')
    ncmds2 = _s.unpack_from('<I', kernel, fs_off + 16)[0]
    off = fs_off + 32
    symtab = None
    for _ in range(ncmds2):
        cmd, cmdsize = _s.unpack_from('<II', kernel, off)
        if cmd == 0x2:
            symtab = _s.unpack_from('<IIII', kernel, off + 8)
            break
        off += cmdsize
    if not symtab:
        raise SystemExit('com.apple.kernel has no LC_SYMTAB')
    symoff, nsyms, stroff, _ = symtab
    # the symbol table carries the same name twice (prelink alias + real __TEXT_EXEC address)
    vnop_fsync = set()
    for n in range(nsyms):
        n_strx, _, _, _, n_value = _s.unpack_from('<IBBHQ', kernel, symoff + n * 16)
        e = kernel.find(b'\0', stroff + n_strx)
        if kernel[stroff + n_strx:e] == b'_VNOP_FSYNC':
            vnop_fsync.add(n_value)
    if not vnop_fsync:
        raise SystemExit('_VNOP_FSYNC symbol not found in kernel symbol table')

    prefix = bytes.fromhex('e01340f921008052e20313aa')
    sites = []
    at = 0
    while True:
        at = kernel.find(prefix, at)
        if at < 0:
            break
        word = _s.unpack_from('<I', kernel, at + 12)[0]
        if word >> 26 == 0b100101:  # BL
            imm = (word & 0x03FFFFFF) << 2
            if imm & (1 << 27):
                imm -= 1 << 28
            if fo_to_vm(at) + 12 + imm in vnop_fsync:
                sites.append(at + 12)
        at += 4
    if len(sites) != 1:
        raise SystemExit(f'expected exactly one VNOP_FSYNC call site in native_gpu_addon_write, found {len(sites)}')
    return sites[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', type=Path, required=True)
    ap.add_argument('--board', type=Path, required=True)
    ap.add_argument('--cache-dir', type=Path, default=Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'nm-a840-cache')
    ap.add_argument('--work-dir', type=Path, default=Path(os.environ.get('RUNNER_TEMP', '/tmp')) / 'nm-a840-work')
    ap.add_argument('--payload-img', type=Path)
    ap.add_argument('--artifact-dir', type=Path, help='Copy merged addon/trust/report here for downloadable artifacts')
    args = ap.parse_args()

    core = args.core.resolve()
    board = args.board.resolve()
    work = args.work_dir.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    sys.path.insert(0, str(core / 'scripts'))
    from unixnu.cli import parser as cli_parser
    from unixnu.config import Context
    from unixnu import payload as core_payload
    from unixnu.ipsw import Ipsw

    ctx = Context(cli_parser().parse_args(['status', '-D', str(board), '--json']))
    payload_img = args.payload_img.resolve() if args.payload_img else core_payload.paths(ctx)[1]
    log(f'payload.img = {payload_img}')

    bundle = build_or_reuse_bundle(work, args.cache_dir.resolve())

    # Compute bundle CDHash via codesign (also verify without modifying bundle bytes)
    detail = subprocess.run(['codesign', '--display', '--verbose=4', str(bundle)],
                            check=True, capture_output=True, text=True).stderr
    import re
    m = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not m:
        raise SystemExit('could not read bundle CDHash from codesign output')
    bundle_cdhash = m.group(1)

    # Load payload FAT and merge addon
    original_fat_bytes = payload_img.read_bytes()
    fs = Fat32(bytearray(original_fat_bytes))
    payloads_clus = fs.find_dir(fs.find_dir(fs.find_dir(fs.root_clus, 'EFI'), 'UNIXNU'), 'PAYLOADS')
    short_names = {n.upper(): (n, c, sz) for n, c, sz, a, _ in fs.entries(payloads_clus) if a != 16}
    gpu_keys = [k for k in short_names if k.startswith('KERNEL') and k.endswith('.GPU')]
    tru_keys = [k for k in short_names if k.startswith('KERNEL') and k.endswith('.TRU')]
    if len(gpu_keys) != 1 or len(tru_keys) != 1:
        raise SystemExit(f'expected unique KERNEL~*.GPU and .TRU in payload FAT, got {gpu_keys}, {tru_keys}')
    gpu_name, tru_name = gpu_keys[0], tru_keys[0]
    _, gc, gsz = short_names[gpu_name]
    _, trc, trsz = short_names[tru_name]
    base_addon = fs.read_chain(gc)[:gsz]
    entries = parse_addon(base_addon)
    log(f'base addon has {len(entries)} entries (preserved)')

    added = 0
    for p in sorted(bundle.rglob('*')):
        if p.is_file():
            rel = p.relative_to(bundle)
            mode = 0o755 if 'MacOS' in rel.parts else 0o644
            entries[f'GPUBundles/NativeAdrenoMetal.bundle/{rel.as_posix()}'] = (mode, p.read_bytes())
            added += 1
    # Link Contract §1.2 publish marker (make-gpu-addon.py --publish): without GPUBundles/NativeAdrenoMetal.publish
    # nm_check_publish_marker() returns NO and initWithAcceleratorPort: returns nil -> WindowServer aborts after ~30s.
    # Kernel writes GPUBundles/* to /Library/GPUBundles and applies rootless KernelExtensionManagement protection.
    entries['GPUBundles/NativeAdrenoMetal.publish'] = (0o644, b'1\n')
    merged_addon = build_addon(entries)
    merged_addon_path = work / 'gpuaddon-a840.bin'
    merged_addon_path.write_bytes(merged_addon)

    # Build owner trust bundle exactly like build-boot-runtime.py's `trust is None` branch:
    # 3 unchanged IPSW modules (bundle-ipsw-trust.py) + 1 v2 owner module of verified addon CDHashes.
    trust_spec = ctx.board['payload']['runtime']['trust_components']
    ips = Ipsw(ctx)
    modules = [str(ips.extract(name)) for name in trust_spec]
    apple_bundle = work / 'apple-trust.bundle'
    run([sys.executable, core / 'scripts/bundle-ipsw-trust.py', apple_bundle, *modules], cwd=core)

    spec = importlib.util.spec_from_file_location('bbrt', core / 'scripts/build-boot-runtime.py')
    bbrt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bbrt)
    hashes = bbrt.addon_hashes(merged_addon_path, work / 'hash-extract')
    owner_trust = work / 'owner-trust-a840.bundle'
    run([sys.executable, core / 'scripts/trust-append-module.py', apple_bundle, owner_trust, *hashes], cwd=core)
    owner_bytes = owner_trust.read_bytes()

    # Work around APFS VNOP_FSYNC returning EBUSY(16) on this RAM Data volume during early addon install:
    # native_gpu_addon_write already completed vn_rdwr + vnode_setattr + vnode_close; a non-zero FSYNC
    # caused it to mark written files as failed and skip native_gpu_bundle_protect. NOP the fsync call.
    kmac_key = next(k for k in short_names if k.startswith('KERNEL') and k.endswith('.MAC'))
    kc, ksz, _ = fs.find_file(['EFI', 'UNIXNU', 'PAYLOADS', short_names[kmac_key][0]])
    kbytes = bytearray(fs.read_chain(kc)[:ksz])
    fsync_nop = bytes.fromhex('1f2003d5')
    kioff = locate_fsync_call_site(bytes(kbytes))
    kbytes[kioff:kioff + 4] = fsync_nop
    fs.write_file_grow(['EFI', 'UNIXNU', 'PAYLOADS', short_names[kmac_key][0]], bytes(kbytes))
    log(f'kernel.macho addon FSYNC skip applied at file offset {kioff:#x}')

    fs.write_file_grow(['EFI', 'UNIXNU', 'PAYLOADS', gpu_name], merged_addon)
    fs.write_file_grow(['EFI', 'UNIXNU', 'PAYLOADS', tru_name], owner_bytes)
    if len(fs.fat) != len(original_fat_bytes):
        raise SystemExit('FAT byte length changed')
    payload_img.write_bytes(fs.fat)

    # Round-trip verification from disk
    fs2 = Fat32(payload_img.read_bytes())
    gc2, gsz2, _ = fs2.find_file(['EFI', 'UNIXNU', 'PAYLOADS', gpu_name])
    trc2, trsz2, _ = fs2.find_file(['EFI', 'UNIXNU', 'PAYLOADS', tru_name])
    if fs2.read_chain(gc2)[:gsz2] != merged_addon or fs2.read_chain(trc2)[:trsz2] != owner_bytes:
        raise SystemExit('FAT round-trip mismatch after payload.img write')
    kc3, ksz3, _ = fs2.find_file(['EFI', 'UNIXNU', 'PAYLOADS', short_names[kmac_key][0]])
    if bytes(fs2.read_chain(kc3)[:ksz3])[kioff:kioff + 4] != fsync_nop:
        raise SystemExit('kernel.macho FSYNC fix not persisted')

    report = {
        'nativemetal_repo': NM_REPO,
        'nativemetal_commit': NM_COMMIT,
        'bundle_cdhash': bundle_cdhash,
        'bundle_files_added': added,
        'base_entries_preserved': len(parse_addon(base_addon)),
        'merged_addon_files': len(entries),
        'merged_addon_sha256': hashlib.sha256(merged_addon).hexdigest(),
        'owner_trust_sha256': hashlib.sha256(owner_bytes).hexdigest(),
        'trust_modules': struct.unpack_from('<I', owner_bytes, 0)[0],
        'trust_owner_hashes': len(hashes),
        'fsync_skip_patch_offset': kioff,
        'payload_img_sha256': hashlib.sha256(payload_img.read_bytes()).hexdigest(),
    }
    (work / 'injection-report.json').write_text(json.dumps(report, indent=2) + '\n')
    if args.artifact_dir:
        ad = args.artifact_dir.resolve()
        ad.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(merged_addon_path, ad / 'gpuaddon-a840.bin')
        shutil.copyfile(owner_trust, ad / 'owner-trust-a840.bundle')
        shutil.copyfile(work / 'injection-report.json', ad / 'injection-report.json')
        shutil.copyfile(work / 'build.txt', ad / 'nativemetal-build.txt')
    log('injection OK: ' + json.dumps(report))


if __name__ == '__main__':
    main()
