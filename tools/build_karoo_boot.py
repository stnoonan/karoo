#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Build patched boot images for the Hammerhead Karoo 1 (MT6735).

Usage:
    python3 build_karoo_boot.py STOCK_BOOT_IMG [-o OUTDIR] [--variant NAME ...]

STOCK_BOOT_IMG must be the boot partition dumped from the device (for example
with "karoo_mtk.py boot" or "karoo_mtk.py backup"). Its SHA-256 must be
990f4ff10504f60f259b02198aecacb64280f5be180ad86611615af254a8aa4e
(Hammerhead software 4.122.1, boot image built 22 Dec 2022).

Variants (default: all four):
    v3     both crash fixes, 5 GHz left disabled (2.4 GHz only)
    5g_v3  both crash fixes + 5 GHz enabled
    5g_v4  5g_v3 + P2P GO/AP restricted to 5 GHz channels 36-48
    5g_v5  5g_v4 + dynamic STA-channel follower for P2P GO on DFS channels

The patches are applied to the decompressed kernel. The kernel's gzip stream
is then rebuilt so that it has EXACTLY the original length (6,494,299 bytes):
only the deflate blocks around the patch sites are re-encoded, and the
original compressed blocks before and after each window are reused bit for
bit. This matters because the zImage decompressor stub reads the
uncompressed size from the gzip trailer (CRC32 + ISIZE) at a fixed offset
(zImage+0x63600f). A plain recompression produces a shorter stream followed
by zero padding, so the stub reads a size of 0 and the device boot-loops.

The compressed output of zlib can in principle differ between zlib versions.
The script checks every output against the known SHA-256 and refuses to keep
a file that does not match (use --keep-mismatch to inspect one anyway).

Needs Python 3 and the zlib shared library (libz.so.1 on Linux, zlib1.dll or
zlib.dll on Windows). Nothing is written to the device.
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import os
import struct
import sys
import zlib

STOCK_SHA256 = '990f4ff10504f60f259b02198aecacb64280f5be180ad86611615af254a8aa4e'
GZIP_LEN = 6494299
B = 0xc0008000            # kernel virtual base; decompressed offset = VA - B

# ---- patch sites (offsets in the decompressed kernel) ----
F = 0xc059b050 - B        # kalP2pFuncGetChannelEntry+0x40
G5 = 0xc053987c - B       # wlanLoadManufactureData: fgEnable5GBand store
N = 0xc05a6298 - B        # assocProcessRxAssocReqFrame: bne -> b
TAB = 0xc0ddfb78 - B      # mtk_5ghz_a_channels (P2P/AP wiphy), 39 x 0x34 bytes
SBAND = 0xc0de04f4 - B    # ieee80211_supported_band pointing at that table
NCH, CSZ = 39, 0x34
ALLOW = {36, 40, 44, 48}
NO_IR_RADAR = 0x0a        # IEEE80211_CHAN_NO_IR | IEEE80211_CHAN_RADAR

# Crash 1: conditional NULL check of the 5 GHz band pointer (4 instructions).
CRASH1 = [(F + 0x00, 0xe5930000, 0xe1b00003),   # ldr r0,[r3]        -> movs r0,r3
          (F + 0x04, 0xe593c00c, 0x089da800),   # ldr ip,[r3,#12]    -> ldmeq sp,{fp,sp,pc}
          (F + 0x08, 0xe3500000, 0x1593c00c),   # cmp r0,#0          -> ldrne ip,[r3,#12]
          (F + 0x0c, 0x089da800, 0x15930000)]   # ldmeq sp,{fp,sp,pc} -> ldrne r0,[r3]
# Crash 2: bne -> b, so the {255, NULL} placeholder entry is never dispatched.
CRASH2 = [(N, 0x1affffe5, 0xeaffffe5)]
# Optional: fgEnable5GBand = 1.
FIVEG = [(G5, 0xe3a02000, 0xe3a02001)]

V5_CAVE_VA = 0xc0550910   # bowCmdGetMacStatus (unused BT 3.0+HS AMP)
V5_CAVE = [
    0xe3a00000, 0xe12fff1e, 0xe59404a8, 0xe3500000, 0x13a01000, 0x1bffac63,
    0xeb000004, 0xea009f12, 0xe3a00000, 0xeb000001, 0xea009f2f, 0xe1a00000,
    0xe92d4070, 0xe30f1b78, 0xe34c10dd, 0xe3a02027, 0xe3a05000, 0xe1d130b6,
    0xe5914008, 0xe1530000, 0x0a000004, 0xe243c024, 0xe35c000c, 0x8a000003,
    0xe31c0003, 0x1a000001, 0xe3c4c00a, 0xea000000, 0xe384c00a, 0xe15c0004,
    0x1581c008, 0x13a05001, 0xe2811034, 0xe2522001, 0x1affffed, 0xe3550000,
    0x08bd8070, 0xe24dd020, 0xe1a0000d, 0xe3a01000, 0xe5801000, 0xe5801004,
    0xe3e02000, 0xe5802008, 0xe3a02002, 0xe580200c, 0xe5801010, 0xe3032030,
    0xe5802014, 0xe5801018, 0xe580101c, 0xeb10429f, 0xe28dd020, 0xe8bd8070,
]
V5_HOOKS = [
    (0xc0578894 - B, 0xeaffff38, 0xeaff601f),
    (0xc0578a48 - B, 0xeafffeeb, 0xeaff5fb8),
    (0xc0578ae0 - B, 0xeafffea5, 0xeaff5f8c),
]

VARIANTS = {
    'v3':    dict(file='patched_boot_v3.img',    words=CRASH1 + CRASH2,                   fiveg_channels=False, v5_cave=False,
                  sha256='78b2236ee2e74e27989b101cdeab69b63c4f25be1e9da0b2c4698f65db5f11b9'),
    '5g_v3': dict(file='patched_boot_5g_v3.img', words=CRASH1 + FIVEG + CRASH2,           fiveg_channels=False, v5_cave=False,
                  sha256='5c4e43f841dbdffe058abfc18568704b2eb2a10f4b44140c270d68eaeda5d14f'),
    '5g_v4': dict(file='patched_boot_5g_v4.img', words=CRASH1 + FIVEG + CRASH2,           fiveg_channels=True,  v5_cave=False,
                  sha256='c4c06f9370469cd92c45b942e0aafd8e2cc63ced7d232c879cebb7750945526a'),
    '5g_v5': dict(file='patched_boot_5g_v5.img', words=CRASH1 + FIVEG + CRASH2 + V5_HOOKS, fiveg_channels=True,  v5_cave=True,
                  sha256='dbf1785c14785bed87fa6ed3b147731a83f2e121671bcc8bf3aad7a1d64e438e'),
}


# ---- deflate block boundaries, via zlib's Z_BLOCK flush mode ----
class _ZS(ctypes.Structure):
    _fields_ = [('next_in', ctypes.c_void_p), ('avail_in', ctypes.c_uint), ('total_in', ctypes.c_ulong),
                ('next_out', ctypes.c_void_p), ('avail_out', ctypes.c_uint), ('total_out', ctypes.c_ulong),
                ('msg', ctypes.c_void_p), ('state', ctypes.c_void_p), ('zalloc', ctypes.c_void_p),
                ('zfree', ctypes.c_void_p), ('opaque', ctypes.c_void_p), ('data_type', ctypes.c_int),
                ('adler', ctypes.c_ulong), ('reserved', ctypes.c_ulong)]


def _load_libz():
    names = ['libz.so.1', 'libz.so', 'zlib1.dll', 'zlib.dll', 'libz.dylib']
    found = ctypes.util.find_library('z')
    if found:
        names.insert(0, found)
    for n in names:
        try:
            lib = ctypes.CDLL(n)
            lib.zlibVersion.restype = ctypes.c_char_p
            return lib
        except OSError:
            continue
    raise SystemExit('could not load the zlib shared library')


def deflate_blocks(data):
    """Return [(bit offset, output offset)] of each deflate block end in raw deflate data."""
    z = _load_libz()
    s = _ZS()
    if z.inflateInit2_(ctypes.byref(s), -15, z.zlibVersion(), ctypes.sizeof(s)) != 0:
        raise SystemExit('inflateInit2 failed')
    i = ctypes.create_string_buffer(data, len(data))
    o = ctypes.create_string_buffer(32 << 20)
    s.next_in = ctypes.addressof(i); s.avail_in = len(data)
    s.next_out = ctypes.addressof(o); s.avail_out = 32 << 20
    r = []
    while True:
        rc = z.inflate(ctypes.byref(s), 5)   # Z_BLOCK
        if rc == 1:
            break
        if rc != 0:
            raise SystemExit('inflate error %d' % rc)
        if s.data_type & 128:
            r.append((s.total_in * 8 - (s.data_type & 7), s.total_out))
    z.inflateEnd(ctypes.byref(s))
    return r


def boot_id(kernel, ramdisk):
    h = hashlib.sha1()
    for b in (kernel, ramdisk, b''):
        h.update(b); h.update(struct.pack('<I', len(b)))
    return h.digest()


class Stock:
    def __init__(self, path):
        self.img = open(path, 'rb').read()
        got = hashlib.sha256(self.img).hexdigest()
        if got != STOCK_SHA256:
            raise SystemExit('input SHA-256 %s does not match the known stock boot image %s' % (got, STOCK_SHA256))
        img = self.img
        if img[:8] != b'ANDROID!':
            raise SystemExit('not an Android boot image')
        ks, ka, rs, ra, ss, sa, ta, ps = struct.unpack_from('<8I', img, 8)
        al = lambda n: (n + ps - 1) // ps * ps
        self.ks, self.ko = ks, ps
        ro = ps + al(ks)
        self.z = img[self.ko:self.ko + ks]
        self.ram = img[ro:ro + rs]
        if img[576:596] != boot_id(self.z, self.ram):
            raise SystemExit('boot image id does not match its contents')
        self.gi = 0x47b8
        if self.z[self.gi:self.gi + 10] != bytes.fromhex('1f8b0800000000000203'):
            raise SystemExit('unexpected gzip header location')
        self.isize_off = struct.unpack_from('<I', self.z, 0x258)[0]   # where the stub reads the unpacked size
        self.gend = self.isize_off + 4
        self.g = self.z[self.gi:self.gend]
        if len(self.g) != GZIP_LEN:
            raise SystemExit('unexpected gzip length %d' % len(self.g))
        d = zlib.decompressobj(31)
        self.raw = d.decompress(self.g)
        if not d.eof or d.unused_data:
            raise SystemExit('unexpected gzip stream layout')
        # the skipped table must be the constant placeholder {255, NULL}
        if self.raw[0xc0de06b8 - B:0xc0de06c0 - B] != bytes.fromhex('ff00000000000000'):
            raise SystemExit('rxAssocReqIETable placeholder not found')
        if struct.unpack_from('<4I', self.raw, SBAND)[0::2] != (TAB + B, 1) or \
                struct.unpack_from('<I', self.raw, SBAND + 12)[0] != NCH:
            raise SystemExit('P2P 5 GHz channel table not where expected')
        self.body = self.g[10:-8]
        self.blocks = [(0, 0)] + deflate_blocks(self.body)


def stored(b):
    assert len(b) < 65536
    return b'\0' + struct.pack('<HH', len(b), len(b) ^ 0xffff) + b


def splice(st, base, data, lo_limit, hi_limit, memlevel):
    """Re-encode base[window] as data[window], keeping the deflate stream length
    and bit alignment identical. base/data are decompressed kernels."""
    bl = st.blocks
    body = st.body
    # window: starts at the block boundary before the first patch site, ends >32 KiB
    # after the last one (so later original blocks cannot reference patched bytes),
    # on an even bit offset.
    i0 = max(j for j, x in enumerate(bl) if x[1] <= lo_limit)
    i1 = min(j for j, x in enumerate(bl) if x[1] >= hi_limit and x[0] % 2 == 0)
    (P, A), (Q, E) = bl[i0], bl[i1]
    assert data[:A] == base[:A] and data[E - 32768:] == base[E - 32768:]

    def comp(lo, hi):
        c = zlib.compressobj(9, zlib.DEFLATED, -15, memlevel, zlib.Z_DEFAULT_STRATEGY, data[lo - 32768:lo])
        out = c.compress(data[lo:hi]) + c.flush(zlib.Z_SYNC_FLUSH)
        assert out.endswith(b'\0\0\xff\xff')
        return out

    # layout: [align stored][main compressed][tune compressed][tune stored][pad stored][f fixed empty]
    start = (P + 3 + 7) // 8 * 8
    f = next(n for n in range(4) if (10 * n) % 8 == Q % 8)
    budget = (Q - 10 * f - start) // 8
    T = E - 4096
    main = b'\0\0\xff\xff' + comp(A, T)
    for k in range(0, 4000):
        tune = comp(T, E - k) + (stored(data[E - k:E]) if k else b'')
        slack = budget - len(main) - len(tune)
        if slack >= 0 and slack % 5 == 0:
            break
    else:
        raise SystemExit('could not fit window')
    mid = main + tune + stored(b'') * (slack // 5)
    head = int.from_bytes(body[:(P + 7) // 8], 'little') & ((1 << P) - 1)
    # bits P..start are zero: BFINAL=0, BTYPE=00, padding
    pre = (head | (int.from_bytes(mid, 'little') << start)).to_bytes((start // 8) + len(mid), 'little')
    # f empty fixed blocks: bits 0,1,0 then seven 0s
    fb = 0
    for n in range(f):
        fb |= 2 << (10 * n)
    qb = Q // 8
    mb = (start // 8) + len(mid)
    tail = int.from_bytes(body[qb:], 'little') >> (Q % 8) << ((Q % 8) + 8 * (qb - mb))
    tail = (tail | fb).to_bytes(len(body) - mb, 'little')
    nb = pre + tail
    assert len(nb) == len(body)
    print('  window raw %#x..%#x; tune stored=%d, empty stored=%d, empty fixed=%d' % (A, E, k, slack // 5, f))
    return nb


def pack(st, kernel_raw, newbody):
    ng = st.g[:10] + newbody + struct.pack('<II', zlib.crc32(kernel_raw), len(kernel_raw))
    assert len(ng) == len(st.g)
    d = zlib.decompressobj(31)
    assert d.decompress(ng) == kernel_raw and d.eof and not d.unused_data
    nz = st.z[:st.gi] + ng + st.z[st.gend:]
    assert struct.unpack_from('<I', nz, st.isize_off)[0] == len(kernel_raw)
    out = bytearray(st.img)
    out[st.ko:st.ko + st.ks] = nz
    out[576:596] = boot_id(nz, st.ram)
    return bytes(out)


def apply_words(raw, words):
    p = bytearray(raw)
    for o, a, b in words:
        if struct.unpack_from('<I', p, o)[0] != a:
            raise SystemExit('unexpected original instruction at %#x' % (o + B))
        struct.pack_into('<I', p, o, b)
    return bytes(p)


def apply_channels(raw):
    p = bytearray(raw)
    done = []
    for i in range(NCH):
        o = TAB + i * CSZ
        band, freq, ch, fl = struct.unpack_from('<IHHI', p, o)
        assert band == 1 and fl == 0
        if ch not in ALLOW:
            struct.pack_into('<I', p, o + 8, NO_IR_RADAR)
            done.append(ch)
    print('  flags=%#x on %d channels: %s' % (NO_IR_RADAR, len(done), ' '.join(map(str, done))))
    return bytes(p)


def build(st, name):
    v = VARIANTS[name]
    print(v['file'])
    # stage 1: code patches, window from before the 5 GHz byte to after the assoc patch
    k1 = apply_words(st.raw, v['words'])
    if v.get('v5_cave'):
        kb = bytearray(k1)
        co = V5_CAVE_VA - B
        for i, w in enumerate(V5_CAVE):
            struct.pack_into('<I', kb, co + 4 * i, w)
        k1 = bytes(kb)
    body1 = splice(st, st.raw, k1, G5, N + 4 + 32768, 9)
    img1 = pack(st, k1, body1)
    if not v['fiveg_channels']:
        return img1
    # stage 2 (v4): channel flags, second window around the P2P 5 GHz table,
    # spliced into the stage-1 stream (blocks before and after are unchanged).
    st2 = Stock.__new__(Stock)
    st2.__dict__.update(st.__dict__)
    st2.body = body1
    st2.blocks = [(0, 0)] + deflate_blocks(body1)
    k2 = apply_channels(k1)
    body2 = splice(st2, k1, k2, TAB, 0xe00000, 8)
    assert 0xe00000 >= TAB + NCH * CSZ + 32768
    return pack(st, k2, body2)


def main():
    ap = argparse.ArgumentParser(description='Build patched Karoo 1 boot images from your own stock boot dump.')
    ap.add_argument('stock', help='stock boot.img dumped from the device')
    ap.add_argument('-o', '--outdir', default='out', help='output directory (default: ./out)')
    ap.add_argument('--variant', action='append', choices=sorted(VARIANTS), help='variant to build (default: all)')
    ap.add_argument('--keep-mismatch', action='store_true', help='keep outputs whose SHA-256 does not match')
    a = ap.parse_args()
    st = Stock(a.stock)
    os.makedirs(a.outdir, exist_ok=True)
    bad = 0
    sums = []
    for name in (a.variant or ['v3', '5g_v3', '5g_v4', '5g_v5']):
        out = build(st, name)
        h = hashlib.sha256(out).hexdigest()
        v = VARIANTS[name]
        ok = h == v['sha256']
        path = os.path.join(a.outdir, v['file'])
        if ok or a.keep_mismatch:
            with open(path, 'wb') as f:
                f.write(out)
        print('  sha256 %s  %s' % (h, 'OK (matches known image)' if ok else 'MISMATCH, expected ' + v['sha256']))
        if ok:
            sums.append('%s  %s' % (h, v['file']))
        else:
            bad += 1
    if sums:
        with open(os.path.join(a.outdir, 'SHA256SUMS'), 'w') as f:
            f.write('\n'.join(sums) + '\n')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
