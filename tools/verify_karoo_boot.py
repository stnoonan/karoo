#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Verify patched Hammerhead Karoo 1 boot images offline.

Usage:
    python3 verify_karoo_boot.py STOCK_BOOT_IMG IMAGE [IMAGE ...] [--no-emu]

For each IMAGE the script checks, without any extra packages:
  * the boot header, ramdisk and everything outside the kernel gzip stream
    and the boot image id are identical to the stock image;
  * the boot image id (SHA-1) is correct;
  * the kernel gzip stream has exactly the stock length (6,494,299 bytes),
    passes gzip -t if gzip is installed, and the size word at the fixed
    offset zImage+0x63600f equals the uncompressed kernel size;
  * the decompressed kernel differs from stock only at the documented patch
    sites, with the documented bytes, and matches one known variant.

With the optional packages unicorn and capstone installed, it also:
  * runs the kernel's own zImage decompressor stub in the ARM emulator and
    checks that it returns and produces exactly the expected kernel, then
    runs the whole stub through to the hand-off to the kernel entry point;
  * runs kalP2pFuncGetChannelEntry with and without a 5 GHz band pointer;
  * runs assocProcessRxAssocReqFrame with a synthetic association request
    containing element ID 255 (extension ID 137), and with every other ID;
  * for 5g_v4, runs the kernel's cfg80211_reg_can_beacon and
    handle_reg_beacon to check which 5 GHz channels a GO/AP may use.

Install them with: pip install unicorn capstone
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib

STOCK_SHA256 = '990f4ff10504f60f259b02198aecacb64280f5be180ad86611615af254a8aa4e'
GZIP_LEN = 6494299
B = 0xc0008000
KNOWN = {
    '78b2236ee2e74e27989b101cdeab69b63c4f25be1e9da0b2c4698f65db5f11b9': 'v3',
    '5c4e43f841dbdffe058abfc18568704b2eb2a10f4b44140c270d68eaeda5d14f': '5g_v3',
    'c4c06f9370469cd92c45b942e0aafd8e2cc63ced7d232c879cebb7750945526a': '5g_v4',
    'dbf1785c14785bed87fa6ed3b147731a83f2e121671bcc8bf3aad7a1d64e438e': '5g_v5',
}
ALLOW = {36, 40, 44, 48}
TAB = 0xc0ddfb78 - B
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


def sha(b):
    return hashlib.sha256(b).hexdigest()


def unpack(fn):
    img = open(fn, 'rb').read()
    ks, ka, rs, ra, ss, sa, ta, ps = struct.unpack_from('<8I', img, 8)
    al = lambda n: (n + ps - 1) // ps * ps
    z = img[ps:ps + ks]
    ro = ps + al(ks)
    ram = img[ro:ro + rs]
    gi = 0x47b8
    isize_off = struct.unpack_from('<I', z, 0x258)[0]
    gend = isize_off + 4
    d = zlib.decompressobj(31)
    raw = d.decompress(z[gi:gend])
    return dict(img=img, z=z, ram=ram, ks=ks, ps=ps, gi=gi, gend=gend, isize_off=isize_off,
                gl=gend - gi, raw=raw, eof=d.eof and not d.unused_data, ro=ro, rs=rs)


def boot_id(k, ram):
    h = hashlib.sha1()
    for b in (k, ram, b''):
        h.update(b); h.update(struct.pack('<I', len(b)))
    return h.digest()


def expected_kernel(stock_raw, variant):
    p = bytearray(stock_raw)
    F = 0xc059b050 - B
    for o, w in ((F, 0xe1b00003), (F + 4, 0x089da800), (F + 8, 0x1593c00c), (F + 12, 0x15930000)):
        struct.pack_into('<I', p, o, w)
    struct.pack_into('<I', p, 0xc05a6298 - B, 0xeaffffe5)
    if variant in ('5g_v3', '5g_v4', '5g_v5'):
        struct.pack_into('<I', p, 0xc053987c - B, 0xe3a02001)
    if variant in ('5g_v4', '5g_v5'):
        for i in range(39):
            o = TAB + i * 0x34
            ch = struct.unpack_from('<H', p, o + 6)[0]
            if ch not in ALLOW:
                p[o + 8] = 0x0a
    if variant == '5g_v5':
        co = V5_CAVE_VA - B
        for i, w in enumerate(V5_CAVE):
            struct.pack_into('<I', p, co + 4 * i, w)
        for o, _, nw in V5_HOOKS:
            struct.pack_into('<I', p, o, nw)
    return bytes(p)


class Check:
    def __init__(self):
        self.fail = 0

    def __call__(self, ok, msg):
        print('  [%s] %s' % ('ok' if ok else 'FAIL', msg))
        if not ok:
            self.fail += 1
        return ok


def structural(stock, fn, ck):
    b = unpack(fn)
    I, O = b['img'], stock['img']
    h = sha(I)
    variant = KNOWN.get(h)
    print('%s  sha256 %s  variant %s' % (fn, h, variant or 'UNKNOWN'))
    ck(variant is not None, 'SHA-256 matches a known variant')
    ck(len(I) == len(O) == 16 << 20, 'image size 16 MiB')
    ck(b['eof'], 'kernel gzip stream decompresses completely')
    ck(b['gl'] == stock['gl'] == GZIP_LEN, 'gzip stream length %d (stock %d)' % (b['gl'], stock['gl']))
    ck(I[576:596] == boot_id(b['z'], b['ram']), 'boot image id matches contents')
    # everything except kernel bytes [ps+gi+10, ps+gend-8] and id [576:596] must be stock
    lo, hi = b['ps'] + b['gi'] + 10, b['ps'] + b['gend'] - 4   # gzip CRC32 may change; ISIZE must not
    same = I[:576] == O[:576] and I[596:lo] == O[596:lo] and I[hi:] == O[hi:]
    ck(same, 'header, decompressor stub, gzip header/trailer position, ramdisk and tail identical to stock')
    size_word = struct.unpack_from('<I', b['z'], b['isize_off'])[0]
    ck(size_word == len(b['raw']), 'size word at zImage+%#x = %#x (kernel size %#x)' % (b['isize_off'], size_word, len(b['raw'])))
    if shutil.which('gzip'):
        rc = subprocess.run(['gzip', '-t'], input=b['z'][b['gi']:b['gend']]).returncode
        ck(rc == 0, 'gzip -t')
    if variant:
        exp = expected_kernel(stock['raw'], variant)
        diff = [i for i in range(len(exp)) if exp[i] != stock['raw'][i]]
        ck(b['raw'] == exp, 'decompressed kernel = stock + %s patches (%d bytes differ from stock)' % (variant, len(diff)))
    return b, variant


# ---------------------------------------------------------------- emulation
def have_emu():
    try:
        import unicorn  # noqa
        import capstone  # noqa
        return True
    except ImportError:
        return False


def emu_decompress(fn, ck):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UcError
    from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_SPSR, UC_ARM_REG_R0, \
        UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R9, UC_ARM_REG_PC
    import time
    u = unpack(fn)
    z, raw = u['z'], u['raw']
    load = 0x40008000

    def new():
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x40000000, 0x4000000)
        mu.mem_map(0x10000000, 0x1100000)
        mu.mem_write(load, z)
        mu.mem_write(0x43000000, z[u['gend']:])
        mu.reg_write(UC_ARM_REG_CPSR, 0x1d3); mu.reg_write(UC_ARM_REG_SPSR, 0x1d3)
        mu.reg_write(UC_ARM_REG_R0, 0); mu.reg_write(UC_ARM_REG_R1, 0xffffffff)
        mu.reg_write(UC_ARM_REG_R2, 0x43000000)
        return mu

    mu = new()
    try:
        mu.emu_start(load, load + 0xfc, count=200000)
        pc = mu.reg_read(UC_ARM_REG_PC)
        if pc != load + 0xfc:
            return ck(False, 'decompressor stub stopped early at %#x' % pc)
        size = mu.reg_read(UC_ARM_REG_R9)
        ck(size == len(raw), 'stub reads unpacked size %#x (actual %#x)' % (size, len(raw)))
        info = {}

        def h(uc, addr, sz, d):
            if struct.unpack('<I', uc.mem_read(addr, 4))[0] == 0xeb0001fe:
                info['call'] = addr
                uc.emu_stop()
        hk = mu.hook_add(UC_HOOK_CODE, h, begin=load + 0x100, end=0x43000000)
        mu.emu_start(pc, 0, count=30000000)
        mu.hook_del(hk)
        c = info.get('call')
        if not c:
            return ck(False, 'decompress call not found')
        t = time.time()
        try:
            mu.emu_start(c, c + 4, timeout=150 * 1000000)
        except UcError as ex:
            print('    emulator fault: %s at %#x' % (ex, mu.reg_read(UC_ARM_REG_PC)))
        pc = mu.reg_read(UC_ARM_REG_PC)
        out = bytes(mu.mem_read(0x40008000, len(raw)))
        ck(pc == c + 4 and out == raw, 'kernel decompressor returned=%s, output matches=%s (%.1fs)' % (pc == c + 4, out == raw, time.time() - t))
    except UcError as ex:
        ck(False, 'decompressor emulation error %s at %#x' % (ex, mu.reg_read(UC_ARM_REG_PC)))

    mu = new()
    mu.mem_write(0x43000000, z[struct.unpack_from('<II', z, 0x28)[1] - struct.unpack_from('<II', z, 0x28)[0]:])
    try:
        mu.emu_start(load, load + 0xfc)
        mu.emu_start(load + 0xfc, load, timeout=120000000)
        pc = mu.reg_read(UC_ARM_REG_PC)
        ok = pc == load and bytes(mu.mem_read(load, len(raw))) == raw and mu.reg_read(UC_ARM_REG_R2) == 0x43000000
        ck(ok, 'full stub run hands off to kernel entry (pc=%#x)' % pc)
    except UcError as ex:
        ck(False, 'full stub run error %s' % ex)


REGS = None


def emu_functions(stock, b, variant, ck):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UcError
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                                   UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_FP,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
    saved = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8,
             UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_FP]

    # ---- crash 1: kalP2pFuncGetChannelEntry ----
    T = 0xc059b010
    F = T - B

    def call(code, band, ch, has5, n5=3):
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(0xc059b000, 0x1000); u.mem_write(T, code[F:F + 0xc0]); u.mem_map(0x10000, 0x10000)
        w = lambda ad, v: u.mem_write(ad, struct.pack('<I', v))
        w(0x10004, 0x11000); w(0x11000, 0x12000); w(0x120a8, 0x13000); w(0x13000, 0x14000); w(0x1300c, 3)
        for k, c in enumerate([1, 6, 11]):
            u.mem_write(0x14000 + k * 0x34 + 6, struct.pack('<H', c))
        if has5:
            w(0x120ac, 0x15000); w(0x15000, 0x16000); w(0x1500c, n5)
            for k, c in enumerate([36, 40, 44]):
                u.mem_write(0x16000 + k * 0x34 + 6, struct.pack('<H', c))
        w(0x17000, band); u.mem_write(0x17004, bytes([ch]))
        u.reg_write(UC_ARM_REG_R0, 0x10000); u.reg_write(UC_ARM_REG_R1, 0x17000)
        u.reg_write(UC_ARM_REG_SP, 0x1f000); u.reg_write(UC_ARM_REG_LR, 0xc059bf00)
        for i, r in enumerate(saved):
            u.reg_write(r, 0x1000 + i)
        try:
            u.emu_start(T, 0xc059bf00, count=500)
        except UcError:
            return 'FAULT@%#x' % u.reg_read(UC_ARM_REG_PC)
        assert u.reg_read(UC_ARM_REG_PC) == 0xc059bf00 and u.reg_read(UC_ARM_REG_SP) == 0x1f000
        assert all(u.reg_read(r) == 0x1000 + i for i, r in enumerate(saved))
        return u.reg_read(UC_ARM_REG_R0)

    fmt = lambda v: v if isinstance(v, str) else '%#x' % v
    for lbl, args in (('5 GHz ch40, band ptr NULL', (2, 40, False)), ('5 GHz ch40, band ptr valid', (2, 40, True)),
                      ('5 GHz ch36, band ptr valid', (2, 36, True)), ('5 GHz ch99, band ptr valid', (2, 99, True)),
                      ('2.4 GHz ch6', (1, 6, False))):
        print('    %-28s stock=%s patched=%s' % (lbl, fmt(call(stock['raw'], *args)), fmt(call(b['raw'], *args))))
    n = 0
    good = True
    for band in (0, 1, 2, 3):
        for ch in (0, 1, 6, 11, 36, 40, 44, 99):
            for kw in ({'has5': False}, {'has5': True}, {'has5': True, 'n5': 0}):
                x = call(stock['raw'], band, ch, **kw)
                y = call(b['raw'], band, ch, **kw)
                good &= y == (0 if isinstance(x, str) else x)
                n += 1
    ck(good, 'kalP2pFuncGetChannelEntry: %d cases, patched returns 0 where stock faults, otherwise identical; SP and r4-r11 preserved' % n)

    # ---- crash 2: assocProcessRxAssocReqFrame ----
    # Synthetic association request with the same element sequence as the one
    # captured in the oops, but with a placeholder SSID.
    ssid = b'DIRECT-xx-TEST'
    tail = bytes.fromhex(
        '01088c129824b048606c'      # supported rates
        '21020216'                  # power capability
        '2402010d'                  # supported channels
        '30140100000fac040100000fac040100000fac020c00'  # RSN
        '3b15518685848381807f7e7d7c7b7a7978777675747351'  # supported operating classes
        '2d1a2d0017ff00000000000000000000000100000000000000000000'  # HT capabilities
        '7f0a04000800004000800120'  # extended capabilities
        'ff028903'                  # extension ID 255, ext 137
        'dd0a00101802000010000002'  # vendor specific
        'dd070050f202000100')       # vendor specific (WMM)
    CAP = bytes([0, len(ssid)]) + ssid + tail

    def ies(buf):
        o = 0
        r = []
        while o + 2 <= len(buf):
            ln = buf[o + 1]
            r.append(buf[o:o + 2 + ln])
            o += 2 + ln
        assert o == len(buf)
        return r

    FN, END, RET = 0xc05a6094, 0xc05a68f8, 0xc05a6f00
    AD, STA, RFB, HIF, FR, OUT, HEAP, SP = 0x100000, 0x180000, 0x181000, 0x182000, 0x183000, 0x184000, 0x185000, 0x1ff000
    MAC = bytes.fromhex('020000000001')

    def run(code, body, ch=6, reassoc=False, net=1):
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(0xc0000000, 0x1100000); u.mem_write(B, code); u.mem_map(0x100000, 0x100000)
        w32 = lambda ad, v: u.mem_write(ad, struct.pack('<I', v))
        w16 = lambda ad, v: u.mem_write(ad, struct.pack('<H', v))
        rd = lambda ad, ln: bytes(u.mem_read(ad, ln))
        bss = AD + net * 0x1c0 + 0x30bcc
        u.mem_write(bss + 0x38, MAC); u.mem_write(bss + 0x13, bytes([len(ssid)])); u.mem_write(bss + 0x18, ssid)
        w16(bss + 0x6e, 0x540)
        u.mem_write(AD + 0x120b0, b'\1'); w32(AD + 0x82b0, 0x186000)
        u.mem_write(STA + 0x1c, bytes([net]))
        fr = (struct.pack('<HH', 0x20 if reassoc else 0, 0) + MAC + bytes(6) + MAC + bytes(2) +
              struct.pack('<HH', 0x431, 10) + (MAC if reassoc else b'') + body)
        u.mem_write(FR, fr); w32(RFB + 0x10, HIF); w32(RFB + 0x18, FR); w16(RFB + 0x1c, len(fr)); w16(RFB + 0x1e, 0x18)
        u.mem_write(HIF + 0xa, bytes([ch])); w16(OUT, 0xdead)
        calls = []

        def hook(uc, addr, size, d):
            if FN <= addr < END or 0xc05d8420 <= addr < 0xc05d8474:
                return
            r = [uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            ret = 0
            if addr == 0xc05ad69c:
                ret = STA
            elif addr == 0xc02896dc:
                ret = 0 if rd(r[0], r[2]) == rd(r[1], r[2]) else 1
            elif addr == 0xc027f720:
                uc.mem_write(r[0], rd(r[1], r[2])); ret = r[0]
            elif addr == 0xc0133598:
                ret = HEAP
            elif addr == 0xc0599d24:
                ret = 1
            elif addr == 0xc05afe80:
                w16(r[2], 0x3fc0); w16(r[3], 0x540)
            elif addr in (0xc05b8568, 0xc056cdfc, 0xc05997d4):
                calls.append((addr, r[1], r[2] if addr != 0xc05b8568 else 0))
            else:
                raise RuntimeError('unexpected callee %#x' % addr)
            uc.reg_write(UC_ARM_REG_R0, ret)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE, hook, begin=0xc0000000, end=0xc05a6093)
        u.hook_add(UC_HOOK_CODE, hook, begin=0xc05a68f8, end=0xc05a6eff)
        u.hook_add(UC_HOOK_CODE, hook, begin=0xc05a6f04, end=0xc0ffffff)
        u.reg_write(UC_ARM_REG_R0, AD); u.reg_write(UC_ARM_REG_R1, RFB); u.reg_write(UC_ARM_REG_R2, OUT)
        u.reg_write(UC_ARM_REG_SP, SP); u.reg_write(UC_ARM_REG_LR, RET)
        for i, r in enumerate(saved):
            u.reg_write(r, 0x1000 + i)
        try:
            u.emu_start(FN, RET, count=200000)
        except UcError:
            return 'FAULT pc=%#x lr=%#x' % (u.reg_read(UC_ARM_REG_PC), u.reg_read(UC_ARM_REG_LR))
        assert u.reg_read(UC_ARM_REG_PC) == RET and u.reg_read(UC_ARM_REG_SP) == SP
        assert all(u.reg_read(r) == 0x1000 + i for i, r in enumerate(saved))
        if net == 1 and body:
            assert rd(HEAP, len(body)) == body
        return (u.reg_read(UC_ARM_REG_R0), struct.unpack('<H', rd(OUT, 2))[0], rd(STA, 0x200), tuple(calls))

    show = lambda r: r if isinstance(r, str) else 'ret=%d status=%d staType=%#x phy=%#x' % (r[0], r[1], r[2][0x18], r[2][0x1e])
    clean = b''.join(x for x in ies(CAP) if x[0] != 255)
    print('    synthetic request with ID 255: stock=%s' % show(run(stock['raw'], CAP)))
    ok = isinstance(run(stock['raw'], CAP), str)
    for ch in (6, 36):
        r = run(b['raw'], CAP, ch=ch)
        print('    synthetic request with ID 255: patched ch%d=%s' % (ch, show(r)))
        ok &= not isinstance(r, str) and r[:2] == (0, 0) and r[2][0x18] == 0x21
    n = 0
    for kw in ({}, {'ch': 36}, {'reassoc': True}, {'net': 0}):
        ok &= run(b['raw'], clean, **kw) == run(stock['raw'], clean, **kw); n += 1
        r = run(b['raw'], CAP, **kw); ok &= not isinstance(r, str) and r[:2] == (0, 0); n += 1
        ext = bytes([255, 2, 0x89, 3])
        r = run(b['raw'], ext + CAP + ext, **kw); ok &= not isinstance(r, str) and r[:2] == (0, 0); n += 1
    for eid in range(256):
        f = clean + bytes([eid, 4, 1, 2, 3, 4])
        x = run(stock['raw'], f)
        y = run(b['raw'], f)
        if eid == 255:
            ok &= isinstance(x, str) and not isinstance(y, str) and y[:2] == (0, 0)
        else:
            ok &= x == y
        n += 1
    ck(ok, 'assocProcessRxAssocReqFrame: %d cases, ID 255 skipped, every other ID identical to stock; SP and r4-r11 preserved' % n)

    # ---- v4/v5: GO/AP channel restriction & dynamic STA follower ----
    if variant in ('5g_v4', '5g_v5'):
        emu_channels(b['raw'], ck)
    if variant == '5g_v5':
        emu_v5_follower(b['raw'], ck)


def emu_channels(code_v4, ck):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
    # kallsyms addresses of this kernel build
    byname = {'wiphy_idx_to_wiphy': None, 'rtnl_is_locked': None, 'nl80211_send_beacon_hint_event': None}
    syms = SYMS
    for n in list(byname) + ['cfg80211_reg_can_beacon', 'handle_reg_beacon.isra.16']:
        if n not in syms:
            ck(False, 'symbol %s missing' % n)
            return
        byname[n] = syms[n]
    T24 = 0xc0ddf8a0

    def mk(code):
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(0xc0000000, 0x1400000); u.mem_write(B, code); u.mem_map(0x10000, 0x20000)
        w = lambda ad, x: u.mem_write(ad, struct.pack('<I', x))
        for t in (0xc0e24528, 0xc0e2467c):
            w(t, 0)
        for n in ('wiphy_idx_to_wiphy', 'rtnl_is_locked', 'nl80211_send_beacon_hint_event'):
            w(byname[n], 0xe3a00001); w(byname[n] + 4, 0xe12fff1e)   # mov r0,#1; bx lr
        W_ = 0x11000
        w(W_ + 0x28, 1); w(W_ + 0xa8, 0xc0de04b8); w(W_ + 0xac, 0xc0de04f4)
        w(0xc11084ec, 0x12000); u.mem_write(0x1200c, b'00')       # world regdomain
        w(0xc0e1a730, 0x13000); w(0x1300c, 1)

        def call(n, *args):
            for rg, x in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
                u.reg_write(rg, x)
            u.reg_write(UC_ARM_REG_SP, 0x2f000); u.reg_write(UC_ARM_REG_LR, 0x10000)
            u.emu_start(byname[n], 0x10000, count=20000)
            assert u.reg_read(UC_ARM_REG_PC) == 0x10000
            return u.reg_read(UC_ARM_REG_R0)

        def can(c, width, c1, ift):
            u.mem_write(0x14000, struct.pack('<4I', c, width, c1, 0))
            return call('cfg80211_reg_can_beacon', W_, 0x14000, ift)

        def ent(c):
            return struct.unpack('<HHI', bytes(u.mem_read(c + 4, 8)))
        return u, w, call, can, ent, W_

    u, w, call, can, ent, W_ = mk(code_v4)
    ok = True
    for phase in ('at boot', 'after beacon hints'):
        allowed = []
        for i in range(39):
            c = TAB + B + i * 0x34
            f, ch, fl = ent(c)
            if phase != 'at boot':
                call('handle_reg_beacon.isra.16', W_, i, 1, f)
            res = {can(c, wd, f, ift) for wd in (0, 1) for ift in (3, 9)}
            ok &= len(res) == 1
            res = res.pop()
            ok &= res == (1 if ch in ALLOW else 0)
            if res:
                allowed.append(ch)
        for i in range(14):
            c = T24 + i * 0x34
            f, ch, fl = ent(c)
            ok &= can(c, 1, f, 9) == 1
        print('    %s: GO/AP allowed on 5 GHz %s; 2.4 GHz 1-14 allowed' % (phase, allowed))
    c48 = TAB + B + 7 * 0x34
    ok &= ent(c48)[1] == 48
    ok &= can(c48, 2, 5230, 9) == 1 and can(c48, 2, 5250, 9) == 0
    ck(ok, 'cfg80211_reg_can_beacon: GO/AP only on 5 GHz channels 36-48, also after beacon hints; HT40 48+44 allowed, 48+52 refused')



def emu_v5_follower(code_v5, ck):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import (
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
        UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    )
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(0xc0000000, 0x1400000)
    u.mem_write(B, code_v5)
    u.mem_map(0x10000, 0x20000)
    w = lambda ad, x: u.mem_write(ad, struct.pack('<I', x))
    for t in (0xc0e24528, 0xc0e2467c):
        w(t, 0)
    for n in ('wiphy_idx_to_wiphy', 'rtnl_is_locked', 'nl80211_send_beacon_hint_event'):
        w(SYMS[n], 0xe3a00001); w(SYMS[n] + 4, 0xe12fff1e)
    W_ = 0x11000
    w(W_ + 0x28, 1); w(W_ + 0xa8, 0xc0de04b8); w(W_ + 0xac, 0xc0de04f4)
    w(0xc11084ec, 0x12000); u.mem_write(0x1200c, b'00')
    w(0xc0e1a730, 0x13000); w(0x1300c, 1)

    sta_ch = [0]
    reg_events = []
    def hook_fn(uc, addr, size, ud):
        if addr == 0xc053bab8:
            assert uc.reg_read(UC_ARM_REG_R1) == 0
            uc.reg_write(UC_ARM_REG_R0, sta_ch[0])
        elif addr == 0xc0961460:
            assert uc.reg_read(UC_ARM_REG_SP) % 8 == 0
            req = bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0), 32))
            widx, init = struct.unpack_from('<iI', req, 8)
            reg_events.append((widx, init, req[20:22]))
    w(0xc053bab8, 0xe12fff1e); w(0xc0961460, 0xe12fff1e)
    u.hook_add(UC_HOOK_CODE, hook_fn, begin=0xc053bab8, end=0xc053babb)
    u.hook_add(UC_HOOK_CODE, hook_fn, begin=0xc0961460, end=0xc0961463)

    GLUE, ADAP = 0x15000, 0x16000
    w(GLUE + 0x4a8, ADAP)
    saved = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
             UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11]

    def run_hook(hook_va, end_va, glue=GLUE):
        for i, r in enumerate(saved):
            u.reg_write(r, 0x22000 + i)
        u.reg_write(UC_ARM_REG_R4, glue)
        u.reg_write(UC_ARM_REG_SP, 0x2f000)
        u.emu_start(hook_va, end_va, count=5000)
        assert u.reg_read(UC_ARM_REG_PC) == end_va and u.reg_read(UC_ARM_REG_SP) == 0x2f000
        assert u.reg_read(UC_ARM_REG_R4) == glue
        assert all(u.reg_read(r) == 0x22000 + i for i, r in enumerate(saved[1:], 1))

    def allowed_5g():
        out = []
        for i in range(39):
            c = TAB + B + i * 0x34
            f, ch, _ = struct.unpack('<HHI', bytes(u.mem_read(c + 4, 8)))
            u.mem_write(0x14000, struct.pack('<4I', c, 1, f, 0))
            u.reg_write(UC_ARM_REG_R0, W_); u.reg_write(UC_ARM_REG_R1, 0x14000); u.reg_write(UC_ARM_REG_R2, 9)
            u.reg_write(UC_ARM_REG_SP, 0x2e000); u.reg_write(UC_ARM_REG_LR, 0x10000)
            u.emu_start(SYMS['cfg80211_reg_can_beacon'], 0x10000, count=20000)
            if u.reg_read(UC_ARM_REG_R0) == 1:
                out.append(ch)
        return out

    ok = True
    u.reg_write(UC_ARM_REG_SP, 0x2f000); u.reg_write(UC_ARM_REG_LR, 0x10000)
    u.emu_start(0xc0550910, 0x10000, count=100)
    ok &= u.reg_read(UC_ARM_REG_R0) == 0

    sta_ch[0] = 100; reg_events.clear()
    run_hook(0xc0578894, 0xc057857c)
    ok &= allowed_5g() == [36, 40, 44, 48, 100] and reg_events == [(-1, 2, b'00')]

    sta_ch[0] = 104; reg_events.clear()
    run_hook(0xc0578ae0, 0xc057857c)
    ok &= allowed_5g() == [36, 40, 44, 48, 104] and len(reg_events) == 1

    sta_ch[0] = 6; reg_events.clear()
    run_hook(0xc0578ae0, 0xc057857c)
    ok &= allowed_5g() == [36, 40, 44, 48] and len(reg_events) == 1

    sta_ch[0] = 52; run_hook(0xc0578894, 0xc057857c)
    ok &= allowed_5g() == [36, 40, 44, 48, 52]
    reg_events.clear(); run_hook(0xc0578a48, 0xc05785fc)
    ok &= allowed_5g() == [36, 40, 44, 48] and len(reg_events) == 1
    reg_events.clear(); run_hook(0xc0578a48, 0xc05785fc)
    ok &= len(reg_events) == 0

    w(GLUE + 0x4a8, 0); run_hook(0xc0578894, 0xc057857c)
    ok &= allowed_5g() == [36, 40, 44, 48]
    ck(ok, 'v5 dynamic STA-channel follower: connect ch100 / roam ch104 / roam ch6 / disconnect / NULL prAdapter + reg-change event')

# Symbol addresses used by the v4 channel check (from /proc/kallsyms of this kernel build).
SYMS = {
    'wiphy_idx_to_wiphy': 0xc0941df8,
    'rtnl_is_locked': 0xc0812658,
    'nl80211_send_beacon_hint_event': 0xc0962400,
    'cfg80211_reg_can_beacon': 0xc096af34,
    'handle_reg_beacon.isra.16': 0xc0947d28,
}


def main():
    args = sys.argv[1:]
    no_emu = '--no-emu' in args
    args = [a for a in args if a != '--no-emu']
    if len(args) < 2:
        print(__doc__)
        return 2
    stock = unpack(args[0])
    if sha(stock['img']) != STOCK_SHA256:
        print('stock image SHA-256 does not match', STOCK_SHA256)
        return 2
    ck = Check()
    emu = have_emu() and not no_emu
    if not emu:
        print('unicorn/capstone not available or --no-emu: structural checks only')
    for fn in args[1:]:
        b, variant = structural(stock, fn, ck)
        if emu and variant:
            emu_decompress(fn, ck)
            emu_functions(stock, b, variant, ck)
        print()
    print('FAILED: %d check(s)' % ck.fail if ck.fail else 'ALL CHECKS PASSED')
    return 1 if ck.fail else 0


if __name__ == '__main__':
    sys.exit(main())
