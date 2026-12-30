#!/usr/bin/env python3
"""Pack a newly built zImage + stock DTB + stock ramdisk into an Android boot.img
matching the Karoo 1 stock boot.img header and 16 MiB partition size."""
import hashlib
import struct

import argparse
ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--stock-boot", required=True, help="stock Android boot image dump")
ap.add_argument("--dtb", required=True, help="device tree extracted from the stock kernel")
ap.add_argument("--zimage", required=True, help="newly built arch/arm/boot/zImage")
ap.add_argument("--output", required=True, help="output boot image")
args = ap.parse_args()
from pathlib import Path
if Path(args.output).resolve() in {Path(x).resolve() for x in (args.stock_boot, args.dtb, args.zimage)}:
    ap.error("output must not overwrite an input file")
STOCK_BOOT, STOCK_DTB, ZIMAGE, OUT_BOOT = args.stock_boot, args.dtb, args.zimage, args.output

stock = open(STOCK_BOOT, "rb").read()
dtb = open(STOCK_DTB, "rb").read()
zimage = open(ZIMAGE, "rb").read()

# Parse stock Android boot header (v0)
magic, ksize, kaddr, rsize, raddr, ssize, saddr, taddr, psize, u1, u2 = struct.unpack_from("<8s10I", stock, 0)
assert magic == b"ANDROID!", f"Bad magic: {magic}"
assert psize == 2048

def align(n, p=psize):
    return (n + p - 1) // p * p

stock_ram_off = psize + align(ksize)
ramdisk = stock[stock_ram_off : stock_ram_off + rsize]
assert len(ramdisk) == rsize

# Append exact stock DTB to our freshly built zImage
kernel_dtb = zimage + dtb
new_ksize = len(kernel_dtb)

# Compute Android boot image id (SHA-1 of kernel, ksize, ramdisk, rsize, second, ssize)
h = hashlib.sha1()
for blob in (kernel_dtb, ramdisk, b""):
    h.update(blob)
    h.update(struct.pack("<I", len(blob)))
boot_id = h.digest()  # 20 bytes; header field is 32 bytes (zero-padded)

# Clone stock header page (2048 bytes), update kernel_size (offset 8) and id (offset 576..608)
hdr = bytearray(stock[:psize])
struct.pack_into("<I", hdr, 8, new_ksize)
hdr[576:576+32] = boot_id + b"\x00" * 12

# Assemble image
out = bytearray()
out += hdr
out += kernel_dtb + b"\x00" * (align(new_ksize) - new_ksize)
out += ramdisk + b"\x00" * (align(rsize) - rsize)

# Check fits in stock partition (16 MiB)
assert len(out) <= len(stock), f"Image too large: {len(out)} > {len(stock)}"
# Pad to exact 16 MiB like stock boot.img
out += b"\x00" * (len(stock) - len(out))

open(OUT_BOOT, "wb").write(out)
sha256 = hashlib.sha256(out).hexdigest()
print(f"Packed {OUT_BOOT}")
print(f"  zImage size    : {len(zimage):,} bytes")
print(f"  appended DTB   : {len(dtb):,} bytes")
print(f"  kernel+DTB     : {new_ksize:,} bytes (stock: {ksize:,} bytes)")
print(f"  ramdisk        : {rsize:,} bytes (identical to stock)")
print(f"  total boot.img : {len(out):,} bytes (stock: {len(stock):,} bytes)")
print(f"  boot_id (SHA1) : {boot_id.hex()}")
print(f"  SHA-256        : {sha256}")
