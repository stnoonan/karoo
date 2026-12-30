# Building the Karoo 1 kernel from source

> **EXPERIMENTAL.** Hammerhead's GPL release lacks the BMP280 barometer,
> AKM09911 compass and EPL259x ambient light/proximity sensor drivers, and the
> MXC400X accelerometer is not wired up. A kernel built from this source loses
> those sensors. The binary-patched `5g_v5` image described in the
> [README](../README.md) keeps all stock drivers and is the recommended path.

This is an alternative implementation of the same Wi-Fi fixes as a source
patch: [source/karoo1-wifi-fixes.patch](../source/karoo1-wifi-fixes.patch).
It adds the two NULL-check crash fixes, enables 5 GHz, restricts most P2P
5 GHz channels, and allows a P2P group owner or AP to use a restricted channel
when a station interface is connected on that same channel.

## Base tree

1. AOSP MediaTek kernel,
   <https://android.googlesource.com/kernel/mediatek/>, branch
   `android-mtk-3.18`, commit
   `4f43e6b499c6d194030df8d2506485db9d5165bd`.
2. Hammerhead's Karoo 1 GPL patch, downloaded from
   [Karoo 1 GPL Compliance: Linux Kernel Patch](https://support.hammerhead.io/hc/en-us/articles/360008347253-Karoo-1-GPL-Compliance-Linux-Kernel-Patch).
   The downloaded zip contains `0001-kernel-patch.patch`.

Neither Hammerhead's patch archive nor any boot image is distributed in this
repository.

## Build

Use the AOSP `arm-linux-androideabi-gcc` 4.8 toolchain
(`prebuilts/gcc/linux-x86/arm/arm-linux-androideabi-4.8`). Set `REPO` to this
repository, `HAMMERHEAD_PATCH` to Hammerhead's extracted
`0001-kernel-patch.patch`, and `TOOLCHAIN` to the directory containing
`arm-linux-androideabi-gcc`.

```sh
git clone -b android-mtk-3.18 --depth 1 https://android.googlesource.com/kernel/mediatek kernel-src
cd kernel-src
BASE=4f43e6b499c6d194030df8d2506485db9d5165bd
git fetch --depth 1 origin "$BASE"
git checkout "$BASE"

git apply "$HAMMERHEAD_PATCH"
git apply --check "$REPO/source/karoo1-wifi-fixes.patch"
git apply "$REPO/source/karoo1-wifi-fixes.patch"

export ARCH=arm
export CROSS_COMPILE="$TOOLCHAIN/arm-linux-androideabi-"

make O="$PWD/../out-patched" hx_defconfig
make O="$PWD/../out-patched" -j"$(nproc)" \
  KCFLAGS=-fno-pic DRVGEN_FILE_LIST= HOSTCFLAGS=-fcommon \
  zImage Image
```

- `KCFLAGS=-fno-pic` builds the kernel without position-independent code, as
  the stock kernel was built.
- `DRVGEN_FILE_LIST=` clears MediaTek's generated driver file list.
- `HOSTCFLAGS=-fcommon` allows the old kernel's host tools to build with
  newer GCC versions.

## Comparison with the stock kernel

An unpatched build of the AOSP base plus Hammerhead's patch, using the same
configuration and toolchain, matched 99.13% of the stock kernel's text
symbols (38,559 of 38,896), after ignoring mapping symbols and normalizing
compiler-generated `.isra`, `.constprop` and `.part` suffixes.
Without normalizing those suffixes, the exact match was 38,571 of 39,007
(98.88%). A high symbol match does not mean the missing sensor drivers are
present.

To reproduce the comparison, save the Karoo's kernel symbols
(`adb shell cat /proc/kallsyms`) and compare them with the build's
`System.map`:

```sh
python3 "$REPO/tools/compare_text.py" --stock-kallsyms kallsyms.txt --system-map ../out-stock/System.map
```

## Packaging and offline verification

The stock kernel blob ends with the MediaTek device tree. Extract that device
tree from your own stock boot image dump (see the README for the supported
image). The following extracts it from the end of the stock kernel:

```sh
python3 - boot.img dtb Image <<'PY'
import struct, sys, zlib
b = open(sys.argv[1], "rb").read()
ksize, = struct.unpack_from("<I", b, 8)
psize, = struct.unpack_from("<I", b, 36)
kernel = b[psize:psize + ksize]
zend, = struct.unpack_from("<I", kernel, 0x2C)  # end of the ARM zImage
zimage, dtb = kernel[:zend], kernel[zend:]
image = zlib.decompressobj(31).decompress(zimage[zimage.find(b"\x1f\x8b\x08"):])
assert dtb[:4] == b"\xd0\x0d\xfe\xed"
open(sys.argv[2], "wb").write(dtb)
open(sys.argv[3], "wb").write(image)
PY

cd "$REPO"
python3 tools/pack_gpl_boot.py \
  --stock-boot /path/to/boot.img --dtb /path/to/dtb \
  --zimage /path/to/out-patched/arch/arm/boot/zImage \
  --output /path/to/gpl_patched_boot.img

python3 tools/verify_gpl_boot.py \
  --stock-boot /path/to/boot.img --dtb /path/to/dtb \
  --new-boot /path/to/gpl_patched_boot.img \
  --new-image /path/to/out-patched/arch/arm/boot/Image \
  --new-syms /path/to/out-patched/System.map \
  --stock-kallsyms /path/to/kallsyms.txt
```

`pack_gpl_boot.py` keeps the stock boot header, device tree and ramdisk.
`verify_gpl_boot.py` checks the resulting image offline. The stock-symbol
comparison and the optional Unicorn emulation are additional checks. The
verifier takes the stock decompressed kernel directly from the stock boot
image. These source-built images are not in the flashing wrapper's whitelist.
