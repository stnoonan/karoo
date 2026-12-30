# Karoo 1 Wi-Fi Direct fixes

Kernel patches for the first-generation Hammerhead Karoo that stop it rebooting
when Wi-Fi Direct is used, for example by [Open Headunit](https://github.com/andreknieriem/open-headunit)
in Native wireless Android Auto mode. They are applied to the stock boot image
dumped from the device; no bootloader unlock is needed.

Target device and firmware:

| | |
|---|---|
| Device | Hammerhead Karoo 1 |
| SoC | MediaTek MT6735, MT6625L connectivity |
| OS | Android 6.0 |
| Kernel | 3.18.19 (built 3 Jul 2019), Wi-Fi driver built in |
| Hammerhead software | 4.122.1 (ro.hh.build.version 1.352.1409.3), boot image built 22 Dec 2022 |
| Stock boot SHA-256 | `990f4ff10504f60f259b02198aecacb64280f5be180ad86611615af254a8aa4e` |

The patches only apply to this exact boot image. The build script refuses any
other input.

## Which image

| Variant | Contents | Output file | SHA-256 |
|---|---|---|---|
| v3 | both crash fixes, 5 GHz left disabled (2.4 GHz only) | `patched_boot_v3.img` | `78b2236ee2e74e27989b101cdeab69b63c4f25be1e9da0b2c4698f65db5f11b9` |
| 5g_v3 | both crash fixes + 5 GHz enabled | `patched_boot_5g_v3.img` | `5c4e43f841dbdffe058abfc18568704b2eb2a10f4b44140c270d68eaeda5d14f` |
| 5g_v4 | 5g_v3 + group owner / AP limited to 5 GHz channels 36-48 | `patched_boot_5g_v4.img` | `c4c06f9370469cd92c45b942e0aafd8e2cc63ced7d232c879cebb7750945526a` |
| 5g_v5 | 5g_v4 + dynamic STA-channel follower for P2P GO on DFS channels | `patched_boot_5g_v5.img` | `dbf1785c14785bed87fa6ed3b147731a83f2e121671bcc8bf3aad7a1d64e438e` |

Use v3 if you do not want 5 GHz. If you enable 5 GHz, use 5g_v5.

No boot images are distributed here, because they contain Hammerhead's
firmware. Build them from your own dump.

## Open Headunit and source builds

- [Open Headunit setup](docs/open-headunit-setup.md): tested wireless Android
  Auto configuration, larger portrait text and icons, keeping audio on the
  phone, and connection troubleshooting.
- [Building from source](docs/source-build.md): experimental kernel build from
  Hammerhead's GPL release with the same Wi-Fi fixes
  ([patch](source/karoo1-wifi-fixes.patch)). That source is missing several
  sensor drivers; the binary-patched `5g_v5` image is recommended.

## The crashes

### Crash 1: NULL dereference in `kalP2pFuncGetChannelEntry`

On the stock kernel the device reboots as soon as Wi-Fi Direct is used. The
kernel oops is always a NULL pointer dereference at
`kalP2pFuncGetChannelEntry+0x40`, in the driver's `tx_thread`
([excerpt](docs/crash1-kalP2pFuncGetChannelEntry.txt)).

Hammerhead disables 5 GHz in software, which leaves the wiphy's 5 GHz band
pointer NULL. The driver still passes 5 GHz beacons carrying Wi-Fi Direct
information to `kalP2pFuncGetChannelEntry`, and that function dereferences the
band pointer without checking it. The caller already handles a NULL return.
MediaTek later fixed the same problem by checking the band pointer
([commit 0d0e7b3](https://github.com/amazon-oss/android_kernel_amazon_connectivity_wifi-gen3/commit/0d0e7b3a78922ca62756b97937293decc5749faa)).

Fix: a conditional NULL check in place of four instructions. If the band
pointer is NULL the function returns NULL; otherwise it behaves as before.

| VA | Decompressed offset | Original | Patched |
|---|---|---|---|
| `0xc059b050` | `0x593050` | `00 00 93 e5`  ldr r0, [r3] | `03 00 b0 e1`  movs r0, r3 |
| `0xc059b054` | `0x593054` | `0c c0 93 e5`  ldr ip, [r3, #0xc] | `00 a8 9d 08`  ldmeq sp, {fp, sp, pc} |
| `0xc059b058` | `0x593058` | `00 00 50 e3`  cmp r0, #0 | `0c c0 93 15`  ldrne ip, [r3, #0xc] |
| `0xc059b05c` | `0x59305c` | `00 a8 9d 08`  ldmeq sp, {fp, sp, pc} | `00 00 93 15`  ldrne r0, [r3] |

### Crash 2: NULL function pointer in `assocProcessRxAssocReqFrame`

With crash 1 fixed, Native mode got past Wi-Fi Direct setup on the Karoo side,
but the device rebooted once the phone connected over Bluetooth and started
joining the group. This oops is a prefetch abort at address 0, with LR at
`assocProcessRxAssocReqFrame+0x220`
([excerpt](docs/crash2-assocProcessRxAssocReqFrame.txt)).

The function dispatches information elements through `rxAssocReqIETable`, whose
only entry is the placeholder `{255, NULL}` at `0xc0de06b8`. Modern phones,
including the Pixel used for testing, put an Extension element (ID 255, here
extension ID 137) in the association request. That matched the placeholder, and
the driver called its NULL handler.

Fix: one byte, turning the `bne` that skips non-matching IDs into an
unconditional `b`. ID 255 is then skipped like any unknown element.

| VA | Decompressed offset | Original | Patched |
|---|---|---|---|
| `0xc05a6298` (byte `0xc05a629b`) | `0x59e298` (byte `0x59e29b`) | `e5 ff ff 1a`  bne 0xc05a6234 | `e5 ff ff ea`  b 0xc05a6234 |

### Optional: enable 5 GHz

The MT6625L is dual-band. Hammerhead's FCC filing for 2ADMX-HK1 says the chip
supports 5 GHz Wi-Fi but that it was "shielded by software for marketing
purpose". One byte in `wlanLoadManufactureData` changes the stored value of
`fgEnable5GBand` from 0 to 1.

| VA | Decompressed offset | Original | Patched |
|---|---|---|---|
| `0xc053987c` | `0x53187c` | `00 20 a0 e3`  mov r2, #0 | `01 20 a0 e3`  mov r2, #1 |

### v4: keep the group owner off DFS channels

On 5g_v3, wireless Android Auto worked, and the Karoo hosted the Wi-Fi Direct
group on 5500 MHz (channel 100), because it was connected to a Wi-Fi network on
that channel and the group owner follows the station channel. Channel 100 is a
DFS channel: a device starting a network there must first listen for radar,
and this driver has no radar detection.

v4 sets the flags `IEEE80211_CHAN_NO_IR | IEEE80211_CHAN_RADAR` (0x0a) on every
entry of the P2P/AP wiphy's 5 GHz channel table (`mtk_5ghz_a_channels`, VA
`0xc0ddfb78`, 39 entries of 0x34 bytes, flags at +8) except channels 36, 40, 44
and 48. RADAR is included because cfg80211 clears a bare NO_IR flag after
seeing a beacon on the channel, whereas RADAR remains a refusal while the
driver never completes radar detection. The station table and 2.4 GHz are
unchanged, so normal Wi-Fi still works on any channel.

35 bytes change from `00` to `0a`, for channels 34, 38, 42, 46, 52-64, 100-144,
149-173 and 184-216. The offsets are listed in
[patches/patches.json](patches/patches.json).

### v5: allow the group owner to follow an associated STA onto a DFS channel

On 5g_v4, Open Headunit Native failed at home when the station interface was
connected to a router on 5 GHz channel 100 (5500 MHz, DFS): Open Headunit
re-enables Wi-Fi so Android rejoins the saved network, the MT6625L is
single-channel, and v4's static `NO_IR | RADAR` flags caused `wpa_supplicant`
to refuse starting the group owner on channel 100.

v5 keeps v4's static `NO_IR | RADAR` flags at boot (so an autonomous group
owner still stays on 36, 40, 44 or 48, or 2.4 GHz), and adds a 54-instruction
helper in the unused Bluetooth 3.0+HS AMP handler `bowCmdGetMacStatus`
(`0xc0550910`, leaving `mov r0, #0; bx lr` at its entry), hooked from three
tail-branches in `kalIndicateStatusAndComplete`:

| VA | Decompressed offset | Hook |
|---|---|---|
| `0xc0578894` | `0x570894` | STA connect (`cfg80211_connect_result` status 0) -> `0xc0550918` |
| `0xc0578ae0` | `0x570ae0` | STA roam (`cfg80211_roamed_bss`) -> `0xc0550918` |
| `0xc0578a48` | `0x570a48` | STA disconnect (`cfg80211_disconnected`) -> `0xc0550930` |

On connect or roam the helper calls `wlanGetChannelNumberByNetwork(prAdapter, 0)`
(`0xc053bab8`) and clears `NO_IR | RADAR` (`0x0a`) only on that single 5 GHz
channel in `mtk_5ghz_a_channels` (preserving bit 0, `DISABLED`), while keeping
channels 36-48 allowed and every other 5 GHz channel marked `0x0a`. On
disconnect (or roaming to 2.4 GHz) it restores `0x0a` on all non-36-48
channels. Whenever any channel flag actually changes, it calls
`nl80211_send_reg_change_event` (`0xc0961460`) so `wpa_supplicant` refreshes
`p2p0`'s channel list.

## Packaging: keep the gzip stream length

The kernel is a gzip-compressed zImage. Its decompressor stub reads the
uncompressed size from the gzip trailer at a fixed offset, zImage+0x63600f.
Recompressing a patched kernel gives a shorter stream; followed by zero
padding, the stub reads a size of 0 and overwrites itself, and the device
boot-loops. The first patched image failed this way.

The builder therefore re-encodes only the deflate blocks around the patch
sites and pads inside the deflate stream, so the gzip stream stays exactly
6,494,299 bytes and the trailer stays where the stub expects it. Blocks before
and after each window are copied bit for bit. v4 applies a second window
around the channel table.

## Building

Requirements: Python 3 and the zlib shared library (`libz.so.1` on Linux).

1. Dump the stock boot partition from your device (see below) and check it:
   `sha256sum boot.img` should print `990f4ff1...a8aa4e`.
2. Build:

       python3 tools/build_karoo_boot.py boot.img -o out

   Add `--variant v3`, `--variant 5g_v3`, `--variant 5g_v4` or `--variant 5g_v5` to build one
   variant. Each output is checked against the SHA-256 in the table above.
3. Verify offline:

       python3 tools/verify_karoo_boot.py boot.img out/*.img

   This checks the image structure, the gzip length, the size word and the
   patched bytes. With `pip install unicorn capstone` it also runs the
   kernel's own decompressor stub and the patched functions in an ARM
   emulator.

The exact compressed bytes depend on zlib, so a different zlib version could
in principle produce a different, still valid, stream. The script then reports
a mismatch instead of silently producing an unknown image. The reference
images were reproduced with zlib 1.3.1.

## Flashing

`tools/karoo_mtk.py` is a wrapper around [mtkclient](https://github.com/bkerler/mtkclient).
It talks to the preloader. On this device secure boot, SLA and DAA are off, so
no unlock is needed.

Requirements:

- Windows, Python 3 and mtkclient with its requirements.
- A WinUSB driver for the MediaTek preloader (`USB\VID_0E8D&PID_2000`) and the
  download agent (`PID_2001`). The wrapper uses the WinUSB/libusb backend and
  waits for a `winusb.ok` file in its own folder before it starts, so create
  that file once the driver is installed (Zadig can install WinUSB).
  mtkclient's own Windows notes suggest UsbDk instead.

Layout expected by the wrapper, relative to the folder containing
`karoo_mtk.py`:

    karoo_mtk.py
    mtkclient/            mtkclient checkout
    flash/boot.img        your stock boot dump (required for flashing and restore)
    flash/<image>.img     the image to write
    backup/  logs/        created as needed

Modes: `config`, `backup`, `boot` and `test` only read. `flashboot` and
`restoreboot` write the boot partition (`mmcblk0p7`, sector 60416, 16 MiB).

Safety procedure:

1. Run `backup` first and keep the copy somewhere safe. It reads the boot
   partition, the other partitions, the preloader and userdata.
2. Copy your stock dump to `flash/boot.img` and the built image to `flash/`.
3. Start the write, for example:

       python karoo_mtk.py flashboot --image patched_boot_5g_v5.img --hours 1

4. With the Karoo off, plug it in without pressing any buttons. The wrapper
   catches the preloader.
5. In one session it checks the image hashes, requires SBC/SLA/DAA off, checks
   that boot is where expected, reads the current boot, writes, reads back and
   compares SHA-256. It refuses to write if the current boot is neither the
   stock image nor one of the known patched images. On a readback mismatch it
   does not reset.
6. After a flash the device stays in download-agent mode; the reset does not
   take effect. Hold power until it is off, then turn it on normally.
7. To go back to stock:

       python karoo_mtk.py restoreboot --hours 1

   `adb reboot` while `flashboot` or `restoreboot` is waiting is caught by the
   wrapper when the device re-enumerates as the preloader.

## Testing status

- 5g_v3: wireless Android Auto (Google Maps) ran in Open Headunit Native mode
  with a Pixel 11 Pro, with no hotspot. The group ran on 5500 MHz, which led
  to v4.
- 5g_v4: booted on device, but Open Headunit Native could not create the
  Wi-Fi Direct group while the station interface was associated on DFS
  channel 100 (5500 MHz), which led to v5.
- 5g_v5: flashed and read back on 30 Dec 2026 at 10:06 (UTC+0). On-device
  verification confirmed: wireless Android Auto works, including with the
  [Open Headunit setup](docs/open-headunit-setup.md) for larger text and audio
  kept on the phone.

## Risks and legal notes

- Flashing the boot partition can leave the device unbootable if something
  goes wrong. Keep the backup, and use `restoreboot` to put the stock image
  back.
- Enabling 5 GHz makes the radio transmit in a band the device was not
  certified for, and the 5 GHz calibration is generic NVRAM data, not per-unit
  calibration. Whether and where that is acceptable is your responsibility.
- Even with v4, a group owner on 5 GHz uses channels that are subject to local
  regulations. v4 avoids DFS channels for the group owner and AP, but it does
  not add radar detection.
- On v4, an autonomous group owner cannot start while the station interface is
  connected on a DFS channel, because it would have to use that channel.
- This project is not affiliated with Hammerhead or MediaTek.

## Credits and references

- MediaTek's fix for the NULL band pointer in `kalP2pFuncGetChannelEntry`:
  https://github.com/amazon-oss/android_kernel_amazon_connectivity_wifi-gen3/commit/0d0e7b3a78922ca62756b97937293decc5749faa
- Hammerhead Karoo 1 GPL source release:
  https://support.hammerhead.io/hc/en-us/articles/360008347253
- Open Headunit: https://github.com/andreknieriem/open-headunit
- mtkclient: https://github.com/bkerler/mtkclient

## Repository layout

    README.md
    LICENSE                      GPL-2.0
    patches/patches.json         offsets, addresses, original and patched bytes
    tools/build_karoo_boot.py    builds v3, 5g_v3, 5g_v4 and 5g_v5 from a stock boot dump
    tools/verify_karoo_boot.py   offline checks and optional emulation
    tools/karoo_mtk.py           mtkclient wrapper: backup, flash, restore
    docs/analysis.md             analysis notes
    docs/open-headunit-setup.md  tested Open Headunit configuration
    docs/source-build.md         experimental build from GPL source
    tools/pack_gpl_boot.py       packages the experimental source-built kernel
    tools/verify_gpl_boot.py     offline checks for the source-built kernel
    tools/compare_text.py        compares source-built and stock kernel symbols
    source/karoo1-wifi-fixes.patch  Wi-Fi fixes for the GPL source tree
    docs/crash1-*.txt            cleaned oops excerpt, crash 1
    docs/crash2-*.txt            cleaned oops excerpt, crash 2

## License

GPL-2.0. See [LICENSE](LICENSE). The patches are derived from analysis of the
GPL-licensed kernel and its built-in MediaTek Wi-Fi driver.
