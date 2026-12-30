# Analysis notes

Device: Hammerhead Karoo 1, MediaTek MT6735 with MT6625L connectivity, Android 6.0,
kernel 3.18.19 (built 3 Jul 2019), Hammerhead software 4.122.1 (boot image built
22 Dec 2022). The MediaTek gen2 Wi-Fi driver is built into the kernel.

Addresses below are kernel virtual addresses (VA). The decompressed-kernel offset
is VA - 0xc0008000. The machine-readable list is in ../patches/patches.json.

## Crash 1: Wi-Fi Direct and 5 GHz beacons

Symptom: the device reboots whenever Wi-Fi Direct is used, for example by Open
Headunit in Native wireless Android Auto mode.

All saved crashes of this kind are the same: a NULL pointer dereference at
`kalP2pFuncGetChannelEntry+0x40` (pc c059b050), called from
`kalP2PIndicateBssInfo` (and also reachable from `scanP2pProcessBeaconAndProbeResp`
and `scanProcessBeaconAndProbeResp`), in `tx_thread`. See
crash1-kalP2pFuncGetChannelEntry.txt. r3 is 0 at the fault.

The memory dumps in the logs showed the trigger: a beacon from a Wi-Fi Direct
group on 5 GHz channel 40 (5200 MHz).

Cause: Hammerhead's kernel forces 5 GHz off (`fgEnable5GBand = 0`, see below),
which leaves the wiphy's 5 GHz band pointer NULL. The driver still hands 5 GHz
beacons that carry Wi-Fi Direct information to `kalP2pFuncGetChannelEntry`, and
that function dereferences the band pointer without checking it:

    c059b04c  e59230ac  ldr r3, [r2, #0xac]    ; 5 GHz band pointer, NULL here
    c059b050  e5930000  ldr r0, [r3]           ; fault
    c059b054  e593c00c  ldr ip, [r3, #0xc]
    c059b058  e3500000  cmp r0, #0
    c059b05c  089da800  ldmeq sp, {fp, sp, pc}

The caller already handles a NULL return correctly. MediaTek later fixed the
same class of bug by checking the band pointer:
https://github.com/amazon-oss/android_kernel_amazon_connectivity_wifi-gen3/commit/0d0e7b3a78922ca62756b97937293decc5749faa

Fix: replace the four instructions with a conditional NULL check that returns
NULL when the band pointer is NULL and otherwise does what the original did:

    c059b050  e1b00003  movs r0, r3
    c059b054  089da800  ldmeq sp, {fp, sp, pc}
    c059b058  1593c00c  ldrne ip, [r3, #0xc]
    c059b05c  15930000  ldrne r0, [r3]

Decompressed offsets 0x593050..0x59305f. Emulation of the function shows the
NULL case now returns 0, and 96 combinations of band, channel and table state
behave like the original wherever the original did not fault.

## Packaging: why the first patched image boot-looped

The first patched image had correct code but boot-looped. The kernel is a
self-decompressing zImage. Its decompressor stub reads the uncompressed size
from the gzip trailer (the ISIZE field) at a fixed offset, zImage+0x63600f.
Recompressing the patched kernel produced a gzip stream shorter than the
original 6,494,299 bytes; the gap to the original end was zero padded. The
stub therefore read a size of 0 from the padding and overwrote itself.

This was reproduced by running the stock decompressor stub in an ARM emulator
(Unicorn) on the repacked image.

The builders avoid it by keeping the gzip stream at exactly 6,494,299 bytes.
Only the deflate blocks around the patch sites are re-encoded. The stream is
padded back to the original bit length inside the deflate data with empty
stored blocks and empty fixed-Huffman blocks, and the original compressed
blocks before and after the window are reused bit for bit. The CRC32 is
recomputed and ISIZE stays at the same offset. `control_boot_v2.img` (the
unmodified kernel repacked the same way) was used to confirm that the
packaging itself boots.

## Crash 2: association request with element ID 255

After crash 1 was fixed, Native mode got further: the phone paired over
Bluetooth and started setting up Wi-Fi Direct, and the device rebooted again
with a different oops. See crash2-assocProcessRxAssocReqFrame.txt.

    pc 00000000, lr c05a62b4 = assocProcessRxAssocReqFrame+0x220
    Oops: 80000005 (prefetch abort)

The call at c05a62b0 is `blx ip`, with ip loaded from the handler pointer of an
entry in `rxAssocReqIETable`. The table's only entry is the placeholder
{ELEM_ID_RESERVED (255), NULL} at c0de06b8. The association request from the
phone contained an Extension element (ID 255, extension ID 137, Non-AP STA
Regulatory Connectivity), which matched that placeholder, so the driver called
a NULL function pointer.

Fix: one byte. At c05a6298 (decompressed offset 0x59e298) the branch
`bne 0xc05a6234` (1affffe5) becomes `b 0xc05a6234` (eaffffe5); only the byte at
0xc05a629b changes, 1a -> ea. The placeholder is never dispatched, and ID 255
is skipped like any other unknown element.

In emulation, the stock and crash-1-only kernels fault at pc 0 with this
request, and the patched kernels accept it (status 0). Requests with every
other element ID behave exactly as before.

With this fix (image 5g_v3), wireless Android Auto in Open Headunit Native mode
worked with a Pixel phone, showing Google Maps.

## Optional: enabling 5 GHz

The MT6625L is dual-band. Hammerhead's FCC filing for 2ADMX-HK1 includes an
attestation that the MT6625L supports 5 GHz Wi-Fi but that it "had been
shielded by software for marketing purpose".

In `wlanLoadManufactureData`:

    c053987c  e3a02000  mov r2, #0      ; fgEnable5GBand = 0
    c0539880  e7c42003  strb r2, [r4, r3]

Changing it to `mov r2, #1` (e3a02001) sets `fgEnable5GBand = 1`. Only the byte
at decompressed offset 0x53187c changes, 00 -> 01.

Caveats: the device was not certified for 5 GHz operation, and the radio
calibration comes from generic NVRAM defaults rather than per-unit 5 GHz
calibration.

## v4: keeping the group owner off DFS channels

On 5g_v3 the Karoo hosted the Wi-Fi Direct group on 5500 MHz (channel 100).
It picked that channel because it was connected to a Wi-Fi network on channel
100 at the time; a group owner follows the station channel. Channel 100 is a
DFS (radar detection) channel. A device that starts a network on a DFS channel
is required to check for radar first, and this driver has no radar detection.

v4 marks every entry of the P2P/AP wiphy's 5 GHz channel table except channels
36, 40, 44 and 48 with flags 0x0a (IEEE80211_CHAN_NO_IR | IEEE80211_CHAN_RADAR).
That includes the non-DFS channels outside 36-48 (for example 149-165) and the
odd channels 34, 38, 42 and 46. RADAR is set even on non-DFS channels because
cfg80211 clears a bare NO_IR flag when it sees a beacon on that channel
(beacon hints), while RADAR stays a permanent refusal in
`cfg80211_reg_can_beacon` because the driver never reports CAC completion.
The station channel table and 2.4 GHz are not changed, so normal Wi-Fi can
still use any channel.

Emulation of the kernel's own `cfg80211_reg_can_beacon` and
`handle_reg_beacon` shows a GO/AP is allowed only on 36, 40, 44 and 48, both at
boot and after beacon hints, and that HT40 on 48+52 is refused.

Caveat: if the station interface is connected on a DFS channel, an autonomous
group owner that would follow that channel can no longer start there, so
starting the group fails in that situation.

Status: 5g_v4 booted on device, and hit that caveat when the station
interface rejoined a home router on DFS channel 100 after Open Headunit
re-enabled Wi-Fi.

## v5: dynamic STA-channel follower

In Android's `wpa_supplicant` on the Karoo, `p2p0`'s usable channel list is
read from `mtk_5ghz_a_channels` via `NL80211_CMD_GET_WIPHY` and refreshed
on `NL80211_CMD_REG_CHANGE` (`wpas_p2p_update_channel_list`). When `wlan0`
is associated on a DFS channel, the external AP is the DFS master.

v5 keeps v4's static `0x0a` (`NO_IR | RADAR`) flags on all 35 non-36..48
entries of `mtk_5ghz_a_channels` at boot, and adds a 54-instruction helper
in `bowCmdGetMacStatus` (`0xc0550910`, 640 bytes, unused Bluetooth 3.0+HS
AMP, inside the existing stage-1 deflate window `0x52fced..0x5ae160`),
leaving `mov r0, #0; bx lr` at `0xc0550910`:

- `0xc0550918` (`helper_sta_connect`, hooked from `0xc0578894` after
  `cfg80211_connect_result` with status 0, and `0xc0578ae0` after
  `cfg80211_roamed_bss`): loads `prAdapter = [r4, #0x4a8]`, calls
  `wlanGetChannelNumberByNetwork(prAdapter, 0)` (`0xc053bab8`) if non-NULL,
  updates `mtk_5ghz_a_channels`, and branches to `0xc057857c`.
- `0xc0550930` (`helper_sta_disconnect`, hooked from `0xc0578a48` after
  `cfg80211_disconnected`): resets `sta_ch = 0`, restores `0x0a` on all
  non-36..48 entries, and branches to `0xc05785fc`.
- `0xc0550940` (`update_p2p_5g_channels`): loops over all 39 entries of
  `mtk_5ghz_a_channels`, clearing `0x0a` only for `hw_value == sta_ch` or
  `{36, 40, 44, 48}` and setting `0x0a` otherwise (preserving `DISABLED`
  bit 0). Only when at least one entry changed, builds a zeroed 32-byte
  `struct regulatory_request` on an 8-byte-aligned stack (`wiphy_idx = -1`,
  `initiator = 2` (`NL80211_REGDOM_SET_BY_DRIVER`), `alpha2 = "00"`) and
  calls `nl80211_send_reg_change_event` (`0xc0961460`).

Emulation verifies the zImage decompressor stub, boot/beacon-hint channel
restrictions, and dynamic transitions across connect (ch 100), roam
(ch 104, then 2.4 GHz ch 6), disconnect, duplicate events, and NULL
`prAdapter`.

Status: 5g_v5 was flashed and read back on 30 Dec 2026 at 10:06 (UTC+0).
On-device verification confirmed: wireless Android Auto works with the configuration in [Open Headunit setup](open-headunit-setup.md).
