# Open Headunit setup on Karoo 1

Tested with Open Headunit 4.2.3 (`com.andrerinas.headunitrevived`) on a
Hammerhead Karoo 1 (480x640 panel, Android density 240 dpi) running
`5g_v5`, with a Pixel phone. Wireless Android Auto connects, text and icons
are larger, and media and navigation audio stay on the phone.

## Settings

Pair the phone with the Karoo over Bluetooth (the Karoo appears as
`ANDROID BT`). In Open Headunit, open Settings and switch to the Advanced tab.

| Section | Setting | Value |
|---|---|---|
| Wireless Connection | Wireless Mode | Native |
| Wireless Connection | Transport | Wi-Fi Direct |
| Wireless Connection | Band | Auto |
| Graphics | Resolution | 720p |
| Graphics | Screen orientation | Portrait (90°) |
| Graphics | Pixel density (DPI) | 300, with the portrait override ("Use anyway") |
| Audio | Audio Sink | Off |
| Automation | Keep calls on the phone | Off |

Save changes and confirm the values on the main Settings page. Then restart
Open Headunit; the phone should reconnect automatically.

```sh
adb shell am force-stop com.andrerinas.headunitrevived
adb shell am start -n com.andrerinas.headunitrevived/com.andrerinas.openheadunit.main.MainActivity
adb logcat -v time -b all -s OPENHU:V
```

Filter by the `OPENHU` tag because other tags can fill the log. The physical
size of Android Auto elements grows as the DPI **increases**; it is not the
case that a lower DPI makes them bigger.

## Starting automatically at boot

Enable Settings > Automation > Auto-start settings > **Start on boot**, leave
**Wait in the background** Off, and save. After a reboot, Open Headunit opens
automatically and Android Auto reconnects to the paired phone. Hammerhead
remains the default home app. To return to the Hammerhead UI without ending
the session, press Back and choose **Move to Background**; reopen Open Headunit
from the Hammerhead app menu to return to Android Auto.

## Why 720p and 300 DPI

In portrait mode, Open Headunit sends 720x1280 video to the phone even when
the resolution setting is 480p. However, with 480p selected, the DPI screen
calculates its values and limits using a 480x800 canvas, not the actual
720x1280 video. Setting 480p to 188 DPI therefore did not make anything
bigger: 188 DPI on the 720x1280 video is effectively smaller than Auto.

- Auto is approximately 210 DPI on the actual 720x1280 video.
- With 480p selected, the DPI screen caps the manual value at 188.
- With 720p selected, the DPI screen uses the correct canvas and allows up to
  about 301 DPI with the override enabled.
- 300 DPI makes text and icons roughly 1.43 times their size at Auto
  (300 / 210).

To set it, select 720p first, then open Pixel density (DPI), use Advanced to
enter 300, accept "Use anyway", and save.

Open Headunit may warn that 720p is higher than the panel and is limited to
480p. Logs for this configuration still show `720x1280` video being sent.
It also warns that, in portrait mode above 210 DPI, Google Maps does not
accept touch input and the media card under the map disappears. Lower the DPI
to 210 or less if Maps touch is more important than larger text.

Verify in the log:

```text
[ServiceDiscovery] NegotiatedResolution is: 720x1280
[ServiceDiscovery] Density is: 300 (dp canvas 512x682, requested 300, ...)
```

## Audio

Audio Sink Off stops Open Headunit from announcing the media and navigation
speech channels, so that audio stays on the phone or its headphones. Open
Headunit still announces a small system-sounds channel to keep the connection
alive. Log:

```text
Audio sink is off in Settings. Skipping the media and speech audio channels - the phone will not send audio and this is not a fault
```

Keep calls on the phone is left Off in the tested configuration. Open Headunit
uses the Bluetooth hands-free (HFP) link to wake the phone for wireless
Android Auto, so do not unpair the devices. If the phone still routes audio to
the Karoo over Bluetooth itself, check the phone's Bluetooth settings for
`ANDROID BT`.

## Troubleshooting

### The phone drops Bluetooth about 2 seconds after connecting

If the Pixel accepts the HFP connection and drops the whole Bluetooth link
about two seconds later, and Android Auto never starts, the Bluetooth pairing
may be stale. Open Headunit may report that the phone is refusing another
Bluetooth audio device. Forget the pairing on both devices, pair them again,
and restart Open Headunit. Re-pairing fixed this in testing without changing
any Open Headunit settings.

Open Headunit can also log `NO_SUPPORTED_WIFI_CHANNELS(-8)` for 2412 MHz, its
fallback channel when it cannot determine the Wi-Fi Direct group's frequency.
It may reject one TCP connection and fall back to the Bluetooth handshake;
that alone does not mean the session will fail.

### "This unit could not create the WiFi Direct network for your phone"

If this happens while the Karoo is connected to a router on a 5 GHz DFS
channel, use `5g_v5`. See [v4](../README.md#v4-keep-the-group-owner-off-dfs-channels)
and [v5](../README.md#v5-allow-the-group-owner-to-follow-an-associated-sta-onto-a-dfs-channel).
