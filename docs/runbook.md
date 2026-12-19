# Operational runbook: containment, debloat, verification, and recovery

This runbook documents actions performed on the audited HY6300-class projector and safe recovery paths. It is written so another engineer or agent can understand what changed without accidentally restoring malicious components.

> **Warning:** package names and behavior vary across firmware builds. Verify package state before changing anything. Do not copy commands blindly onto a different model.

## 1. Safety model

### Never restore these components

Do not reinstall, re-enable, or provide rollback instructions for:

- `com.hy.storeos`
- the malicious updated `com.htc.screensaver`
- fake `com.android.vending` / Tubesky
- downloaded Zeasn dynamic plugin payloads

If one of these is still present as a factory system package, prefer user-level removal/disablement and network blocking rather than execution.

### Do not casually remove hardware-critical packages

Avoid disabling these unless you have a specific recovery plan:

- `com.htc.closedialog` — contains fan/focus/remote/hardware support despite dangerous subcomponents
- `com.htc.htcbluetoothremotecontrol` — physical Bluetooth remote support
- `com.hysd.vafocus` — autofocus/keystone support
- `com.softwinner.vis` — video input service
- `com.softwinner.awsource` / `com.softwinner.awlivetv` — HDMI/AV input behavior
- core Android settings, Bluetooth, WebView, media, and system UI components

## 2. Containment state achieved on the audited device

### Malicious/high-risk packages removed for user 0 or disabled

- `com.hy.storeos` — removed for user 0; update layer removed; do not restore
- `com.htc.screensaver` — removed for user 0; update layer removed; do not restore malicious version
- `com.android.vending` fake/Tubesky — disabled; do not restore
- `com.hy.hyotaupdate` — disabled-user
- `com.softwinner.update` — disabled-user
- `com.htc.hyk_test` — disabled-user
- `com.htc.hyk_pcba` — disabled-user
- `com.htc.btremote.receiver` / LuminaGo — disabled-user
- `com.android.nfx` — disabled-user
- `com.android.ytb` — disabled-user
- `com.mphotool.usbcastserver` — disabled-user
- `com.toofifi.lineserver` — disabled-user
- `com.htc.magcubicos` — disabled-user after installing Projectivy

Some additional packages may have been disabled during earlier cleanup phases. Always inspect current state before assuming this exact list applies.

## 3. Verification commands

### Confirm package enabled/disabled state

```powershell
adb shell pm list packages -d
adb shell pm dump com.hy.hyotaupdate | findstr /i "enabled state"
adb shell pm dump com.htc.btremote.receiver | findstr /i "enabled state"
```

On Windows PowerShell, `findstr` is used locally because `grep` may not exist. Inside `adb shell` you can often use `grep` directly.

### Confirm malicious packages are not installed for user 0

```powershell
adb shell pm list packages --user 0 | findstr /i "storeos screensaver vending"
```

Expected outcome: the malicious package names should not appear as active installed packages. A factory system remnant may still exist in the partition even when removed for user 0.

### Confirm LuminaGo local API is closed

```powershell
adb shell netstat -an | findstr 8899
```

Expected outcome: no listening entry for `0.0.0.0:8899` or device-IP `:8899`.

### Confirm accessibility services remain off/unused

```powershell
adb shell settings get secure accessibility_enabled
adb shell settings get secure enabled_accessibility_services
```

On the audited device the expected hardened state was `accessibility_enabled=0` and an empty enabled-service list. If you intentionally use accessibility software, interpret accordingly.

### Confirm launcher

```powershell
adb shell cmd shortcut get-default-launcher
```

On the audited device Projectivy was configured as the home launcher while stock MagcubicOS was later disabled.

## 4. Legitimate component rollback commands

These commands are only for legitimate/non-malware functionality. Do not use them for StoreOS, the malicious screensaver, or fake store.

### OTA updaters

```powershell
adb shell pm enable com.hy.hyotaupdate
adb shell pm enable com.softwinner.update
```

Only re-enable if you intentionally accept the OTA risk and want stock firmware updates.

### Factory QA apps

```powershell
adb shell pm enable com.htc.hyk_test
adb shell pm enable com.htc.hyk_pcba
```

Normally there is no reason to re-enable these on a retail device.

### LuminaGo phone/web/cloud control

```powershell
adb shell pm enable com.htc.btremote.receiver
```

Understand that this reopens the unauthenticated LAN API and cloud relay behavior.

### Netflix/YouTube accessibility helpers

```powershell
adb shell pm enable com.android.nfx
adb shell pm enable com.android.ytb
```

These were not enabled as accessibility services on the audited device. There is usually no reason to restore them.

### USB/cable casting

```powershell
adb shell pm enable com.mphotool.usbcastserver
adb shell pm enable com.toofifi.lineserver
```

Use only if wired casting is required. Wireless casting does not depend on these two components in the audited configuration.

### Stock launcher

```powershell
adb shell pm enable com.htc.magcubicos
```

Useful as a recovery step if a third-party launcher fails.

## 5. Launcher replacement notes

Projectivy was installed and configured as the home launcher. Because the stock launcher is direct-boot/system software, stock components may still appear briefly before the replacement launcher is brought forward unless the stock launcher is disabled.

A small boot helper can re-enable wireless ADB and invoke Home after boot. This is a workaround, not a full fix. On a no-root device, perfect boot behavior is limited by system-app startup ordering.

## 6. FactoryMenu guidance

FactoryMenu can be useful for recovery but dangerous if misused.

Disable for normal retail use:

```powershell
adb shell pm disable-user --user 0 com.softwinner.tv.factorymenu
```

Rollback:

```powershell
adb shell pm enable com.softwinner.tv.factorymenu
```

Do not use panel/MAC/serial/DRM write functions without verified backups.

## 7. Network-level recommendations

Use an IoT VLAN/guest network if possible. Consider DNS blocking/alerting for:

- `*.hanychx.com`
- `*.zeasn.tv`
- `zpubcld.com`
- `*.luminago.app`
- `bigbigcloud.cn`
- `fb-api.aodintech.com`

Caution: blocking casting/vendor domains can break legitimate casting or update behavior. Test before applying permanent rules.

## 8. Voice-control and power-off notes

### Google Home / voice control

The stock firmware's documented cloud voice-control path appears tied to LuminaGo. Because LuminaGo exposes unauthenticated local control and a persistent cloud relay, re-enabling it purely for voice control is not recommended.

A safer future design would use a local automation hub such as Home Assistant, but only if the local projector control interface can be constrained. Simply exposing port 8899 again is not a good solution.

### Real power-off behavior

Third-party documentation for this projector family suggests the power button performs a more complete power-down rather than a network-connected standby. If truly powered off, the device cannot relay traffic because the SoC and Wi-Fi are down. Small power draw may remain for the power supply/IR/LED circuitry.

To verify on a specific unit:

1. power off using the normal button;
2. confirm it no longer answers ping/ADB/network ports;
3. measure outlet power with a smart plug or power meter;
4. optionally observe whether Wi-Fi association disappears from the router.

If the device still responds to network traffic after “power off,” treat it as networked standby rather than real power-off.

## 9. If something breaks

1. Do not factory reset immediately.
2. Confirm whether the problem is launcher, input, remote, focus, Wi-Fi, or casting.
3. Re-enable only the smallest legitimate component needed.
4. Record exact commands and package states before further changes.
5. Never use malware restoration as a troubleshooting shortcut.

## 10. Evidence preservation before changes

If auditing a new device, capture before cleanup:

```powershell
adb shell pm list packages -f -u > packages.txt
adb shell dumpsys package com.hy.storeos > package-storeos.txt
adb shell dumpsys package com.htc.screensaver > package-screensaver.txt
adb shell settings list secure > settings-secure.txt
adb shell netstat -an > netstat.txt
adb shell ps -A > processes.txt
adb shell logcat -d > logcat.txt
```

Then extract APKs for offline analysis. Do not execute unknown samples.
