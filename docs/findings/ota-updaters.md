# Finding: OTA updater attack surface

## Severity

High as update attack surface. Not classified as malware by itself.

## Components

- `com.hy.hyotaupdate`
- `com.softwinner.update`

## HY OTA updater

### Artifact

- Package: `com.hy.hyotaupdate`
- SHA-256: `47761664c6f18533f2172a7d70aa88602ce7897035ee672ded97261e3b14bbb1`
- Privileged system application

### Verified endpoints

- `https://ota.hanychx.com/api/ota/check`
- `https://ota.hanychx.com/api/ota/upgradeResult`

### Verified behavior

The updater sends device metadata including serial number, MAC address, model/channel properties, version information, and language. It downloads a server-supplied file URL to shared external storage and compares a server-supplied MD5/CRC-like validation value.

Important weakness: the server controls both the file and the expected hash in this flow. MD5 does not establish publisher authenticity.

### Local attack surface

Several components are exported or insufficiently protected, including a download service that can receive URL/package metadata through intent extras. A local malicious app can potentially cause arbitrary downloads or overwrite update staging paths. Final installation still appears to involve user interaction and/or the platform updater flow, but the staging path is unsafe.

### Custom boot/update triggers

The receiver responds to normal boot events and a custom vendor broadcast. This supports persistence and vendor integration.

## Allwinner updater

### Artifact

- Package: `com.softwinner.update`
- SHA-256: `2dfcc0c7caa3f8f5f952868829bdff643312bc88224f0164da675b6a2ec0e6fc`

### Verified backends

The package contains DeviceHive-style client logic using:

- `http://api.bigbigcloud.cn/dh/v2/rest`
- `ws://ws.bigbigcloud.cn/dh/v2/websocket`

These are cleartext HTTP/WebSocket endpoints.

### Capabilities and permissions

The app is privileged and declares/obtains capabilities involving:

- reboot/recovery;
- cache filesystem access;
- external storage management;
- download-manager control;
- overlays/system windows.

It includes local update package selection, A/B update logic, websocket command handling, dialogs, and package verification task names. Exported activities increase local attack surface.

### Remaining uncertainty

The final robustness of payload signature verification was not fully resolved because some verification classes were not decompiled in the first pass. Therefore this audit does not claim that arbitrary unsigned firmware can necessarily be installed. The cleartext command/control channel and exported components are independently problematic.

## Combined assessment

Even if final firmware payload verification exists, the update architecture exposes multiple weak points:

1. server-controlled metadata;
2. weak hash checks at application level;
3. exported download/update components;
4. cleartext DeviceHive endpoints;
5. weak hardcoded request-signing secrets;
6. shared system/signature privilege.

## Defensive actions

On the audited device both update packages were disabled. This is reasonable for a user who does not trust or need OTA updates, but it means legitimate firmware updates will not arrive.

Rollback is possible if the owner intentionally wants stock OTA behavior:

```powershell
adb shell pm enable com.hy.hyotaupdate
adb shell pm enable com.softwinner.update
```

Before re-enabling, isolate the device and monitor network traffic. Do not use these rollback instructions for StoreOS, the malicious screensaver, or the fake store.
