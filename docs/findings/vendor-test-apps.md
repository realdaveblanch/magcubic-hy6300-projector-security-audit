# Finding: factory QA/test applications expose powerful system capabilities

## Severity

High attack surface on retail devices; not necessarily malware.

## Packages

- `com.htc.hyk_test`
- `com.htc.hyk_pcba`

## Role

These applications appear to be factory/production-line QA tools. They test hardware functions such as video input, audio, Bluetooth, keys, camera or sensors depending on firmware configuration. Their existence on a manufacturing image is understandable; shipping them enabled on retail devices is not.

## Risky capabilities

Across the two packages the audit observed permission or code surfaces involving combinations of:

- input event injection;
- reboot/power control;
- package management;
- secure/system settings;
- camera/audio access;
- boot receivers;
- exported test services/receivers;
- automated key-string processing;
- application launching and shutdown/test triggers.

`hyk_pcba` in particular exposes services/receivers that can process key strings, launch applications, and trigger shutdown/test behavior. These capabilities are useful in a factory but inappropriate as always-available retail attack surface.

## Mitigation verified on audited device

Both packages were disabled without observed loss of normal user functionality:

```powershell
adb shell pm disable-user --user 0 com.htc.hyk_test
adb shell pm disable-user --user 0 com.htc.hyk_pcba
```

Rollback if a factory test workflow is genuinely required:

```powershell
adb shell pm enable com.htc.hyk_test
adb shell pm enable com.htc.hyk_pcba
```

## Additional vendor utility triage

The audit also reviewed or triaged:

- `com.htc.clearmemory` — memory cleaner utility; low value and unnecessary on Android TV;
- `com.htc.samescreen` — vendor mirroring/casting utility; intrusive but functional;
- `com.htc.htcbluetoothremotecontrol` — required for physical remote behavior, do not remove;
- `com.hysd.vafocus` — autofocus/keystone hardware service, do not remove;
- `com.softwinner.vis` — video input service, do not remove;
- `com.softwinner.awsource` / `com.softwinner.awlivetv` — HDMI/AV source functionality, generally required;
- `com.hisilicon.explorer` — file manager/Samba utility, optional but network-facing;
- `com.softwinner.miracastReceiver` — Miracast receiver support.

## Casting stack caution

`com.android.toofifi` and related `com.mphotool` components are functionally intrusive because screen casting requires screen/audio capture, input injection, network listeners, and codec/device discovery. This does not automatically make them malicious. If the owner uses wireless casting, removing them will break features.

A safer long-term design would isolate casting functionality, expose only needed ports, and make permissions visible to the user. Stock firmware does not provide that granularity.

## USB casting components

The audit disabled USB/cable casting components while preserving normal wireless casting:

- `com.mphotool.usbcastserver`
- `com.toofifi.lineserver`

`lineserver` is especially privileged and includes secure-settings/background-process control capabilities. If USB casting is not used, disabling these components reduces attack surface.

Rollback if USB casting is needed:

```powershell
adb shell pm enable com.mphotool.usbcastserver
adb shell pm enable com.toofifi.lineserver
```
