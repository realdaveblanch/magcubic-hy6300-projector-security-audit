# Finding: FactoryMenu is a powerful engineering interface

## Severity

High if misused or exposed, but it is not classified as malware.

## Artifact

- Package: `com.softwinner.tv.factorymenu`
- Path: `/system/priv-app/AwTvFactoryMenu/AwTvFactoryMenu.apk`
- SHA-256: `e429c75691cd506f5098025757548c8b35fd44f81b8dd757bb37553277d7211c`

## Assessment

This is a legitimate factory/engineering menu rather than a hidden network implant. No network service or update channel was identified in the reviewed code. However, it exposes operations that can destroy user data, corrupt device identity, or make the panel/display unusable if invoked incorrectly.

## Dangerous capabilities

Verified capabilities include operations related to:

- factory reset with external-storage wipe flags;
- randomizing or writing Ethernet/Wi-Fi/Bluetooth MAC addresses;
- writing or clearing serial numbers;
- writing or clearing HDCP 1.4/2.2 keys;
- writing or clearing Widevine provisioning data;
- importing panel configuration;
- importing boot logo and picture-quality databases;
- changing LVDS/panel mapping, timing, color depth, current, and spread-spectrum parameters.

Potential impact:

- user data loss;
- permanent loss or corruption of device identity;
- broken HDMI content protection or DRM playback;
- black screen or incorrect panel timing;
- boot-logo corruption;
- difficult recovery if backups are unavailable.

## Useful recovery/diagnostic capabilities

The menu can also be useful if handled carefully:

- enable or inspect ADB/UART/log-related behavior;
- export panel configuration;
- export picture-quality configuration;
- export channel database files;
- export the boot logo;
- inspect hardware/software version data;
- inspect backlight, audio routing, and signal information.

Before making changes, export and preserve:

- `panel_config.ini`
- PQ configuration files
- channel database/configuration files
- `bootlogo.bmp`
- serial/MAC/DRM provisioning data where possible

## Questions answered by the audit

### Does it expose overclocking?

No CPU overclocking control was found. Spread-spectrum or DDR-related controls are clock-signal/EMC configuration, not user overclocking.

### Does it expose display resolution controls?

No general user-facing output-resolution or HDMI/EDID override control was verified. Panel controls are low-level electrical/interface configuration and should not be confused with safe resolution switching.

### Is it safe to debloat?

For a normal retail user, yes, it is usually safe and prudent to disable the factory menu. It is not needed for daily operation. It can be re-enabled if engineering recovery is required.

Disable:

```powershell
adb shell pm disable-user --user 0 com.softwinner.tv.factorymenu
```

Rollback:

```powershell
adb shell pm enable com.softwinner.tv.factorymenu
```

## Operational warning

Do not experiment with MAC/serial/DRM/panel write or import functions without verified backups. Some damage may not be reversible through ordinary factory reset.
