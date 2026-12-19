# Finding: StoreOS is a system-privileged server-controlled installer/updater

## Severity

Critical as a silent application delivery and removal channel.

## Status

Verified by static reverse engineering and local provenance evidence.

## Artifacts

- Factory package: `com.hy.storeos`, versionCode 118 / `2606150950`
- Factory SHA-256: `682390e4c03ad9f93b91c623a94825742e2688daa52e6540771572e9bbd006a0`
- Silent update: versionCode 135 / `2609042030`
- Update SHA-256: `3f0d4dfea5905b109a537d0368d8ba8da7b492c8c814f4bd78f16be3dd389876`

## Network endpoints

Verified endpoints include:

- `https://appstore.hanychx.com/device/sign/app/list`
- `https://appstore.hanychx.com/device/sign/app/update/check`
- `https://appstore.hanychx.com/device/app/install/report`
- `https://appstore.hanychx.com/device/channel/check`
- `http://faq.hanychx.com/static/privacy_policy/...`
- `https://ota.hanychx.com/api/ota/check`

## Device identity and catalog control

The updater uses device and region properties including:

- Wi-Fi MAC-derived device identifier;
- serial number in some export/reporting paths;
- model/channel properties;
- language/locale;
- country/region values;
- package names and versions.

Catalog entries can include region inclusion/exclusion logic, making payload delivery potentially selective by geography, product channel, or firmware version.

## Server-controlled behavior

Server-returned application objects include fields equivalent to:

- `isSilentInstall`
- `isSilentUninstall`
- `isForce`
- `isBootStartup`
- `isShow`
- `installType`
- `appType`
- `launchType`
- `launchParam`
- `reverseLen`
- `md5`

These fields permit the backend to decide whether an application is visible, forced, silently installed, silently removed, launched at boot, opened after installation, or handled as a special archive type.

## Installation mechanisms

Verified paths include:

1. `pm install -r <file>` / downgrade variants;
2. Android `PackageInstaller` sessions;
3. xapk-like archives streamed as multiple APK entries into a single install session;
4. reinstall-on-removal logic through package-removed monitoring.

A broadcast named `com.xapk.install` is used in the xapk completion path.

## Silent removal

The code can invoke hidden package-manager delete APIs by reflection. The package holds or inherits powerful package-management permissions due to system/signature context.

## Obfuscation, not strong protection

Files with a nonzero `reverseLen` are transformed before installation by reversing a byte range. This is reversible obfuscation. It is not meaningful cryptographic protection.

Download integrity validation relies on server-supplied MD5/sign values. No strong offline signer verification of the APK being installed was found in this flow.

## Request signing and cryptographic weakness

The update API uses a custom SHA-1 request-signing scheme based on body, channel ID, channel key, and timestamp. A default channel key is embedded in the binary. This repository publishes only its SHA-256 fingerprint, not the usable secret.

The AES implementation uses CBC mode with key and IV derived from the same MD5 substring, making key and IV identical in the reviewed implementation. This is weak cryptographic design.

Important consequence: possession of the APK and default channel key can be enough to understand or reproduce signing logic. The security boundary therefore depends heavily on server integrity and per-device provisioning, not on strong client-side design.

## Command construction notes

The install command concatenates a downloaded path into a `Runtime.exec` string. This is not a full shell-injection primitive because `Runtime.exec(String)` does not invoke `sh -c` in the same way as a shell command. However, insufficient filename validation creates argument/path confusion risk in addition to the primary issue: a privileged installer is executing server-controlled package content.

## Persistence and triggers

Verified triggers include:

- boot receiver;
- network-change callback;
- foreground services;
- periodic channel/update loops;
- package-added/removed/replaced monitoring;
- persistent SQLite/download cache state.

## Residential-proxy assessment

No VPN service, SOCKS proxy, traffic-relay SDK, or residential-proxy implementation was found inside `com.hy.storeos`. It is better described as a privileged delivery/update/dropper channel. Such a channel could deliver a proxy payload, but no proxy payload was proven in this artifact.

## Firmware integration evidence

The audited device showed:

- a silent `/data/app` update layer with no installer attribution;
- repeated attempts by the system to start `CheckUpdateService` after removal;
- OEM background-whitelist entries for StoreOS/update components;
- StoreOS/screensaver protected-package relationships.

This strongly indicates firmware/vendor-level integration rather than ordinary user-installed malware.

## Defensive actions

- Do not restore or re-enable `com.hy.storeos`.
- Block/monitor `appstore.hanychx.com` and `ota.hanychx.com` at DNS/firewall level.
- Audit any package installed around the same update timestamps.
- Treat server-controlled packages installed through this channel as untrusted.
