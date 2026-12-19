# Security research paper: supply-chain-style silent update and remote-control capabilities in a Magcubic/Allwinner Android projector

**Device family:** Magcubic HY300/HY6300-class Android projectors  
**Platform:** Allwinner H713/H726-class Android TV firmware  
**Maintainer:** realdaveblanch  
**Status:** initial public research draft  
**Analysis type:** offline static reverse engineering + local forensic review

## Abstract

This paper documents a security audit of a retail Magcubic/Allwinner Android projector. The audited firmware contained multiple tightly integrated update, advertising, analytics, remote-control, factory-test, and accessibility-related components. Two apparently benign system applications — a store/updater and a screensaver — were silently replaced by more capable versions without visible installer attribution. The updated screensaver embedded a Zeasn/WhaleTV dynamic plugin framework and ran with system UID privileges. The store/updater communicated with `hanychx.com` infrastructure and supported server-controlled silent installation, silent removal, forced installation, launch behavior, region filtering, and install reporting.

The audit also verified that the stock LuminaGo receiver exposed an unauthenticated HTTP control API on the LAN while maintaining a persistent outbound WebSocket relay. Separately, factory-test and OTA applications exposed powerful system capabilities. The combined result is a firmware image with enough infrastructure to deliver, update, and operate additional payloads with little or no user interaction.

This report intentionally avoids overclaiming. It verifies capability, silent-update provenance, firmware integration, and execution of some components. It does **not** prove that the audited device was already monetized as a residential proxy, and it does not equate every finding with public BADBOX 2.0 reporting without further evidence.

## Keywords

Magcubic HY300 Pro malware, HY6300 projector security, Allwinner H726 firmware, Android TV projector botnet, BADBOX-style supply chain, Zeasn WhaleTV SDK, Hanychx updater, LuminaGo remote control, malicious Android screensaver, silent installer, accessibility abuse.

## 1. Scope

The primary evidence set consists of APKs extracted from one retail projector, local package-manager state, selected logcat excerpts, network snapshots, and offline static decompilation. The analysis was performed without executing malicious code.

The audit focused on:

- `com.hy.storeos`
- `com.htc.screensaver`
- embedded `com.zeasn.dynamic.plugin`
- fake `com.android.vending` / Tubesky
- `com.htc.btremote.receiver` / LuminaGo
- `com.hy.hyotaupdate`
- `com.softwinner.update`
- `com.htc.closedialog`
- `com.softwinner.tv.factorymenu`
- factory QA/test applications and casting components

## 2. Methodology

The workflow was:

1. Preserve extracted APKs and compute SHA-256 hashes.
2. Compare factory system versions with silently updated `/data/app` versions.
3. Parse manifests for shared UID, permissions, exported components, boot receivers, services, accessibility services, and installer capabilities.
4. Decompile targeted classes offline.
5. Review package timestamps, installer provenance, process state, boot logs, network listeners, and network counters.
6. Separate verified facts from inference and third-party claims.

No malicious sample was executed. No server-controlled payload was downloaded for analysis.

## 3. High-level attack chain

The strongest verified chain is:

```text
factory system image
    └── contains store/updater + screensaver + vendor OTA components
        └── silent /data/app update layers installed without installer attribution
            ├── StoreOS contacts Hanychx backend
            │   └── server can select apps and flags for silent install/uninstall/launch
            └── screensaver initializes Zeasn plugin framework
                ├── embedded plugin is loaded dynamically
                ├── newer plugin can be server-selected and MD5-validated only
                ├── host holds system/signature permissions
                └── host includes silent install/uninstall and accessibility enablement code
```

The key issue is not any single permission. It is the composition of system UID, signature permissions, silent update provenance, dynamic code loading, weak validation, device fingerprinting, advertising monetization, and persistent vendor integration.

## 4. Artifact provenance

### 4.1 Store/updater silent update

Factory artifact:

- package: `com.hy.storeos`
- versionCode 118 / version string `2606150950`
- location: `/product/app/HY_StoreOs_QZ`
- SHA-256: `682390e4c03ad9f93b91c623a94825742e2688daa52e6540771572e9bbd006a0`

Updated artifact:

- package: `com.hy.storeos`
- versionCode 135 / version string `2609042030`
- SHA-256: `3f0d4dfea5905b109a537d0368d8ba8da7b492c8c814f4bd78f16be3dd389876`
- install timestamp on audited device: 2026-10-23 17:16:42–43
- `installerPackageName=null`, `initiatingPackageName=null`, `packageSource=1`

### 4.2 Screensaver silent update

Factory artifact:

- package: `com.htc.screensaver`
- versionCode 1 / version string `2601091841`
- location: `/product/app/ScreenSaveQZ`
- SHA-256: `391656a7dbff8cf54d4887acd0fa21557402d63fbe52b4982a8f46388b30907b`

Updated artifact:

- package: `com.htc.screensaver`
- version 2.0.1 / versionCode 2000100
- SHA-256: `ba40cc508e7a092015b47b58f4c2f93891f01ac8e7f7ac6b65f7ac52679a88ab`
- install timestamp on audited device: 2026-12-14 19:02:55–57
- `installerPackageName=null`, `initiatingPackageName=null`, `packageSource=1`

### 4.3 Signing observations

Both factory and updated suspect artifacts were associated with a generic Android/test-key-like certificate:

`c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8`

The use of a generic or widely shared signing key weakens the trust boundary. It is consistent with poor OEM key hygiene and makes same-signature assumptions less meaningful.

## 5. Finding: StoreOS is a system-privileged server-controlled installer/updater

`com.hy.storeos` communicates with:

- `https://appstore.hanychx.com/device/sign/app/list`
- `https://appstore.hanychx.com/device/sign/app/update/check`
- `https://appstore.hanychx.com/device/app/install/report`

Verified capabilities include:

- server-controlled application catalog;
- per-package update checks;
- install reporting;
- `isSilentInstall`;
- `isSilentUninstall`;
- `isForce`;
- `isBootStartup`;
- server-controlled launch type/parameters;
- region/country filtering;
- xapk split installation;
- reversible `.bpp` file obfuscation;
- silent removal through hidden package-manager APIs;
- installation through `pm install` or `PackageInstaller` sessions.

The device identifier is derived from the Wi-Fi MAC address. Requests are signed with a scheme involving channel ID, channel key, timestamp, and body. A weak default channel key exists in the binary. This repository does not republish the usable secret; see `evidence/iocs.csv` for its SHA-256 fingerprint.

### Install-path assessment

The normal install path constructs a command resembling:

```text
pm install -r <downloaded-file>
```

The exact command construction is not a classic shell metacharacter injection because `Runtime.exec(String)` does not invoke a shell interpreter in the same way as `sh -c`. However, server-controlled filenames are not robustly validated, creating argument-injection/path-handling risk in addition to the primary problem: arbitrary server-selected APK content is installed through a highly privileged system context.

### Proxy/VPN assessment for StoreOS

No residential proxy, VPN tunnel, SOCKS server, or `VpnService` implementation was found in StoreOS. The verified role is better described as a privileged updater/dropper/monetization channel. It could deliver such a payload, but the payload itself was not present in this package.

## 6. Finding: the updated screensaver is a Zeasn dynamic-code and advertising framework running as system

The updated `com.htc.screensaver` declares system-level capabilities including:

- shared user ID `android.uid.system`
- `INSTALL_PACKAGES`
- `DELETE_PACKAGES`
- `REQUEST_INSTALL_PACKAGES`
- `REQUEST_DELETE_PACKAGES`
- `WRITE_SECURE_SETTINGS`
- `SYSTEM_ALERT_WINDOW`
- `READ_PHONE_STATE`

Its application class initializes the Zeasn plugin framework before ordinary application logic. The bundled asset `WhaleTV_AD_SDK_8000712.zip` is actually an APK-like dynamic plugin:

- package: `com.zeasn.dynamic.plugin`
- version: 8.0.7.12 / versionCode 8000712
- SHA-256: `f0942006cf1b752c860fb8092d6c71be3e0bf93e2873674e04936d58358e63ec`

### Dynamic loading chain

The plugin loader:

1. chooses `pluginA-download.zip`, `pluginA-new.zip`, or `pluginA-default.zip` from cache;
2. requires package name `com.zeasn.dynamic.plugin`;
3. checks an MD5 value;
4. injects the plugin dex/classes into the host process;
5. reflectively invokes plugin entry points.

The important trust-boundary problem is that server-selected plugin updates appear to be validated using server-supplied MD5 rather than a strong offline package signature. If the SaaS response is malicious or compromised, the host can load replacement code into a system-UID process.

### Embedded plugin assessment

The embedded plugin in this sample is primarily an advertising/analytics SDK. It does not contain a complete `SiManager` implementation. That matters because some third-party reporting implies a direct one-to-one payload. On this exact sample:

- persistent advertising UUID generation is present;
- IP, country, language, model, vendor, SDK version, GDPR/LMT flags, and user-agent values are used in ad requests;
- a user-agent format embeds a MAC-derived EUI-64-like identifier;
- OpenRTB-style ad request objects are constructed;
- third-party impression/click/monitor URLs are server-controlled;
- a trust-all TLS mode exists if enabled by host configuration;
- accessibility-setting modification helper code exists.

The absence of `SiManager` in the embedded sample does not make the framework safe. The host can download replacement plugin code, and replacement payloads may differ by server decision, time, geography, device model, or version matching.

## 7. Finding: accessibility-service abuse is explicitly implemented

The updated screensaver declares `com.zeasn.ad.connector.access.ABService` as an accessibility service. Helper code:

- reads `Settings.Secure enabled_accessibility_services`;
- adds the component if missing;
- writes `accessibility_enabled=1`;
- writes the updated enabled-service list;
- watches those settings and can re-enable the service after user removal.

This behavior depends on `WRITE_SECURE_SETTINGS`, which normal apps do not possess. Here it is viable because the host is a system/signature-privileged application.

The accessibility service itself is thin in the reviewed code. It forwards key events and can retrieve interactive windows. The exact runtime trigger path remains partially unresolved because some `com.zeasn.ad.control.*` classes were not fully decompiled. Nevertheless, the force-enable/write/re-enable logic is directly present.

## 8. Finding: LuminaGo exposed unauthenticated LAN control and a cloud relay

The stock receiver `com.htc.btremote.receiver` is not required for the physical Bluetooth remote. It implements the LuminaGo phone/web/cloud control path.

Verified behavior on the audited device:

- process started at boot;
- mDNS service `_luminago._tcp` was registered;
- HTTP API listened on `0.0.0.0:8899`;
- a request to the device information endpoint succeeded without authentication;
- the API exposed navigation, input injection, app launch, volume/power/settings actions, screenshots, shutdown, and factory-reset-related commands;
- the receiver maintained an outbound persistent connection to `wss://relay.luminago.app/ws/device` with a device identifier and token.

The local unauthenticated API means any device on the same LAN could potentially control the projector. The outbound relay means cloud-mediated control can traverse NAT without inbound router port forwarding.

This is not classified as residential-proxy malware. It is better described as an insecure remote-control/relay subsystem with excessive capability.

## 9. Finding: CloseDialog mixes necessary hardware services with dangerous exported functionality

`com.htc.closedialog` runs with system privileges and includes hardware-necessary functionality such as remote pairing, focus, fan, and thermal support. Disabling the entire package is therefore unsafe.

However, it also contains risky services:

- an exported binder service capable of copying files to boot-logo/boot-animation paths and triggering reboot behavior;
- shell command construction using concatenated `cp -f` strings;
- an AI service that posts user-supplied prompt text to DeepSeek using an embedded bearer credential;
- a bug-report flow capable of collecting and uploading device diagnostic information to `fb-api.aodintech.com`.

The embedded credential is intentionally redacted here. Only its SHA-256 fingerprint is published.

Recommended mitigation is selective component disablement or network blocking, not removal of the entire package.

## 10. Finding: OTA update paths are fragile and exposed

### 10.1 `com.hy.hyotaupdate`

Verified behavior:

- checks `https://ota.hanychx.com/api/ota/check`;
- reports result to `https://ota.hanychx.com/api/ota/upgradeResult`;
- sends device serial/MAC/model/channel/version metadata;
- downloads a server-selected URL to shared external storage;
- uses server-supplied MD5 as the primary application-level validation;
- can pass the file into the system updater flow.

The exported `DownloadService` can be started by other local applications with a URL parameter. Final installation still appears to require user interaction in the reviewed code, but the download/path spoofing surface is significant.

### 10.2 `com.softwinner.update`

This privileged Allwinner updater contains a DeviceHive client using:

- `http://api.bigbigcloud.cn/dh/v2/rest`
- `ws://ws.bigbigcloud.cn/dh/v2/websocket`

These are cleartext channels. The package also supports local and A/B update paths and has exported activities. Whether final payloads are robustly signature-verified depends on code paths not fully decompiled in this pass. The cleartext command/control transport is still a serious design weakness.

## 11. Finding: FactoryMenu is powerful but not malware

`com.softwinner.tv.factorymenu` is a legitimate engineering/factory interface. It does not expose a network service and does not itself appear malicious. It can nevertheless perform destructive or bricking actions:

- factory reset including external storage wipe flags;
- randomize/write MAC addresses and serial numbers;
- clear/write Widevine or HDCP keys;
- import incorrect panel configuration;
- alter LVDS/panel timing, mapping, color depth, currents, or spread-spectrum parameters.

Useful recovery/diagnostic features include:

- enabling ADB/UART/logcat;
- system information display;
- exporting `panel_config.ini`, PQ files, channel DB, and boot logo;
- backlight/audio routing diagnostics;
- picture/signal information.

No CPU overclock control was found. No general output-resolution selector was verified. EMC/DDR controls are spread-spectrum clocking controls, not CPU overclocking.

## 12. Finding: factory test applications should not ship enabled on retail devices

`com.htc.hyk_test` and `com.htc.hyk_pcba` are production-line QA applications. They request or receive highly sensitive capabilities including injection of input events, reboot, camera/audio access, secure settings, package operations, and master-clear-related permissions.

`hyk_pcba` exposes services/receivers that can process key strings, launch applications, and trigger shutdown/test behavior. These applications were disabled during the audit without observed loss of normal functionality. They should remain disabled on retail units.

## 13. Local execution and integration evidence

The following evidence supports firmware-level integration:

- the active system screensaver setting resolved to `com.htc.screensaver/.ScreenSaverService`;
- after removal, the system repeatedly attempted to start `com.hy.storeos/.service.CheckUpdateService`;
- OEM background-management whitelists included StoreOS/update component names;
- the malicious updates were installed without normal installer attribution;
- both suspect apps were system apps sharing system UID or privileged signature permissions;
- LuminaGo execution, mDNS registration, local port binding, and cloud relay dialing were directly observed in logs.

## 14. What was not proven

The following points remain unproven for this specific device:

1. actual residential-proxy traffic relaying;
2. bulk data exfiltration;
3. installation of a second-stage proxy payload;
4. execution of every embedded capability;
5. equivalence with every public BADBOX 2.0 claim.

Reasons include volatile logs, no root, no full packet capture, cleanup before some captures, aggregated network counters for shared system UID, and absence of historical forensic images.

This caution does not reduce the severity of the verified capabilities. It simply prevents unsupported claims.

## 15. Privacy impact

Verified or structurally supported data exposure includes:

- Wi-Fi MAC-derived identifiers;
- persistent advertising UUID;
- device model/vendor/platform/version;
- language, country, timezone;
- IP address fields in ad request construction;
- serial/device metadata in update channels;
- bug-report content if uploaded;
- remote screenshots/input if LuminaGo or similar control channels are abused.

Even when individual pieces appear benign, combined they create stable device fingerprinting and inventory control across large fleets.

## 16. Defensive recommendations

### Device owner

- Keep StoreOS, malicious screensaver, and fake store removed/disabled.
- Keep LuminaGo receiver disabled unless explicitly required.
- Keep factory test apps disabled.
- Use Projectivy or another trusted launcher if appropriate for the model.
- Do not re-enable accessibility services that are not needed.
- Treat OTA functionality as untrusted until independently verified.

### Network owner

- Place the projector on an isolated IoT VLAN/guest network.
- Block or alert on `*.hanychx.com`, `*.zeasn.tv`, `zpubcld.com`, `*.luminago.app`, `bigbigcloud.cn`, and `fb-api.aodintech.com` where feasible.
- Remember that blocking Zeasn/casting domains can affect legitimate advertising/casting functionality.
- Watch for persistent outbound WebSockets and unknown listening ports.

### Researchers

- Compare firmware variants across regions and build dates.
- Capture server responses for `getAppSilent`, plugin download metadata, StoreOS catalog responses, and update checks in a controlled lab.
- Use TLS interception carefully: some components may use trust-all or weak validation modes, while others may rely on system TLS.
- Look for post-update plugin payloads rather than assuming the embedded plugin is final.

## 17. Conclusion

The audited projector firmware is not merely bloated. It contains a coherent privileged update and monetization architecture with weak trust boundaries, dynamic code loading, accessibility manipulation, insecure remote-control exposure, and factory/OTA attack surface. Even without proving residential-proxy exploitation on this particular unit, the verified capabilities justify treating the stock firmware as untrusted and minimizing its network exposure.

The most important research contribution is the distinction between capability and observed abuse: the capability is clearly present; actual abuse on this device remains unproven. That distinction should make the findings more credible, not less alarming.
