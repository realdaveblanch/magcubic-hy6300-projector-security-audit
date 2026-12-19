# Magcubic HY6300 / Allwinner H726 Android Projector Firmware Security Audit

**Keywords:** Magcubic HY300 Pro, HY6300, Allwinner H713, Allwinner H726, Android TV projector malware, BADBOX 2.0, Zeasn WhaleTV, Hanychx, LuminaGo, silent installer, malicious screensaver, firmware supply-chain audit.

This repository documents an offline static and local forensic audit of a Magcubic/Allwinner Android projector firmware image and the applications installed on one retail device. The audit found a vendor-integrated silent update and monetization chain, privileged dynamic code loading, accessibility-service abuse, exposed remote-control surfaces, and multiple insecure OTA/update paths.

Start with the full research paper: [docs/paper.md](docs/paper.md).

> **Important:** this project distinguishes carefully between facts verified on the audited device, reasonable inference, and third-party claims. It does **not** claim that every observation equals the public BADBOX 2.0 reporting, and it does **not** claim conclusively that this specific device was already used as a residential proxy. The verified evidence proves capability, execution of some components, and vendor/system integration; it does not prove every possible payload was executed.

## Executive summary

Verified on the audited device:

- Two factory system applications, `com.hy.storeos` and `com.htc.screensaver`, were silently replaced by newer versions under `/data/app` with no visible installer attribution (`installerPackageName=null`).
- The updated `com.htc.screensaver` runs as `android.uid.system` and contains the Zeasn/WhaleTV plugin framework, an embedded dynamically loaded APK, silent install/uninstall machinery, analytics/advertising code, and code that force-enables its own accessibility service through `Settings.Secure`.
- `com.hy.storeos` is a system-privileged app-store/updater client for `appstore.hanychx.com` with server-controlled silent install, silent uninstall, forced install, launch/deeplink, self-update, install reporting, region filtering, and reversible file obfuscation.
- The request-signing secrets used by these update channels are hardcoded or weakly provisioned. This repository publishes only hashes/redacted forms, not usable secrets.
- The firmware repeatedly tried to start the removed malicious updater service after cleanup, and OEM background-whitelist configuration included the suspect packages. This is strong evidence of firmware-level integration rather than ordinary user-installed malware.
- The stock `LuminaGo` receiver exposed an unauthenticated LAN HTTP API on port `8899` and maintained a persistent outbound WebSocket relay connection. The API exposed remote input, app launching, screenshots, shutdown, and factory-reset-related commands.
- Multiple update mechanisms (`com.hy.hyotaupdate`, `com.softwinner.update`) had exported components and/or cleartext backend channels. They are attack surface even where a final package-signature check may exist.
- Factory-test applications exposed powerful system-UID capabilities, including injected key events, reboot/shutdown logic, broad permissions, and unprotected exported components.

Not proven on the audited device:

- No conclusive local evidence was found that the device had already relayed third-party residential-proxy traffic.
- No Honeygain/PacketStream/IPRoyal/BrightData-style proxy SDK strings were found in the audited samples.
- The embedded Zeasn plugin in this exact sample is primarily an ad/analytics SDK; it does not itself contain the missing `SiManager` implementation sometimes alleged in third-party reporting. The host framework can download newer plugin code, so payloads may vary by time, region, device, or server decision.

## Primary artifacts

See [evidence/hashes.csv](evidence/hashes.csv) for the full table. Core samples:

| Artifact | Package | SHA-256 |
|---|---|---|
| Updated malicious store/updater | `com.hy.storeos` | `3f0d4dfea5905b109a537d0368d8ba8da7b492c8c814f4bd78f16be3dd389876` |
| Factory store/updater | `com.hy.storeos` | `682390e4c03ad9f93b91c623a94825742e2688daa52e6540771572e9bbd006a0` |
| Updated malicious screensaver | `com.htc.screensaver` | `ba40cc508e7a092015b47b58f4c2f93891f01ac8e7f7ac6b65f7ac52679a88ab` |
| Factory screensaver | `com.htc.screensaver` | `391656a7dbff8cf54d4887acd0fa21557402d63fbe52b4982a8f46388b30907b` |
| Embedded Zeasn dynamic plugin | `com.zeasn.dynamic.plugin` | `f0942006cf1b752c860fb8092d6c71be3e0bf93e2873674e04936d58358e63ec` |
| Fake Play Store / Tubesky sample | `com.android.vending` | `4b6d959d97f0222cedce87684dd64eeefbbc0ebec141208600aaaa0d70650008` |

## Main findings

1. [Silent Zeasn screensaver update and dynamic plugin framework](docs/findings/zeasn-screensaver.md)
2. [Hanychx StoreOS silent installer/updater](docs/findings/storeos-updater.md)
3. [LuminaGo unauthenticated LAN control API and cloud relay](docs/findings/luminago-remote-control.md)
4. [CloseDialog privileged exported services and embedded third-party API credential](docs/findings/closedialog-services.md)
5. [HY OTA updater and Allwinner updater attack surface](docs/findings/ota-updaters.md)
6. [FactoryMenu dangerous operations and recovery-useful controls](docs/findings/factorymenu.md)
7. [Factory PCBA/test applications and vendor utility triage](docs/findings/vendor-test-apps.md)
8. [Local forensic evidence, provenance, and limitations](docs/findings/local-forensics.md)

## Defensive guidance

- Start with [docs/runbook.md](docs/runbook.md).
- Do not re-enable or restore the malicious store/screensaver/fake-store packages.
- Keep the stock LuminaGo receiver disabled unless you explicitly need it and understand the risk.
- Block or alert on the domains in [evidence/iocs.csv](evidence/iocs.csv), while recognizing that some Zeasn/casting domains may also be used by legitimate functionality.
- Prefer DNS filtering, network segmentation, and a guest/IoT VLAN for this class of device.

## Samples policy

Raw OEM APKs and full firmware partitions are **not redistributed here**. They contain proprietary vendor code, device/user data risk, and potentially reusable credentials. This repository publishes hashes, IOCs, redacted evidence snippets, and analysis tooling. Researchers who already possess the firmware can use the scripts in [tools/](tools/) to extract and compare artifacts locally.

The [samples/](samples/) directory is intentionally documentation-only unless the maintainer later chooses a controlled malware-sample distribution process.

## Repository layout

```text
.
├── README.md
├── AGENTS.md
├── docs/
│   ├── paper.md
│   ├── runbook.md
│   └── findings/
├── evidence/
│   ├── hashes.csv
│   ├── iocs.csv
│   └── snippets/
├── tools/
└── samples/
```

## Scope and limitations

- Analysis was primarily offline/static, plus local device state and log inspection.
- No device modification is documented here as a universal instruction; model variants differ.
- Logcat was volatile and did not cover the whole infection history.
- The audited unit did not have root access; socket/process attribution was limited.
- Several malicious components had already been removed for user 0 when some final captures were taken.
- Shared system UID traffic accounting makes per-package network attribution impossible without deeper instrumentation.

## Maintainer

Maintainer: **realdaveblanch**
