# Finding: local forensic evidence, execution indicators, provenance, and limitations

## Purpose

This document records what the audited device itself proved, what it did not prove, and why conclusions are limited. It is written to prevent overclaiming.

## Silent update provenance

### StoreOS

The package manager state showed two layers for `com.hy.storeos`:

- factory `/product/app` version: versionCode 118 / `2606150950`
- update `/data/app` version: versionCode 135 / `2609042030`
- update timestamp: 2026-10-23 17:16:42–43
- installer attribution: null
- package source: system/shell-like source value rather than a visible user installer

### Screensaver

The package manager state showed two layers for `com.htc.screensaver`:

- factory `/product/app` version: versionCode 1 / `2601091841`
- update `/data/app` version: 2.0.1 / versionCode 2000100
- update timestamp: 2026-12-14 19:02:55–57
- installer attribution: null
- package source: system/shell-like source value rather than a visible user installer

Containment output confirmed that update layers existed because uninstalling updates returned success.

## Execution and integration evidence

### Screensaver configured by firmware

The system log contained resolution of the active/default screensaver component as:

```text
com.htc.screensaver/.ScreenSaverService
```

This means the malicious screensaver was not merely present; it was integrated as a system screensaver component.

### StoreOS repeatedly started by system logic

After StoreOS was removed for user 0, the system log showed repeated attempts approximately once per second to start:

```text
com.hy.storeos/.service.CheckUpdateService
```

The service failed because the package was no longer installed for the user. This is strong evidence that firmware/system logic expected StoreOS to exist and run persistently.

### OEM background whitelist

Allwinner/vendor background-management configuration included package names related to:

- StoreOS/update components;
- vendor update components;
- other privileged vendor services.

This indicates the components were intended to survive memory/process cleanup.

### LuminaGo runtime execution

Before containment, logs showed LuminaGo:

- process startup after boot;
- foreground service creation;
- mDNS registration;
- port 8899 registration;
- outbound cloud relay connection attempts with a device identifier/token.

A LAN request to the device-information endpoint succeeded without authentication. After disabling the package, the process and listening port disappeared.

## Network evidence

### Positive observations

- The LuminaGo cloud relay connection was established or repeatedly attempted before containment.
- Many vendor/cloud TLS sessions existed before cleanup.
- Post-containment network state became quieter.
- Shared system UID traffic in the observed post-boot window was small.

### Negative observations

No locally captured evidence proved:

- residential-proxy relay traffic;
- bulk exfiltration;
- a second-stage proxy payload;
- execution of the Zeasn accessibility service;
- execution of every dynamic plugin capability.

### Why negative evidence is weak

Network counters reset at boot, and many packages share the same system UID. Without per-process socket attribution, packet capture, DNS logs, or historical forensic data, absence of observed proxy traffic is not evidence of absence.

## Limitations

1. **Volatile logs:** Android logcat only covered the current boot/capture window.
2. **No root:** detailed `/data/system` internals and process/socket attribution were limited.
3. **Cleanup order:** StoreOS/screensaver had already been removed when some logs were captured, producing service-not-found entries.
4. **Shared UID aggregation:** system packages share network counters, preventing package-specific traffic attribution.
5. **No historical packet capture:** there was no full PCAP or long-term DNS telemetry for the device.
6. **Firmware variability:** other regions/builds may include different plugin payloads or update behavior.
7. **Decompilation gaps:** some UI and control classes were obfuscated or not fully recovered.

## Pi-hole clarification

Community references mention Pi-hole observations such as `app.appsflyer.com`, `*.onelink.me`, and `iforgot.apple.com`. In this audit, those are treated as third-party/contextual claims rather than direct device evidence unless the owner has independent Pi-hole logs.

If a projector uses a Pi-hole as its DNS server, blocked entries mean the Pi-hole filtered those lookups. They do not mean Pi-hole maliciously hijacked them. The important question is which device/app generated the lookups.

## Practical confidence conclusions

High-confidence facts:

- silent system-app update layers existed;
- installer attribution was null;
- updated artifacts contained powerful capabilities;
- firmware expected these components to run;
- LuminaGo exposed unauthenticated LAN control and a cloud relay;
- StoreOS/screensaver were removed or disabled successfully during containment.

Reasonable inferences:

- the update architecture can deliver additional payloads selectively;
- the Zeasn plugin framework can execute server-selected code in a system-UID host;
- shared signing/weak validation materially increases supply-chain risk.

Unproven claims:

- the exact device was used as a residential proxy;
- the exact device exfiltrated bulk user data;
- the embedded plugin alone is the same final payload described in all third-party reporting.
