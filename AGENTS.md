# AGENTS.md — operating rules for future coding/research agents

This repository is a defensive security research project. Any agent working here must preserve evidence quality and avoid accidentally re-enabling malicious functionality.

## Non-negotiable rules

1. **Never provide instructions to restore or re-enable malicious packages.** In particular do not document reinstallation/reactivation steps for:
   - `com.hy.storeos`
   - malicious updated `com.htc.screensaver`
   - fake `com.android.vending` / Tubesky
   - dynamically downloaded Zeasn plugin payloads
2. **Do not publish raw OEM APKs, firmware partitions, or complete decompiled source trees** unless the maintainer explicitly approves that exact release artifact. Use hashes, IOCs, and short redacted snippets.
3. **Do not expose secrets.** Redact MAC addresses, serial numbers, device IDs, Wi-Fi names, tokens, API keys, screen content, local user paths, and precise LAN identifiers. If a hardcoded credential is important, publish only a redacted form and/or its SHA-256 fingerprint.
4. **Keep facts, inference, and third-party claims separate.** Never upgrade an inference into a fact. Every major claim should have a file/line reference or a clearly labeled uncertainty.
5. **No public credit to automation or tooling.** Public documentation, papers, commits, releases, and attribution belong to the maintainer only.
6. **Do not modify a device without explicit approval.** Static offline analysis is preferred. If device interaction is required, first use read-only commands and explain any state-changing command before running it.
7. **Do not execute malware samples.** Analyze them offline only. Never install them on a production network or a device containing personal accounts.

## Analysis workflow

When auditing a new APK or firmware artifact:

1. Record exact provenance: source path, package name, versionName/versionCode, SHA-256, signer certificate hash, whether it is factory or updated, and how it was obtained.
2. Parse the manifest before reading code: shared UID, permissions, exported components, boot receivers, services, providers, accessibility services, installers/uninstallers.
3. Extract static indicators: domains, URLs, IPs, shell commands, dynamic-loading APIs, crypto/signing logic, device identifiers, proxy/VPN terms.
4. Decompile only targeted classes needed to validate claims.
5. Distinguish:
   - verified fact: directly observed in code/device evidence;
   - inference: reasonable interpretation requiring more evidence;
   - third-party claim: external reporting not reproduced locally.
6. Document missing classes, decompilation failures, and alternative explanations.
7. Before publication, scan output for secrets and personal identifiers.

## Device-safety rules for this projector family

Do not casually disable packages responsible for:

- HDMI/CVBS input: `com.softwinner.vis`, usually `com.softwinner.awsource`, `com.softwinner.awlivetv`
- autofocus/keystone hardware: `com.hysd.vafocus`
- Bluetooth physical remote pairing/input: `com.htc.htcbluetoothremotecontrol`
- thermal/fan/focus/manual hardware pieces inside `com.htc.closedialog` unless selectively disabling only the risky components
- wireless casting components if the user explicitly depends on them: `com.android.toofifi`, `com.mphotool.*`, `com.softwinner.miracastReceiver`

Potentially debloatable but still reversible/non-malware components should be documented one by one with verification and rollback commands.

## Evidence style

Use tables and exact hashes. Redact like this:

```text
deviceId=luminago_[REDACTED]
token=[REDACTED]
MAC=xx:xx:xx:[REDACTED]
API key SHA-256=<hash>
```

For code snippets, include only enough lines to prove the claim. Do not paste entire proprietary classes.

## Verification before committing

At minimum:

- Markdown files render without broken internal links.
- `evidence/hashes.csv` and `evidence/iocs.csv` are valid CSV.
- No raw tokens or full device identifiers are present.
- Run a simple secret scan over the public tree before release.
- Review all diffs manually before pushing publicly.
