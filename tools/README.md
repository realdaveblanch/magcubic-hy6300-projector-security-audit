# Analysis tools

These are small defensive analysis helpers used during the audit. They are intentionally simple and local.

## Requirements

- Python 3.10+
- `androguard` for APK parsing/decompilation helpers
- Android platform-tools (`adb`) only for extraction from a device you own or are authorized to audit

Install Python dependency:

```powershell
python -m pip install androguard
```

## Extract evidence from a device

```powershell
python tools/extract_evidence_adb.py .\capture
```

This captures package state, logs, process/network snapshots, and selected APK files. Review output for secrets before sharing.

## Static APK scan

```powershell
python tools/scan_apk_static.py .\scan-output .\sample.apk
```

Produces `static-report.json` and `static-summary.txt` with package metadata, permissions, components, URLs, IPs, and interesting strings.

## Extract strings matching terms

```powershell
python tools/extract_dex_interesting_strings.py .\sample.apk proxy vpn zeasn hanychx
```

## Decompile targeted classes

```powershell
python tools/decompile_specific_classes.py .\sample.apk .\decompiled Lcom/example/TargetClass;
```

Use targeted decompilation rather than publishing complete proprietary source trees.
