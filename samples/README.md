# Samples policy

Raw APK samples are intentionally not committed to this public repository.

Reasons:

1. the artifacts contain proprietary OEM/vendor code;
2. some artifacts contain embedded credentials or reusable secrets;
3. full APK redistribution may create legal and safety concerns;
4. hashes and decompiled snippets are sufficient for most defensive research;
5. researchers with the same firmware can extract artifacts locally and compare hashes.

## Canonical hashes

See [../evidence/hashes.csv](../evidence/hashes.csv).

## Local extraction

Use the scripts in [../tools/](../tools/) on a device you own or are authorized to audit. Do not execute extracted samples. Analyze them offline only.

## If controlled sample sharing is needed

If a future release includes samples, they should be distributed through a controlled malware-research process, for example:

- encrypted archive;
- clearly documented non-execution warning;
- redacted secrets;
- no personal device data;
- no proprietary firmware partitions beyond the minimum malicious artifact;
- checksum manifest.

Do not commit samples casually.
