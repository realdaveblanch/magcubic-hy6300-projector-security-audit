# Finding: CloseDialog mixes required hardware support with dangerous exported services

## Severity

High, but requires selective mitigation rather than package removal.

## Status

Verified by static decompilation. Runtime exploitation was not performed.

## Package

- Package: `com.htc.closedialog`
- SHA-256: `e4146e4ea9fbb6a111aacb99902b54526bff50a85401b0be44edfa1c593c210b`
- Context: system/signature-privileged product application

## Why it cannot simply be deleted

This package contains hardware-necessary functionality, including parts of:

- Bluetooth physical remote pairing/control integration;
- focus motor and projector hardware services;
- fan/thermal management;
- HDMI/CEC or source-control interactions depending on firmware variant;
- screen-off/close-dialog behavior.

Disabling the entire package can break normal projector operation. The correct defensive approach is selective component analysis/disablement.

## Exported binder service risk

An exported Binder service action resembling `com.tatv.android.TMC.aidl.UST` was identified without a strong permission guard. Reviewed methods can:

- copy attacker-controlled files to paths such as boot logo, boot animation, or boot video locations;
- trigger reboot behavior;
- write persistent start-mode properties;
- invoke package-install-related logic.

The file-copy implementation builds commands through string concatenation resembling:

```text
cp -f <source> <destination>
```

Because full decompilation and runtime exploitation were not completed, the exact exploitation constraints remain uncertain. The architectural problem is nevertheless clear: powerful operations are exposed through an insufficiently protected interface.

## Embedded third-party AI credential

An AI/open-service component posts user-controlled prompt text to the DeepSeek API. The APK embeds a bearer credential. The credential is intentionally redacted in this repository.

- Endpoint: `https://api.deepseek.com/chat/completions`
- Credential SHA-256 fingerprint: `a0bee7af6501d9ea6913d63bd293b2d998da7d9c928d174af70b929b8e6783f0`

Embedding a cloud API credential in a widely distributed firmware binary is unsafe. It should be assumed compromised.

## Bug-report upload surface

A bug-report activity can invoke Android diagnostic capture and upload chunks to:

```text
https://fb-api.aodintech.com/upload/create
https://fb-api.aodintech.com/upload/chunk
https://fb-api.aodintech.com/upload/breakpoint
```

The reviewed flow appears to require user interaction, but it demonstrates another vendor data-collection path.

## Recommended mitigation

Do not uninstall the whole package blindly. Safer possibilities include:

1. selectively disable exported non-hardware components after testing;
2. block `fb-api.aodintech.com` at DNS/firewall level;
3. avoid exposing the projector to untrusted local applications/users;
4. treat the embedded AI credential as compromised and notify the vendor/cloud provider if appropriate.

## Open research tasks

- Enumerate exact binder transaction IDs and required argument types.
- Determine whether source paths are canonicalized before copying.
- Determine whether package installation is directly reachable through the exported binder.
- Identify which components are safe to disable without breaking fan/focus/remote functionality.
