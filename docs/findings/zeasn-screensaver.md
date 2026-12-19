# Finding: updated screensaver is a system-UID Zeasn/WhaleTV dynamic plugin host

## Severity

Critical as a firmware trust-boundary failure.

## Status

Verified on audited sample. Some downstream plugin behavior remains server-dependent.

## Affected artifact

- Package: `com.htc.screensaver`
- Updated version: 2.0.1 / versionCode 2000100
- SHA-256: `ba40cc508e7a092015b47b58f4c2f93891f01ac8e7f7ac6b65f7ac52679a88ab`
- Factory version: 2601091841 / versionCode 1
- Factory SHA-256: `391656a7dbff8cf54d4887acd0fa21557402d63fbe52b4982a8f46388b30907b`
- Embedded plugin package: `com.zeasn.dynamic.plugin`
- Embedded plugin SHA-256: `f0942006cf1b752c860fb8092d6c71be3e0bf93e2873674e04936d58358e63ec`

## What changed from factory to updated version

The factory screensaver was comparatively simple and did not contain the Zeasn dynamic framework. The silently installed update added a large Zeasn/WhaleTV codebase, a bundled plugin archive, install/uninstall machinery, analytics/advertising support, exported plugin stubs, and much broader system permissions.

## Verified privileged context

The updated host declares `android.uid.system` and receives a shared system/signature permission set. Relevant permissions include:

- `INSTALL_PACKAGES`
- `DELETE_PACKAGES`
- `REQUEST_INSTALL_PACKAGES`
- `REQUEST_DELETE_PACKAGES`
- `WRITE_SECURE_SETTINGS`
- `SYSTEM_ALERT_WINDOW`
- `READ_PHONE_STATE`

Because dynamic plugin code executes inside the host process, it effectively inherits this privileged context even if the plugin APK manifest itself requests only normal ad-related permissions.

## Dynamic plugin loading chain

Verified behavior:

1. The host application initialization performs Zeasn plugin initialization in `attachBaseContext` before normal app logic.
2. The loader chooses among:
   - `pluginA-download.zip`
   - `pluginA-new.zip`
   - `pluginA-default.zip`
3. The bundled asset `WhaleTV_AD_SDK_8000712.zip` is used as the default plugin.
4. The plugin package is checked for `com.zeasn.dynamic.plugin`.
5. MD5 is used as an integrity/version check.
6. Plugin dex is injected into the host class-loader hierarchy.
7. Server rules can be serialized into JSON and passed reflectively into plugin code.

The critical issue is that no strong signer-continuity verification was found for downloaded plugin updates. MD5 is server-controlled and is not a security boundary when the expected value comes from the same server response as the update decision.

## Embedded plugin capabilities

The embedded plugin is primarily advertising/analytics code. Verified capabilities and behaviors include:

- persistent advertising UUID generation and reuse as multiple identifiers;
- OpenRTB-style ad request construction;
- server-controlled impression/click/monitor URLs;
- inclusion or construction of IP, user agent, language/country, model/vendor, OS, DNT/LMT, consent, and device metadata fields;
- use of a MAC-derived EUI-64-like identifier in some user-agent construction;
- runtime retrieval and execution of third-party tracking URLs;
- exported webview/transparent ad activities;
- support for fallback domain families;
- a trust-all-certificate mode if explicitly enabled by host/server configuration.

## Accessibility-service abuse

The host declares an accessibility service and includes helper code that:

- reads `Settings.Secure enabled_accessibility_services`;
- adds its service component to the enabled-service list if absent;
- force-writes `accessibility_enabled=1`;
- watches those settings and can re-add itself after removal.

This is possible because the host is system-privileged and holds `WRITE_SECURE_SETTINGS`. The reviewed accessibility service implementation itself is thin, but the force-enable mechanism is directly present.

## Exported components and web attack surface

Relevant exported components include plugin stub/webview activities. Because they run in a privileged host process, malicious local or web/deep-link content can potentially use them as a bridge into capabilities that would otherwise be unavailable to ordinary applications.

## What is not proven

- The embedded plugin in this sample does **not** include the complete `SiManager` second-stage logic alleged in some external reporting.
- No conclusive residential-proxy SDK was found in this exact plugin.
- It is not proven that the trust-all TLS mode was enabled on the retail device.
- The exact accessibility helper invocation path remains partially unresolved.

These caveats do not reduce the severity of the dynamic-code loading framework.

## Assessment

The updated screensaver should be treated as hostile. Even if its current embedded payload is mostly advertising/analytics, the architecture provides remote update and execution of code inside a system-UID host with silent installation and accessibility capabilities.

## Defensive actions

- Do not re-enable or reinstall the updated malicious screensaver.
- Treat the factory screensaver as a separate artifact and verify its hash before considering any restoration.
- Block/monitor Zeasn endpoints where feasible.
- Audit other packages for `com.zeasn` code reuse.
