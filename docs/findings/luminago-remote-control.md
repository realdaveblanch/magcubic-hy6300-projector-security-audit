# Finding: LuminaGo exposes unauthenticated LAN control and a persistent cloud relay

## Severity

High. Not classified as residential-proxy malware, but it is an excessive remote-control surface.

## Status

Verified on the audited device before containment.

## Package

- Package: `com.htc.btremote.receiver`
- Product path: `/product/app/luminago_receiver`
- Version observed in audit: 3.0.0 / versionCode 75
- Runs in a privileged system context

## Local network exposure

The receiver starts an HTTP service on:

```text
0.0.0.0:8899
```

A device-information request to the LAN API succeeded without authentication. The API exposed functionality consistent with:

- directional navigation and key injection;
- Home/Back/OK and other remote keys;
- mouse movement/click behavior;
- volume and brightness controls;
- application launching and deep links;
- settings/debug/developer screens;
- screenshot capture;
- power/shutdown actions;
- factory-reset-related command identifiers.

Even if some commands are gated or unreliable in practice, exposing this API without authentication on a LAN is dangerous.

## Cloud relay

The receiver connects outbound to:

```text
wss://relay.luminago.app/ws/device?device_id=[REDACTED]&token=[REDACTED]
```

Related embedded endpoints include:

- `luminago.app`
- `proxy.luminago.app`
- `relay.luminago.app`

Because this connection is outbound, it can work through NAT without the user opening router ports. It creates a persistent cloud-mediated control path.

## Discovery and execution evidence

On the audited device the service:

- started after boot;
- registered mDNS as `_luminago._tcp` / `LuminaGo-Projector`;
- started foreground Bluetooth/GATT-related components;
- logged repeated cloud relay connection attempts;
- listened on port 8899 until disabled.

After the package was disabled, the process exited, the port stopped responding, and the cloud connection moved out of the established state.

## Important distinction from the physical remote

The physical Bluetooth remote appears to depend primarily on `com.htc.htcbluetoothremotecontrol`, not on the LuminaGo receiver. Disabling `com.htc.btremote.receiver` should disable phone/web/cloud control while leaving the physical remote functional. This distinction should still be tested on each firmware variant.

## Assessment

LuminaGo is best characterized as an insecure vendor remote-control system, not as a residential-proxy implant. The risk comes from:

- no local API authentication;
- broad control capability;
- persistent outbound cloud connectivity;
- privileged input injection;
- boot persistence.

## Defensive actions

Recommended on a privacy-sensitive device:

```powershell
adb shell pm disable-user --user 0 com.htc.btremote.receiver
```

Verification:

```powershell
adb shell pm dump com.htc.btremote.receiver | findstr /i "enabled state"
adb shell netstat -an | findstr 8899
```

Rollback if the owner intentionally needs LuminaGo:

```powershell
adb shell pm enable com.htc.btremote.receiver
```

If cloud control is required, prefer network segmentation and strong LAN isolation. Do not expose the projector directly to untrusted networks.
