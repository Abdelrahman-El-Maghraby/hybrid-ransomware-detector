# macOS Endpoint Security helper

Aegis Sentinel's runtime protection needs to know which process wrote each
file. On Linux fanotify says so, on Windows ETW does. On macOS the kernel's
answer comes through Apple's **Endpoint Security** (ES) API, and only a
program that Apple has entitled may use it. This page covers the helper in
`deploy/macos-es`, what is built and tested, and the steps that need an Apple
Developer account.

Without the helper, macOS runtime protection uses the FSEvents fallback
(`core/runtime_macos.py`, docs/RUNTIME_PROTECTION.md section 3.5): best
effort, sampled attribution. With an entitled helper installed, `auto` picks
Endpoint Security first.

## What it is

| Part | File | What it does |
|---|---|---|
| ES helper | `deploy/macos-es/src/main.c` | An ES client. Subscribes to `NOTIFY_CLOSE` (file modified), `NOTIFY_RENAME` and `NOTIFY_EXEC` (only `tmutil` and `diskutil`). Writes one JSON line per event. Observes only: no `AUTH` events, never denies an operation, never signals a process. |
| JSON and folder filter | `deploy/macos-es/src/es_events.c` | Framework-free code, tested on its own (`es_events_test`). |
| System extension bundle | `bundle/Extension-Info.plist` | `com.aegissentinel.es.systemextension`, package type `SYSX`. |
| Host app | `deploy/macos-es/host/main.swift` | `Aegis Sentinel ES.app`: `activate` / `deactivate` asks macOS to install or remove the extension. |
| Python source | `core/runtime_es.py` | `EsSource` reads the lines, filters them to the watched folders again, and hands `FileEvent`s to the runtime guard. |
| Build | `deploy/macos-es/build.sh` | Builds everything; ad-hoc by default, Developer ID with `--identity`. |

The helper runs in one of two ways:

- **System extension** (recommended): `sysextd` starts it with no arguments.
  It reads the folders from
  `/Library/Application Support/Aegis Sentinel/es-roots.conf` (one absolute
  path per line) and serves its lines on `/var/run/aegis-sentinel-es.sock`
  (mode 0600; a client that is not root is refused). `EsSource` connects there
  when the socket exists.
- **Child process**: `RUNTIME_ES_HELPER=/path/to/helper`; `EsSource` starts it
  with the watched folders as arguments and reads its stdout. Useful for
  development on a machine where SIP is relaxed, or for a launchd daemon
  packaged with its own provisioning profile.

The first line is `{"type":"ready","version":1}` or
`{"type":"error","code":...}`. Codes: `not_entitled` (exit 3),
`not_permitted` (no Full Disk Access, exit 4), `not_privileged` (not root,
exit 5), `usage` (exit 2), others exit 6. An error makes `available()` false
and `auto` falls back to FSEvents.

Event lines:

```
{"type":"write","pid":812,"process":"evil","path":"/Users/me/Documents/a.docx"}
{"type":"rename","pid":812,"process":"evil","path":"/Users/me/Documents/a.docx.locked","extra":"/Users/me/Documents/a.docx"}
{"type":"exec","pid":901,"process":"tmutil","path":"/usr/bin/tmutil","extra":"tmutil deletelocalsnapshots /"}
```

A `write` or `rename` becomes a write for the behaviour tracker (same
thresholds as every other source). An `exec` whose command line deletes local
snapshots or turns Time Machine off becomes a recovery-inhibition event, which
trips on its own, like `vssadmin delete shadows` on Windows. These macOS
patterns are new defaults of this layer:

- `tmutil delete | deletelocalsnapshots | thinlocalsnapshots | disable`
- `diskutil apfs deleteSnapshot`

## What is built and tested, and what is not

| | Status |
|---|---|
| Helper, extension bundle and host app compile on macOS CI (clang, swiftc, `EndpointSecurity.framework`) | Built and tested |
| Ad-hoc signature, `codesign --verify --deep --strict` on the app | Tested |
| Helper started for real on CI: first line `not_privileged`, exit 5 (runner is not root; as root it would be `not_entitled`, exit 3) | Tested |
| JSON escaping (quotes, control bytes, invalid UTF-8) and folder filter in C | Tested (`es_events_test`) |
| `EsSource` parsing, filtering, own-pid skip, errors, timeout, shutdown, socket mode, guard trip | Tested everywhere with a fake producer |
| Kernel events from an entitled helper | **Not tested**: needs Apple's entitlement |
| Activation of the system extension, user approval, Full Disk Access | **Not tested**: needs Developer ID signing and a real Mac |
| Socket mode of the real helper (sysextd start, roots file) | **Built, not run** |
| Blocking (ES `AUTH_OPEN` to deny a flagged process) | **Design only**, see below |

## Getting it to run on real Macs

These steps need the Apple Developer Program (paid, per year) and a request
to Apple. None of them is automated here.

### 1. Ask Apple for the entitlement

Endpoint Security is a restricted entitlement. Request it from Apple
(developer.apple.com, "Request an Endpoint Security entitlement" in the
System Extension / Endpoint Security area), describing the product and why
it needs ES. Approval is manual and can take weeks. Ask for:

- `com.apple.developer.endpoint-security.client` for the extension's bundle
  id `com.aegissentinel.es`;
- `com.apple.developer.system-extension.install` for the host app
  `com.aegissentinel.es.host`.

Change both bundle ids (in `bundle/*.plist` and `host/main.swift`) to ones
under your own team before you request.

### 2. Make the provisioning profiles

In Certificates, Identifiers & Profiles: register both App IDs with their
capabilities, create a **Developer ID Application** certificate, and make a
Developer ID provisioning profile for each App ID. Download them.

### 3. Build and sign

```
deploy/macos-es/build.sh build \
  --identity "Developer ID Application: Your Name (TEAMID)" \
  --es-profile AegisES.provisionprofile \
  --host-profile AegisESHost.provisionprofile
```

This embeds each profile, signs the extension with
`bundle/es-client.entitlements` and the app with `bundle/host.entitlements`,
with the hardened runtime and a secure timestamp, inner code first.

Do not sign an ad-hoc build with the entitlements: macOS kills a binary that
claims a restricted entitlement without a matching profile, which is why the
default build carries none.

### 4. Notarize and staple

```
ditto -c -k --keepParent "build/Aegis Sentinel ES.app" AegisES.zip
xcrun notarytool submit AegisES.zip --keychain-profile AC_NOTARY --wait
xcrun stapler staple "build/Aegis Sentinel ES.app"
spctl --assess --type execute -vv "build/Aegis Sentinel ES.app"
```

(`xcrun notarytool store-credentials AC_NOTARY` once, with an app-specific
password or an App Store Connect API key.)

### 5. Install

1. Copy the app to `/Applications` (macOS refuses to activate extensions
   from anywhere else).
2. Write the folders to protect, one per line, to
   `/Library/Application Support/Aegis Sentinel/es-roots.conf`.
3. Run `"/Applications/Aegis Sentinel ES.app/Contents/MacOS/aegis-sentinel-es" activate`.
4. Approve it in System Settings > Privacy & Security.
5. Give the extension **Full Disk Access** (System Settings > Privacy &
   Security > Full Disk Access). ES clients without it get `not_permitted`.
6. Start Aegis Sentinel as root with `RUNTIME_GUARD=true`; the log says
   which source it uses. `RUNTIME_GUARD_SOURCE=endpointsecurity` makes a
   missing helper an error instead of a fallback.

On managed fleets, an MDM profile can pre-approve the system extension
(`com.apple.system-extension-policy`, allowed team id and bundle id) and
grant Full Disk Access (`com.apple.TCC.configuration-profile-policy`,
`SystemPolicyAllFiles` for the extension's code requirement), so users see no
prompts.

### 6. Check it

`systemextensionsctl list` shows the extension; the socket exists at
`/var/run/aegis-sentinel-es.sock`. Then run the harmless simulator against a
throwaway folder listed in `es-roots.conf`:

```
python tools/encryption_simulator.py /path/to/throwaway --delay 0.01
```

The guard should stop it within the first few files.

## Limits

- Observe and stop, not prevent: the helper reports a write after the file
  is closed, so the files written before the trip are lost (the recovery
  store restores them when it is on).
- Muted only itself. A busy machine produces many close events; the helper
  filters them to the watched folders before writing a line, and the Python
  side drops anything outside them again. On macOS 13 and later,
  `es_invert_muting` with target-path prefixes would cut this cost in the
  kernel; not done yet.
- One client at a time on the socket; a new connection replaces the old.
  Lines written while no client is connected are dropped.
- The roots file is read once at start; changing it needs a deactivate and
  activate (or a restart).

## Design only: blocking

ES `AUTH_OPEN` and `AUTH_RENAME` events let a client deny an operation before
it happens. A blocking mode would answer `ES_AUTH_RESULT_DENY` for writes by a
process the guard has flagged, closing the window between detection and
suspension. It is not built: an AUTH client must answer every event before a
deadline or the kernel kills it, so it needs the decision in the extension
itself (not over the socket), plus careful muting so system processes never
wait on it. It should come after the notify-only helper has run on real Macs.
