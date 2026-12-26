# handrail_access

Flutter plugin for the [Handrail Access broker](https://github.com/c0x65o/handrail-access).
The app backend uses the [Node SDK](https://github.com/c0x65o/handrail-access-node)
to issue ceremonies. Keep consumer credentials on that backend.

## Strict owner v3 with offline recovery

For a new `dual.1` vault choose the biometric phone by default or the single
paired UV/PRF USB key online. Offline recovery requires both the same USB
credential and a unique recovery password of at least 16 characters. There
is no master, grant, ordinary browser path or automatic legacy fallback.

Use `OwnerPhone` on mobile. On a trusted workstation use `OwnerFido`
and `InstalledUsb(absolutePython, absoluteOwnerPy, localPin).call` with
the reviewed Node SDK helper bundled in the installed app. Use
`OfflineRecovery.enroll`, `OwnerVault.setupDual` and physically confirm
the complete pin. Load with `OwnerVault.loadDual`. A draft from `edit` or
`rekeyDual` includes encrypted offline blocks. Only send `draft.upload`,
public proofs and signed requests. Use `OwnerSession` for requester proof.
`OfflineRecovery.exportOffline` fetches encrypted blocks.
`OfflineRecovery.inspect` and `OfflineRecovery.read` require a separately
trusted checkpoint. See `test/integration.mjs` and `test/owner_test.dart`
for a complete synthetic phone and USB exchange.

Follow the [portable contract](https://github.com/c0x65o/handrail-access/blob/main/DUAL.md)
for independent pins, trusted installation, lifecycle and old-copy limits.
The other profiles below remain separate for existing accounts.

## Install

Use the repository root. Replace the placeholder with a reviewed 40-character
commit SHA, run `flutter pub get` and commit the app lockfile.

```yaml
dependencies:
  handrail_access:
    git:
      url: https://github.com/c0x65o/handrail-access-flutter.git
      ref: <full-commit-sha>
```

## Device requirements

Android apps can install and register the plugin with **minSdk 24**.
Hardware operations require **Android 12 (API 31) or later**, strong biometrics
and hardware-backed keys. On API 24–30, `await HandrailAccess.supported()`
returns false. Direct hardware calls fail with `AccessException` code
`unsupported_android`. Keep the rest of the app available and disable hardware
actions on those devices. A true probe on Android confirms the OS gate only.
Strict owner v3 still requires API 37 and the additional checks below.

iOS requires iOS 14+, Secure Enclave, a device passcode, enrolled biometrics
and `NSFaceIDUsageDescription` in Info.plist. The same probe checks biometric
availability without creating keys. All operations check availability with
biometric reuse disabled. New keys use `WhenPasscodeSetThisDeviceOnly`.
Removing the passcode invalidates those keys. Existing keys keep their original
accessibility policy. Arrange another recovery factor before replacing keys or
removing a passcode. A passcode cannot substitute for biometric approval.

## v2 ceremonies

```dart
import 'package:handrail_access/handrail_access.dart';

const vault = AccessVault('phone1', label: 'Owner phone', masterId: masterId);
final ceremony = AccessCeremony.parse(json);
final joined = await vault.join(ceremony, confirmExisting: askDidYouSetThisUp);
showCode(joined.pairingCode);
```

`onboard`, `seal`, `migrate`, `unseal`, `approveGrant`, `enrollDevice`, `replaceDevice`, `revokeDevice` and `exportRecoveryKit` finish the matching ceremonies. Show `ceremony.grant` before approving. Use a new alias after a biometric change or a revocation.

## v1 pairing

iOS 14+ real device with Secure Enclave, enrolled biometrics and NSFaceIDUsageDescription in the host Info.plist. Android 12+ with strong biometrics and hardware-backed P-256 signing and agreement. No passcode or software fallback. Android uses per-signature authentication and a ten-second biometric window for agreement.

Create HandrailAccess('clinton/warden', 'phone1') in a trusted host app. Transfer JSON from await sdk.enroll() to a local file. Run node "$access_cli" phone clinton/warden phone.json and compare the entire device ID on the phone. Return await sdk.approveEnrollment(challenge) to the waiting terminal. Only sign a challenge obtained directly from the trusted master workstation. Use phone-provision instead for initial pairing with the master, phone-replace with the old ID for replacement or phone-recover to remove all other daily devices. Use a fresh alias for a new key. Call put, unseal or grant on the paired phone. This package supplies native prompts and APIs. Host apps provide their own pairing transport and presentation.

## Tests

Run `flutter pub get`, `flutter analyze` and `flutter test`. The device lifecycle test
requires a local backend. To run every test, build the sibling `handrail-access`
and `handrail-access-node` checkouts with `npm ci --include=dev` and `npm run build`
in each. Set `ACCESS_TEST_PG` to a disposable PostgreSQL database URL, then run

```sh
ACCESS_TEST_FLUTTER="$(command -v flutter)" node --test test/integration.mjs
```

The harness starts a local broker and app backend and runs Flutter tests with a
software device. Verify biometric prompts and hardware key storage on real devices.

## Opt-in strict owner protocol v3

Use `OwnerPhone(alias, confirm)` only in an independently installed native app.
Implement `confirm` with trusted local rendering of the entire supplied intent,
including the session, payload digest and any successor policy. Require explicit
consent. Do not pass a server description, browser callback or login result.
Every `trustedPin` and prepared successor must come from independently verified
local state. Keep it in durable rollback-protected storage with atomic updates.

* Use `enroll()` on a new alias and physically compare both public keys.
  Strict aliases and platform methods are separate from legacy ones. Use
  `OwnerPhone.sealLocal`, `OwnerPhone.pin`, `pair` and `OwnerPhone.provision` to
  check the entire independently confirmed setup and all possession proofs.
* `OwnerPhone.review` validates the target and canonical request. `approve`
  repeats verification and prompts for a fresh signature. `open` requires a
  callback forwarding a fresh nonce to the target's `freshness` method,
  a matching seal and biometric key agreement. Never send plaintext back.
* Apply `OwnerPhone.advance(current,change)` only with a local atomic comparison
  against current. Use `OwnerPhone.verifyUpdate` in independent update tooling.
  The host must enforce its own trusted version floor and distribution controls.
* Strict Android requires API 37 with hardware-enforced per-use strong biometric
  signing and ECDH. The plugin looks up the public KeyAgreement CryptoObject API
  at runtime to keep compileSdk 36. iOS requires Secure Enclave, current-set
  biometrics and an appropriate Face ID usage description. No device credential
  fallback. Deny if unsupported. Verify real hardware before enabling.
* [Protocol and integration](https://github.com/c0x65o/handrail-access/blob/main/OWNER3.md).
  `test/owner.json` is a public software-only fixture. The sibling SDK and
  broker integration harness generates a fresh challenge for the phone and
  checks its proof and ciphertext in both directions.

### Hardware vault with SDK 2.1.0

Pair one biometric phone and one or two FIDO keys. For a new vault, call
`OwnerVault.setup(scope, factors)` on one trusted client. Compare the fingerprint
physically, collect all pair proofs, verify `OwnerPhone.provision` and confirm
installation with the independent target. For an existing vault use
`OwnerVault.load(trustedHead, sealed)` with the locally confirmed head.

Use `vault.edit('create', id, value: bytes)`, `update` or `remove`. Send
only the draft's `upload` to the target, review the ticket through
`draft.approve(phone, ticket)`, then verify `draft.committed(change)`
and atomically replace the previous local head. A push can identify a
request. It cannot install a head or authorize any operation.

Use `vault.open(phone, id, box, freshness)`. Forward each fresh nonce to
the independent target's `itemFreshness(sealed, id, nonce)`. Keep all plaintext
on the device. Use opaque item IDs. For roster changes call `vault.rekey`
with the complete new roster and a local open callback returning temporary
buffers. Verify all new pair proofs. Losing every factor is unrecoverable.

### Local workstation transport for dual.1

Use `PinnedWorkstation(origin, certificate).post(id, token, body, timeout: deadline)`
for private IPv4 HTTPS connections to an installed workstation. Scan the
initial origin, base64url SHA-256 digest of the DER leaf certificate, round
ID, and bearer directly from its private pairing display. Confirm the full
enrollment and recovery fingerprints on both devices. Persist the digest
and bearer with the verified binding in hardware-protected device storage.
A later review code can change the LAN endpoint only with the original
certificate pin and binding. Never import a replacement certificate from a
review, server, or push. Keep an existing connection policy separate from
this transport. On iOS supply a local network usage description. Tests use
a temporary TLS listener on a private IPv4 interface and local OpenSSL.
