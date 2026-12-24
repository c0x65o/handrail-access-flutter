# handrail_access

Flutter plugin for the [Handrail Access broker](https://github.com/c0x65o/handrail-access).
The app backend uses the [Node SDK](https://github.com/c0x65o/handrail-access-node)
to issue ceremonies. Keep consumer credentials on that backend.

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

## v2 ceremonies

Requires iOS 14+ with Secure Enclave and `NSFaceIDUsageDescription`, or Android 12+ with strong biometrics and hardware-backed keys.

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
