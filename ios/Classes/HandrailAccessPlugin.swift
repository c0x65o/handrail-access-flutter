import Flutter
import LocalAuthentication
import Security
import CryptoKit

public final class HandrailAccessPlugin: NSObject, FlutterPlugin {
    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "handrail_access", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(HandrailAccessPlugin(), channel: channel)
    }
    enum Failure: Error { case denied }
    private func key(_ alias: String, _ context: LAContext, _ strict: Bool) throws -> SecKey {
        let tag = Data(((strict ? "handrail.owner3." : "handrail.access.") + alias).utf8)
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrApplicationTag: tag,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseAuthenticationContext: context, kSecReturnRef: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess { return item as! SecKey }
        guard status == errSecItemNotFound,
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw Failure.denied }
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [kSecAttrIsPermanent: true, kSecAttrApplicationTag: tag, kSecAttrAccessControl: acl] as [CFString: Any]
        ]
        guard let created = SecKeyCreateRandomKey(attrs as CFDictionary, nil) else { throw Failure.denied }
        return created
    }
    private func perform(_ call: FlutterMethodCall) throws -> Any {
        guard let args = call.arguments as? [String: Any], let alias = args["alias"] as? String else { throw Failure.denied }
        let strict = call.method.hasPrefix("owner3.")
        let method = strict ? String(call.method.dropFirst("owner3.".count)) : call.method
        let context = LAContext()
        if strict {
            context.touchIDAuthenticationAllowableReuseDuration = 0
            guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                else { throw Failure.denied }
        }
        context.localizedReason = args["reason"] as? String ?? "Enroll Handrail Access"
        context.localizedFallbackTitle = ""
        defer { context.invalidate() }
        let signing = try key(alias + ".sign", context, strict)
        let agreement = try key(alias + ".agree", context, strict)
        if method == "enroll" {
            guard let pub = SecKeyCopyPublicKey(signing), let enc = SecKeyCopyPublicKey(agreement),
                  let raw = SecKeyCopyExternalRepresentation(pub, nil),
                  let peer = SecKeyCopyExternalRepresentation(enc, nil) else { throw Failure.denied }
            let spki = try P256.Signing.PublicKey(x963Representation: raw as Data).derRepresentation
            return ["publicKey": FlutterStandardTypedData(bytes: spki), "agreement": FlutterStandardTypedData(bytes: peer as Data)]
        }
        guard let input = (args["input"] as? FlutterStandardTypedData)?.data else { throw Failure.denied }
        if method == "sign", let proof = SecKeyCreateSignature(signing, .ecdsaSignatureMessageX962SHA256, input as CFData, nil) {
            return FlutterStandardTypedData(bytes: proof as Data)
        }
        let attrs: [CFString: Any] = [kSecAttrKeyClass: kSecAttrKeyClassPublic, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom]
        guard method == "agree", let peer = SecKeyCreateWithData(input as CFData, attrs as CFDictionary, nil),
              let shared = SecKeyCopyKeyExchangeResult(agreement, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, nil)
        else { throw Failure.denied }
        return FlutterStandardTypedData(bytes: shared as Data)
    }
    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let value = try self.perform(call)
                DispatchQueue.main.async { result(value) }
            } catch {
                DispatchQueue.main.async { result(FlutterError(code: "denied", message: "Hardware approval failed", details: nil)) }
            }
        }
    }
}
