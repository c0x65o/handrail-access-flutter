package com.handrail.access

import android.annotation.TargetApi
import android.app.Activity
import android.os.Build
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties.*
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.*
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

class HandrailAccessPlugin : FlutterPlugin, ActivityAware, MethodChannel.MethodCallHandler {
    private lateinit var channel: MethodChannel
    private var activity: Activity? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, "handrail_access")
        channel.setMethodCallHandler(this)
    }
    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }
    override fun onAttachedToActivity(binding: ActivityPluginBinding) { activity = binding.activity }
    override fun onDetachedFromActivity() { activity = null }
    override fun onDetachedFromActivityForConfigChanges() = onDetachedFromActivity()
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) = onAttachedToActivity(binding)

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            result.error("unsupported_android", "Handrail Access requires Android 12 or later.", null)
            return
        }
        if (call.method == "supported") {
            result.success(true)
            return
        }
        Hardware.handle(activity, call, result)
    }
}

// Registration and the OS probe must never load biometric callbacks on pre-S devices.
@TargetApi(Build.VERSION_CODES.S)
private object Hardware {
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    private fun key(alias: String, signing: Boolean, strict: Boolean): KeyPair {
        val name = if (strict) "handrail.owner3.$alias.$signing" else "handrail.access.$alias.$signing"
        if (!store.containsAlias(name)) {
            val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
            val params = KeyGenParameterSpec.Builder(name, if (signing) PURPOSE_SIGN else PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(if (strict || signing) 0 else 10, AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
            if (signing) params.setDigests(DIGEST_SHA256)
            generator.initialize(params.build())
            generator.generateKeyPair()
        }
        val secret = store.getKey(name, null) as PrivateKey
        val info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(secret, KeyInfo::class.java)
        require(info.securityLevel in setOf(SECURITY_LEVEL_TRUSTED_ENVIRONMENT, SECURITY_LEVEL_STRONGBOX))
        if (strict) {
            require(info.isUserAuthenticationRequired && info.isUserAuthenticationRequirementEnforcedBySecureHardware)
            require(info.userAuthenticationType == AUTH_BIOMETRIC_STRONG && info.userAuthenticationValidityDurationSeconds <= 0)
            require(info.isInvalidatedByBiometricEnrollment)
        }
        return KeyPair(store.getCertificate(name).publicKey, secret)
    }

    fun handle(activity: Activity?, call: MethodCall, result: MethodChannel.Result) {
        fun fail() = result.error("denied", "Hardware approval failed", null)
        try {
            val alias = requireNotNull(call.argument<String>("alias"))
            val strict = call.method.startsWith("owner3.")
            val method = call.method.removePrefix("owner3.")
            if (strict) require(Build.VERSION.SDK_INT >= 37)
            val signer = key(alias, true, strict)
            val agreement = key(alias, false, strict)
            if (method == "enroll") {
                result.success(mapOf("publicKey" to signer.public.encoded, "agreement" to agreement.public.encoded.takeLast(65).toByteArray()))
                return
            }
            val host = requireNotNull(activity)
            val input = requireNotNull(call.argument<ByteArray>("input"))
            val prompt = BiometricPrompt.Builder(host)
                .setTitle("Handrail Access")
                .setSubtitle(requireNotNull(call.argument<String>("reason")))
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButton("Cancel", host.mainExecutor) { _, _ -> fail() }.build()
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(code: Int, message: CharSequence) = fail()
                override fun onAuthenticationSucceeded(auth: BiometricPrompt.AuthenticationResult) {
                    try {
                        if (method == "sign") {
                            val signature = requireNotNull(auth.cryptoObject?.signature)
                            signature.update(input)
                            result.success(signature.sign())
                        } else {
                            require(input.size == 65 && input[0].toInt() == 4)
                            val prefix = agreement.public.encoded.dropLast(65).toByteArray()
                            val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(prefix + input))
                            val session = if (strict && Build.VERSION.SDK_INT >= 37) {
                                BiometricPrompt.CryptoObject::class.java.getMethod("getKeyAgreement").invoke(requireNotNull(auth.cryptoObject)) as KeyAgreement
                            } else {
                                require(!strict)
                                KeyAgreement.getInstance("ECDH", "AndroidKeyStore").apply { init(agreement.private) }
                            }
                            session.doPhase(peer, true)
                            result.success(session.generateSecret())
                        }
                    } catch (_: Exception) { fail() }
                }
            }
            when (method) {
                "sign" -> {
                    val signature = Signature.getInstance("SHA256withECDSA")
                    signature.initSign(signer.private)
                    prompt.authenticate(BiometricPrompt.CryptoObject(signature), CancellationSignal(), host.mainExecutor, callback)
                }
                "agree" -> if (strict && Build.VERSION.SDK_INT >= 37) {
                    val session = KeyAgreement.getInstance("ECDH", "AndroidKeyStore")
                    session.init(agreement.private)
                    // Public API 37, looked up dynamically to retain compileSdk 36 for legacy hosts.
                    val crypto = BiometricPrompt.CryptoObject::class.java.getConstructor(KeyAgreement::class.java).newInstance(session)
                    prompt.authenticate(crypto, CancellationSignal(), host.mainExecutor, callback)
                } else {
                    require(!strict)
                    prompt.authenticate(CancellationSignal(), host.mainExecutor, callback)
                }
                else -> result.notImplemented()
            }
        } catch (_: Exception) { fail() }
    }
}
