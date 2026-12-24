package com.handrail.access

import android.app.Activity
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
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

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

    private fun key(alias: String, signing: Boolean): KeyPair {
        val name = "handrail.access.$alias.$signing"
        if (!store.containsAlias(name)) {
            val generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
            val params = KeyGenParameterSpec.Builder(name, if (signing) PURPOSE_SIGN else PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(if (signing) 0 else 10, AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
            if (signing) params.setDigests(DIGEST_SHA256)
            generator.initialize(params.build())
            generator.generateKeyPair()
        }
        val secret = store.getKey(name, null) as PrivateKey
        val info = KeyFactory.getInstance("EC", "AndroidKeyStore").getKeySpec(secret, KeyInfo::class.java)
        require(info.securityLevel in setOf(SECURITY_LEVEL_TRUSTED_ENVIRONMENT, SECURITY_LEVEL_STRONGBOX))
        return KeyPair(store.getCertificate(name).publicKey, secret)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        fun fail() = result.error("denied", "Hardware approval failed", null)
        try {
            val alias = requireNotNull(call.argument<String>("alias"))
            val signer = key(alias, true)
            val agreement = key(alias, false)
            if (call.method == "enroll") {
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
                        if (call.method == "sign") {
                            val signature = requireNotNull(auth.cryptoObject?.signature)
                            signature.update(input)
                            result.success(signature.sign())
                        } else {
                            require(input.size == 65 && input[0].toInt() == 4)
                            val prefix = agreement.public.encoded.dropLast(65).toByteArray()
                            val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(prefix + input))
                            val session = KeyAgreement.getInstance("ECDH", "AndroidKeyStore")
                            session.init(agreement.private)
                            session.doPhase(peer, true)
                            result.success(session.generateSecret())
                        }
                    } catch (_: Exception) { fail() }
                }
            }
            when (call.method) {
                "sign" -> {
                    val signature = Signature.getInstance("SHA256withECDSA")
                    signature.initSign(signer.private)
                    prompt.authenticate(BiometricPrompt.CryptoObject(signature), CancellationSignal(), host.mainExecutor, callback)
                }
                "agree" -> prompt.authenticate(CancellationSignal(), host.mainExecutor, callback)
                else -> result.notImplemented()
            }
        } catch (_: Exception) { fail() }
    }
}
