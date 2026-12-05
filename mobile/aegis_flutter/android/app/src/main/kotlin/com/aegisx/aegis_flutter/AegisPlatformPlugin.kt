package com.aegisx.aegis_flutter

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import android.view.View
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.aegisx.aegis_flutter.url.AndroidIntentUrlExtractor
import com.aegisx.aegis_flutter.vpn.AegisVpnService
import com.aegisx.aegis_flutter.vpn.AegisVpnState
import com.aegisx.aegis_flutter.vpn.DomainBlocklistMatcher
import com.aegisx.aegis_flutter.vpn.VpnEventListener
import com.aegisx.aegis_flutter.vpn.VpnLifecycleStatus
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.util.Arrays
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.sqrt
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AEGIS-X Android Kotlin native bridge (AX-803 to AX-809).
 *
 * Implements only OS-supported capabilities:
 * - FLAG_SECURE + filterTouchesWhenObscured on AEGIS-X views only (AX-805)
 * - BiometricPrompt OS step-up authentication (AX-809)
 * - Android KeyStore wrapping for secret keys (AX-808)
 * - Honest capability reporting (AX-807)
 * - MODEL_UNAVAILABLE when ONNX Runtime / model artifacts are absent (AX-803)
 */
class AegisPlatformPlugin :
    FlutterPlugin,
    MethodChannel.MethodCallHandler,
    ActivityAware,
    PluginRegistry.RequestPermissionsResultListener,
    PluginRegistry.ActivityResultListener,
    EventChannel.StreamHandler {
    private lateinit var channel: MethodChannel
    private lateinit var micStreamChannel: EventChannel
    private lateinit var vpnEventsChannel: EventChannel
    private var appContext: Context? = null
    private var activity: Activity? = null
    private var activityBinding: ActivityPluginBinding? = null
    private val keyPrefsName = "aegis_wrapped_keys"
    private val uiPrefsName = "aegis_ui_prefs"
    private val keystoreAliasPrefix = "aegis_master_"
    @Volatile
    private var pendingQaIntent: Map<String, Any?>? = null
    @Volatile
    private var pendingIncomingUrl: Map<String, Any?>? = null
    @Volatile
    private var dartUiReady: Boolean = false
    private val inferenceExecutor = Executors.newSingleThreadExecutor()
    private val captureExecutor = Executors.newSingleThreadExecutor()

    private val micPermissionCode = 9001
    private val vpnConsentRequestCode = 9002
    private var pendingMicPermResult: MethodChannel.Result? = null
    private var pendingVpnConsentResult: MethodChannel.Result? = null
    @Volatile
    private var micEventSink: EventChannel.EventSink? = null
    @Volatile
    private var vpnEventSink: EventChannel.EventSink? = null
    private val isRecording = AtomicBoolean(false)
    @Volatile
    private var activeRecorder: AudioRecord? = null
    private val captureLock = Any()
    private val capturedBuffer = FloatArray(16000 * 15)
    private var capturedSampleCount = 0
    @Volatile
    private var captureThread: Thread? = null
    @Volatile
    private var onnxEngine: AegisOnnxEngine? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        appContext = binding.applicationContext
        onnxEngine = AegisOnnxEngine(binding.applicationContext)
        channel = MethodChannel(binding.binaryMessenger, "com.aegisx.security/platform")
        channel.setMethodCallHandler(this)
        micStreamChannel = EventChannel(binding.binaryMessenger, "com.aegisx.security/mic_stream")
        micStreamChannel.setStreamHandler(this)
        vpnEventsChannel = EventChannel(binding.binaryMessenger, "com.aegisx.security/vpn_events")
        vpnEventsChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                vpnEventSink = events
                AegisVpnState.setListener(object : VpnEventListener {
                    override fun onVpnEvent(payload: Map<String, Any?>) {
                        activity?.runOnUiThread {
                            vpnEventSink?.success(payload)
                        }
                    }
                })
                events?.success(currentVpnStatusMap())
            }

            override fun onCancel(arguments: Any?) {
                vpnEventSink = null
                AegisVpnState.setListener(null)
            }
        })
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        dartUiReady = false
        cleanupActiveCapture()
        onnxEngine?.close()
        onnxEngine = null
        AegisVpnState.setListener(null)
        vpnEventSink = null
        channel.setMethodCallHandler(null)
        micStreamChannel.setStreamHandler(null)
        vpnEventsChannel.setStreamHandler(null)
        appContext = null
        inferenceExecutor.shutdown()
        captureExecutor.shutdown()
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
        activityBinding = binding
        binding.addRequestPermissionsResultListener(this)
        binding.addActivityResultListener(this)
        applyObscuredTouchProtection(binding.activity)
    }

    override fun onDetachedFromActivity() {
        cleanupActiveCapture()
        onnxEngine?.releaseIdleSessions()
        activityBinding?.removeRequestPermissionsResultListener(this)
        activityBinding?.removeActivityResultListener(this)
        activityBinding = null
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
        activityBinding = binding
        binding.addRequestPermissionsResultListener(this)
        binding.addActivityResultListener(this)
        applyObscuredTouchProtection(binding.activity)
    }

    override fun onDetachedFromActivityForConfigChanges() {
        cleanupActiveCapture()
        activityBinding?.removeRequestPermissionsResultListener(this)
        activityBinding?.removeActivityResultListener(this)
        activityBinding = null
        activity = null
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != vpnConsentRequestCode) return false
        val pending = pendingVpnConsentResult ?: return false
        pendingVpnConsentResult = null
        val granted = resultCode == Activity.RESULT_OK
        AegisVpnState.consentGranted = granted
        Log.i("AEGIS_VPN", "OS VPN consent dialog resultCode=$resultCode granted=$granted")
        pending.success(granted)
        return true
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        micEventSink = events
    }

    override fun onCancel(arguments: Any?) {
        micEventSink = null
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ): Boolean {
        if (requestCode != micPermissionCode) return false
        val pending = pendingMicPermResult ?: return false
        pendingMicPermResult = null
        val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
        pending.success(granted)
        return true
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getPlatformCapabilities" -> result.success(getCapabilitiesMap())
            "setScreenProtection" -> {
                val enabled = call.argument<Boolean>("enabled") ?: true
                result.success(setScreenProtection(enabled))
            }
            "authenticateStepUp" -> {
                val reason = call.argument<String>("localizedReason")
                    ?: "Confirm identity for sensitive action"
                authenticateWithBiometricPrompt(reason, result)
            }
            "storeSecretKey" -> {
                val keyId = call.argument<String>("keyId")
                val b64 = call.argument<String>("base64Key")
                if (keyId.isNullOrBlank() || b64.isNullOrBlank()) {
                    result.error("INVALID_ARGS", "keyId and base64Key are required.", null)
                } else {
                    storeWrappedKey(keyId, b64)
                    result.success(null)
                }
            }
            "readSecretKey" -> {
                val keyId = call.argument<String>("keyId")
                if (keyId.isNullOrBlank()) {
                    result.error("INVALID_ARGS", "keyId is required.", null)
                } else {
                    result.success(readWrappedKey(keyId))
                }
            }
            "deleteSecretKey" -> {
                val keyId = call.argument<String>("keyId")
                if (!keyId.isNullOrBlank()) {
                    deleteWrappedKey(keyId)
                }
                result.success(null)
            }
            "requestMicrophonePermission" -> requestMicrophonePermission(result)
            "startForegroundMicCapture" -> {
                val maxSeconds = (call.argument<Int>("maxDurationSeconds") ?: 8).coerceIn(2, 15)
                startForegroundMicCapture(maxSeconds, result)
            }
            "stopForegroundMicCapture" -> stopForegroundMicCapture(result)
            "runOnDeviceInference" -> {
                val modelId = call.argument<String>("modelId") ?: "unknown"
                val rawSamples = call.argument<List<Number>>("samples") ?: emptyList()
                val enroll = call.argument<Boolean>("enroll") ?: false
                val samples = FloatArray(rawSamples.size) { idx -> rawSamples[idx].toFloat() }
                inferenceExecutor.execute {
                    val engine = onnxEngine
                    var enrolledEmb: FloatArray? = null
                    val res = if (engine != null) {
                        if (modelId == "ecapa_tdnn" && !enroll) {
                            val b64 = readWrappedKey("local_ecapa_template")
                            if (b64 != null) {
                                enrolledEmb = AegisOnnxEngine.decodeEmbeddingBase64(b64)
                            }
                        }
                        val out = engine.runInference(
                            modelId = modelId,
                            samples = samples,
                            enrolledEmbedding = enrolledEmb,
                            enroll = enroll,
                        )
                        if (modelId == "ecapa_tdnn" && enroll && out.available && out.embedding != null) {
                            val encoded = AegisOnnxEngine.encodeEmbeddingBase64(out.embedding)
                            storeWrappedKey("local_ecapa_template", encoded)
                            Arrays.fill(out.embedding, 0.0f)
                        }
                        out
                    } else {
                        OnnxInferenceResult(
                            available = false,
                            status = "MODEL_UNAVAILABLE",
                            score = null,
                            modelVersion = "unavailable",
                            message = "On-device ONNX engine not attached."
                        )
                    }
                    if (enrolledEmb != null) {
                        Arrays.fill(enrolledEmb, 0.0f)
                    }
                    Arrays.fill(samples, 0.0f)
                    Log.i(
                        "AEGIS_ONNX",
                        "model=$modelId enroll=$enroll samples=${samples.size} available=${res.available} status=${res.status} version=${res.modelVersion} score=${res.score} msg=${res.message}"
                    )
                    activity?.runOnUiThread {
                        result.success(res.toMethodMap())
                    }
                }
            }
            "releaseOnDeviceModels" -> {
                inferenceExecutor.execute {
                    onnxEngine?.releaseIdleSessions()
                    activity?.runOnUiThread {
                        result.success(null)
                    }
                }
            }
            "logDiagnostic" -> {
                val tag = call.argument<String>("tag") ?: "AEGIS_APP"
                val level = call.argument<String>("level") ?: "INFO"
                val message = call.argument<String>("message") ?: ""
                when (level.uppercase()) {
                    "ERROR" -> Log.e(tag, message)
                    "WARN" -> Log.w(tag, message)
                    else -> Log.i(tag, message)
                }
                result.success(null)
            }
            "savePreferences" -> {
                val localeCode = call.argument<String>("localeCode") ?: "en"
                val useArabicDigits = call.argument<Boolean>("useArabicIndicDigits") ?: false
                val ctx = activity ?: activityBinding?.activity
                val editor = ctx?.getSharedPreferences(uiPrefsName, Activity.MODE_PRIVATE)?.edit()
                    ?.putString("localeCode", localeCode)
                    ?.putBoolean("useArabicIndicDigits", useArabicDigits)
                if (call.hasArgument("cloudAnalysisConsent")) {
                    val cloudConsent = call.argument<Boolean>("cloudAnalysisConsent")
                    if (cloudConsent != null) {
                        editor?.putBoolean("cloudAnalysisConsent", cloudConsent)
                    }
                }
                if (call.hasArgument("deepUrlInspectionConsent")) {
                    val deepConsent = call.argument<Boolean>("deepUrlInspectionConsent")
                    if (deepConsent != null) {
                        editor?.putBoolean("deepUrlInspectionConsent", deepConsent)
                    }
                }
                editor?.apply()
                result.success(null)
            }
            "loadPreferences" -> {
                val ctx = activity ?: activityBinding?.activity
                val prefs = ctx?.getSharedPreferences(uiPrefsName, Activity.MODE_PRIVATE)
                result.success(
                    mapOf(
                        "localeCode" to (prefs?.getString("localeCode", "en") ?: "en"),
                        "useArabicIndicDigits" to (prefs?.getBoolean("useArabicIndicDigits", false) ?: false),
                        "cloudAnalysisConsent" to (prefs?.getBoolean("cloudAnalysisConsent", false) ?: false),
                        "deepUrlInspectionConsent" to (prefs?.getBoolean("deepUrlInspectionConsent", false) ?: false)
                    )
                )
            }
            "consumePendingQaIntent" -> {
                dartUiReady = true
                val pending = pendingQaIntent
                pendingQaIntent = null
                result.success(pending)
            }
            "consumePendingIncomingUrl" -> {
                dartUiReady = true
                val pending = pendingIncomingUrl
                pendingIncomingUrl = null
                result.success(pending)
            }
            "openUrlInExternalBrowser" -> {
                val target = call.argument<String>("url")
                if (target.isNullOrBlank()) {
                    result.success(false)
                } else {
                    result.success(openInExternalBrowser(target))
                }
            }
            "getVpnStatus" -> result.success(currentVpnStatusMap())
            "requestVpnConsent" -> requestVpnConsent(result)
            "startLocalVpn" -> result.success(startLocalVpnService())
            "stopLocalVpn" -> result.success(stopLocalVpnService())
            "updateVpnBlocklist" -> {
                val domains = call.argument<List<String>>("domains") ?: emptyList()
                DomainBlocklistMatcher.replaceDomains(domains)
                result.success(true)
            }
            else -> result.notImplemented()
        }
    }

    private fun getCapabilitiesMap(): Map<String, String> {
        val act = activity
        val hasMicPerm = act != null && ContextCompat.checkSelfPermission(
            act,
            Manifest.permission.RECORD_AUDIO
        ) == PackageManager.PERMISSION_GRANTED
        val bioStatus = act?.let {
            BiometricManager.from(it).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } ?: BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE

        return mapOf(
            "platformName" to "Android ${Build.VERSION.RELEASE}",
            "screenProtection" to "available",
            "tapjackingProtection" to "available",
            "foregroundMicrophoneCapture" to if (hasMicPerm) "available" else "limited",
            "osBiometricStepUp" to if (bioStatus == BiometricManager.BIOMETRIC_SUCCESS) "available" else "unavailable",
            // Unsupported platform controls are explicitly reported as unavailable:
            "globalMicControl" to "unavailable",
            "crossAppOverlayRemoval" to "unavailable",
            "smsOtpHarvesting" to "unavailable"
        )
    }

    private fun setScreenProtection(enabled: Boolean): Boolean {
        val act = activity ?: return false
        act.runOnUiThread {
            if (enabled) {
                act.window.setFlags(
                    WindowManager.LayoutParams.FLAG_SECURE,
                    WindowManager.LayoutParams.FLAG_SECURE
                )
            } else {
                act.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
        return true
    }

    private fun applyObscuredTouchProtection(act: Activity) {
        val rootView: View = act.window.decorView.rootView
        rootView.filterTouchesWhenObscured = true
    }

    private fun authenticateWithBiometricPrompt(reason: String, result: MethodChannel.Result) {
        val fragmentActivity = activity as? FragmentActivity
        if (fragmentActivity == null) {
            result.success(
                mapOf(
                    "status" to "HARDWARE_UNAVAILABLE",
                    "factorType" to "android_biometric_prompt",
                    "message" to "FragmentActivity unavailable for BiometricPrompt."
                )
            )
            return
        }

        val executor = ContextCompat.getMainExecutor(fragmentActivity)
        val prompt = BiometricPrompt(
            fragmentActivity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                    result.success(
                        mapOf(
                            "status" to "APPROVED",
                            "factorType" to "android_biometric_prompt",
                            "message" to "OS biometric authentication succeeded."
                        )
                    )
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    val mapped = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> "CANCELLED"
                        BiometricPrompt.ERROR_LOCKOUT,
                        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "LOCKED_OUT"
                        BiometricPrompt.ERROR_NO_BIOMETRICS,
                        BiometricPrompt.ERROR_HW_NOT_PRESENT,
                        BiometricPrompt.ERROR_HW_UNAVAILABLE -> "HARDWARE_UNAVAILABLE"
                        else -> "FAILED"
                    }
                    result.success(
                        mapOf(
                            "status" to mapped,
                            "factorType" to "android_biometric_prompt",
                            "message" to errString.toString()
                        )
                    )
                }

                override fun onAuthenticationFailed() {
                    // BiometricPrompt retries automatically until lockout/cancel; do not resolve twice.
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("AEGIS-X Step-Up Verification")
            .setSubtitle(reason)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()

        fragmentActivity.runOnUiThread { prompt.authenticate(promptInfo) }
    }

    private fun getOrCreateMasterKey(alias: String): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun storeWrappedKey(keyId: String, base64Key: String) {
        val ctx = activity ?: appContext ?: return
        val masterKey = getOrCreateMasterKey(keystoreAliasPrefix + keyId)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, masterKey)
        val raw = Base64.decode(base64Key, Base64.NO_WRAP)
        val encrypted = cipher.doFinal(raw)
        val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        val ctB64 = Base64.encodeToString(encrypted, Base64.NO_WRAP)
        ctx.getSharedPreferences(keyPrefsName, Context.MODE_PRIVATE)
            .edit()
            .putString(keyId, "$ivB64:$ctB64")
            .apply()
    }

    private fun readWrappedKey(keyId: String): String? {
        val ctx = activity ?: appContext ?: return null
        val stored = ctx.getSharedPreferences(keyPrefsName, Context.MODE_PRIVATE)
            .getString(keyId, null) ?: return null
        val parts = stored.split(":", limit = 2)
        if (parts.size != 2) return null
        val iv = Base64.decode(parts[0], Base64.NO_WRAP)
        val ct = Base64.decode(parts[1], Base64.NO_WRAP)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val entry = ks.getEntry(keystoreAliasPrefix + keyId, null) as? KeyStore.SecretKeyEntry
            ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, entry.secretKey, GCMParameterSpec(128, iv))
        val plaintext = cipher.doFinal(ct)
        return Base64.encodeToString(plaintext, Base64.NO_WRAP)
    }

    private fun deleteWrappedKey(keyId: String) {
        val ctx = activity ?: appContext
        ctx?.getSharedPreferences(keyPrefsName, Context.MODE_PRIVATE)
            ?.edit()
            ?.remove(keyId)
            ?.apply()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = keystoreAliasPrefix + keyId
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    private fun requestMicrophonePermission(result: MethodChannel.Result) {
        val act = activity
        if (act == null) {
            result.success(false)
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            act,
            Manifest.permission.RECORD_AUDIO
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            result.success(true)
            return
        }
        if (pendingMicPermResult != null) {
            result.error("PERMISSION_IN_PROGRESS", "Microphone permission prompt already active.", null)
            return
        }
        pendingMicPermResult = result
        ActivityCompat.requestPermissions(
            act,
            arrayOf(Manifest.permission.RECORD_AUDIO),
            micPermissionCode
        )
    }

    private fun startForegroundMicCapture(maxDurationSeconds: Int, result: MethodChannel.Result) {
        val act = activity
        if (act == null) {
            result.error("FOREGROUND_REQUIRED", "Visible foreground Activity required for mic capture.", null)
            return
        }
        val hasPerm = ContextCompat.checkSelfPermission(
            act,
            Manifest.permission.RECORD_AUDIO
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasPerm) {
            result.error("PERMISSION_REQUIRED", "RECORD_AUDIO permission must be granted first.", null)
            return
        }
        if (!isRecording.compareAndSet(false, true)) {
            result.error("ACTIVE_SESSION", "A foreground recording session is already active.", null)
            return
        }

        val sampleRate = 16000
        val minBufBytes = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(3200)

        var recorder: AudioRecord? = null
        for (source in intArrayOf(MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC)) {
            val candidate = AudioRecord(
                source,
                sampleRate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                minBufBytes * 2
            )
            if (candidate.state == AudioRecord.STATE_INITIALIZED) {
                recorder = candidate
                break
            }
            candidate.release()
        }

        if (recorder == null) {
            isRecording.set(false)
            result.error("RECORDER_INIT_FAILED", "Unable to initialize AudioRecord at 16 kHz mono.", null)
            return
        }

        synchronized(captureLock) {
            if (capturedSampleCount > 0) {
                Arrays.fill(capturedBuffer, 0, capturedSampleCount, 0.0f)
                capturedSampleCount = 0
            }
        }
        activeRecorder = recorder
        val maxSamples = (sampleRate * maxDurationSeconds).coerceAtMost(capturedBuffer.size)

        try {
            recorder.startRecording()
        } catch (exc: IllegalStateException) {
            isRecording.set(false)
            activeRecorder = null
            recorder.release()
            result.error("RECORDER_START_FAILED", exc.message ?: "AudioRecord start failed.", null)
            return
        }

        val worker = Thread {
            val shortChunk = ShortArray(minBufBytes / 2)
            val startMs = System.currentTimeMillis()
            try {
                while (isRecording.get()) {
                    val readCount = recorder.read(shortChunk, 0, shortChunk.size)
                    if (readCount <= 0) {
                        if (readCount < 0) break
                        continue
                    }
                    var sumSq = 0.0
                    var peak = 0.0
                    var reachedLimit = false
                    synchronized(captureLock) {
                        for (i in 0 until readCount) {
                            if (capturedSampleCount >= maxSamples) {
                                reachedLimit = true
                                break
                            }
                            val norm = (shortChunk[i].toFloat() / 32768.0f).coerceIn(-1.0f, 1.0f)
                            capturedBuffer[capturedSampleCount++] = norm
                            val absV = kotlin.math.abs(norm.toDouble())
                            if (absV > peak) peak = absV
                            sumSq += norm.toDouble() * norm.toDouble()
                        }
                    }
                    Arrays.fill(shortChunk, 0.toShort())
                    val rms = sqrt(sumSq / readCount.toDouble())
                    val elapsedMs = (System.currentTimeMillis() - startMs).toInt()
                    val count = synchronized(captureLock) { capturedSampleCount }
                    activity?.runOnUiThread {
                        micEventSink?.success(
                            mapOf(
                                "state" to "recording",
                                "rms" to rms,
                                "peak" to peak,
                                "elapsedMs" to elapsedMs,
                                "sampleCount" to count
                            )
                        )
                    }
                    if (reachedLimit) {
                        isRecording.set(false)
                        break
                    }
                }
            } finally {
                Arrays.fill(shortChunk, 0.toShort())
                try {
                    if (recorder.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                        recorder.stop()
                    }
                } catch (exc: IllegalStateException) {
                    Log.w("AEGIS_AUDIO", "AudioRecord stop threw IllegalStateException during capture cleanup", exc)
                } finally {
                    recorder.release()
                }
            }
        }
        worker.isDaemon = true
        captureThread = worker
        worker.start()
        result.success(true)
    }

    private fun stopForegroundMicCapture(result: MethodChannel.Result) {
        captureExecutor.execute {
            val wavData = finalizeAndConsumeCapture()
            activity?.runOnUiThread {
                result.success(wavData)
            }
        }
    }

    private fun finalizeAndConsumeCapture(): Map<String, Any> {
        isRecording.set(false)
        val thread = captureThread
        captureThread = null
        try {
            thread?.join(1500)
        } catch (exc: InterruptedException) {
            Log.w("AEGIS_AUDIO", "Audio capture thread join interrupted", exc)
        }
        activeRecorder = null

        val snapshot: FloatArray
        synchronized(captureLock) {
            snapshot = FloatArray(capturedSampleCount)
            if (capturedSampleCount > 0) {
                System.arraycopy(capturedBuffer, 0, snapshot, 0, capturedSampleCount)
                Arrays.fill(capturedBuffer, 0, capturedSampleCount, 0.0f)
                capturedSampleCount = 0
            }
        }

        // Peak-safe normalization (only scales down if DC/clipping; keeps natural amplitude dynamics)
        val pcmBytes = encodeMono16kWavBytes(snapshot)
        Arrays.fill(snapshot, 0.0f)
        val wavB64 = Base64.encodeToString(pcmBytes, Base64.NO_WRAP)
        Arrays.fill(pcmBytes, 0.toByte())

        return mapOf(
            "sampleRateHz" to 16000,
            "channels" to 1,
            "sampleCount" to snapshot.size,
            "wavBase64" to wavB64
        )
    }

    private fun cleanupActiveCapture() {
        isRecording.set(false)
        captureThread?.interrupt()
        captureThread = null
        activeRecorder?.let { rec ->
            try {
                if (rec.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    rec.stop()
                }
            } catch (exc: IllegalStateException) {
                Log.w("AEGIS_AUDIO", "AudioRecord stop threw IllegalStateException during cleanupActiveCapture", exc)
            } finally {
                rec.release()
            }
        }
        activeRecorder = null
        synchronized(captureLock) {
            if (capturedSampleCount > 0) {
                Arrays.fill(capturedBuffer, 0, capturedSampleCount, 0.0f)
                capturedSampleCount = 0
            }
        }
    }

    private fun encodeMono16kWavBytes(samples: FloatArray): ByteArray {
        val sampleRate = 16000
        val dataSize = samples.size * 2
        val header = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN)
        header.put("RIFF".toByteArray(Charsets.US_ASCII))
        header.putInt(36 + dataSize)
        header.put("WAVE".toByteArray(Charsets.US_ASCII))
        header.put("fmt ".toByteArray(Charsets.US_ASCII))
        header.putInt(16) // PCM chunk size
        header.putShort(1.toShort()) // PCM format
        header.putShort(1.toShort()) // mono
        header.putInt(sampleRate)
        header.putInt(sampleRate * 2)
        header.putShort(2.toShort())
        header.putShort(16.toShort())
        header.put("data".toByteArray(Charsets.US_ASCII))
        header.putInt(dataSize)

        val out = ByteArrayOutputStream(44 + dataSize)
        out.write(header.array())
        val pcmBuf = ByteBuffer.allocate(dataSize).order(ByteOrder.LITTLE_ENDIAN)
        for (sample in samples) {
            val clamped = sample.coerceIn(-1.0f, 1.0f)
            pcmBuf.putShort((clamped * 32767.0f).toInt().toShort())
        }
        out.write(pcmBuf.array())
        Arrays.fill(pcmBuf.array(), 0.toByte())
        return out.toByteArray()
    }

    fun handleIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.getBooleanExtra("aegis_intent_consumed", false)) return

        val qaUrl = intent.getStringExtra("aegis_qa_url")
        val qaLocale = intent.getStringExtra("aegis_qa_locale")
        val qaTab = if (intent.hasExtra("aegis_qa_tab")) intent.getIntExtra("aegis_qa_tab", -1) else null
        if (qaUrl != null || qaLocale != null || qaTab != null) {
            val payload = hashMapOf<String, Any?>(
                "url" to qaUrl,
                "locale" to qaLocale,
                "tab" to qaTab
            )
            intent.removeExtra("aegis_qa_url")
            intent.removeExtra("aegis_qa_locale")
            intent.removeExtra("aegis_qa_tab")
            intent.putExtra("aegis_intent_consumed", true)

            Log.i("AEGIS_QA", "handleIntent url=$qaUrl locale=$qaLocale tab=$qaTab dartUiReady=$dartUiReady")
            if (dartUiReady && ::channel.isInitialized) {
                activity?.runOnUiThread {
                    channel.invokeMethod("onQaIntent", payload)
                }
            } else {
                pendingQaIntent = payload
            }
            return
        }

        val extracted = AndroidIntentUrlExtractor.extractFromIntent(intent) ?: return
        intent.putExtra("aegis_intent_consumed", true)
        val payload = hashMapOf<String, Any?>(
            "url" to extracted.rawUrl,
            "source" to extracted.source,
            "referrer" to extracted.referrer
        )
        Log.i("AEGIS_LINK", "handleIntent incoming source=${extracted.source} dartUiReady=$dartUiReady")
        if (dartUiReady && ::channel.isInitialized) {
            activity?.runOnUiThread {
                channel.invokeMethod("onIncomingUrl", payload)
            }
        } else {
            pendingIncomingUrl = payload
        }
    }

    private fun currentVpnStatusMap(): Map<String, Any?> {
        val ctx = activity ?: appContext
        if (ctx != null) {
            val prepared = VpnService.prepare(ctx) == null
            AegisVpnState.consentGranted = prepared
            AegisVpnState.otherVpnActive = isNonAegisVpnActive(ctx)
        }
        return AegisVpnState.toStatusMap()
    }

    private fun isNonAegisVpnActive(ctx: Context): Boolean {
        if (AegisVpnState.status == VpnLifecycleStatus.ACTIVE) return false
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNet = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(activeNet) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    private fun requestVpnConsent(result: MethodChannel.Result) {
        val act = activity
        if (act == null) {
            result.success(false)
            return
        }
        val prepIntent = VpnService.prepare(act)
        if (prepIntent == null) {
            AegisVpnState.consentGranted = true
            result.success(true)
            return
        }
        if (pendingVpnConsentResult != null) {
            result.error("VPN_CONSENT_IN_PROGRESS", "VPN consent dialog already active.", null)
            return
        }
        pendingVpnConsentResult = result
        act.startActivityForResult(prepIntent, vpnConsentRequestCode)
    }

    private fun startLocalVpnService(): Map<String, Any?> {
        val ctx = activity ?: appContext
        if (ctx == null) {
            AegisVpnState.updateStatus(VpnLifecycleStatus.ERROR, error = "CONTEXT_UNAVAILABLE")
            return AegisVpnState.toStatusMap()
        }
        if (VpnService.prepare(ctx) != null) {
            AegisVpnState.consentGranted = false
            AegisVpnState.updateStatus(VpnLifecycleStatus.REVOKED, error = "VPN_CONSENT_REQUIRED")
            return AegisVpnState.toStatusMap()
        }
        AegisVpnState.consentGranted = true
        val svcIntent = Intent(ctx, AegisVpnService::class.java).apply {
            action = AegisVpnService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(svcIntent)
        } else {
            ctx.startService(svcIntent)
        }
        return AegisVpnState.toStatusMap()
    }

    private fun stopLocalVpnService(): Map<String, Any?> {
        val ctx = activity ?: appContext ?: return AegisVpnState.toStatusMap()
        val stopIntent = Intent(ctx, AegisVpnService::class.java).apply {
            action = AegisVpnService.ACTION_STOP
        }
        ctx.startService(stopIntent)
        AegisVpnState.updateStatus(VpnLifecycleStatus.DISCONNECTED)
        return AegisVpnState.toStatusMap()
    }

    private fun openInExternalBrowser(url: String): Boolean {
        val act = activity ?: return false
        return try {
            val parsed = Uri.parse(url)
            val scheme = parsed.scheme?.lowercase()
            if (scheme != "http" && scheme != "https") return false

            val viewIntent = Intent(Intent.ACTION_VIEW, parsed).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
            }
            val pm = act.packageManager
            val candidates = pm.queryIntentActivities(viewIntent, PackageManager.MATCH_DEFAULT_ONLY)
                .filter { it.activityInfo.packageName != act.packageName }

            if (candidates.isEmpty()) {
                Log.w("AEGIS_LINK", "No external browser handler found outside AEGIS-X.")
                return false
            }

            // Pick a dedicated external handler directly when unambiguous, avoiding looping back into AEGIS-X.
            val targetInfo = candidates.first()
            val explicitIntent = Intent(Intent.ACTION_VIEW, parsed).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                setClassName(targetInfo.activityInfo.packageName, targetInfo.activityInfo.name)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            act.startActivity(explicitIntent)
            Log.i("AEGIS_LINK", "Opened confirmed URL via external browser=${targetInfo.activityInfo.packageName}")
            true
        } catch (exc: Exception) {
            Log.e("AEGIS_LINK", "openInExternalBrowser failed", exc)
            false
        }
    }
}
