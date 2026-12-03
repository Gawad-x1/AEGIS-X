package com.aegisx.aegis_flutter

import android.Manifest
import android.content.Context
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.os.Debug
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import java.io.File
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AegisPhase32DeviceAutomationTest {
    @get:Rule
    val micPermissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.RECORD_AUDIO)

    private fun speechLikeWave(numSamples: Int, baseHz: Double = 180.0): FloatArray {
        val out = FloatArray(numSamples)
        for (i in 0 until numSamples) {
            val t = i.toDouble() / 16000.0
            val phase = 2.0 * PI * (baseHz * t + 14.0 * sin(2.0 * PI * 4.5 * t))
            out[i] = (0.40 * sin(phase) + 0.16 * sin(2.0 * phase) + 0.08 * sin(3.0 * phase)).toFloat()
        }
        return out
    }

    private fun percentile(sorted: List<Double>, p: Double): Double {
        if (sorted.isEmpty()) return 0.0
        val idx = (ceil(p * sorted.size).toInt() - 1).coerceIn(0, sorted.size - 1)
        return sorted[idx]
    }

    private fun memKb(): Triple<Int, Long, Long> {
        val info = Debug.MemoryInfo()
        Debug.getMemoryInfo(info)
        val natKb = Debug.getNativeHeapAllocatedSize() / 1024L
        val rt = Runtime.getRuntime()
        val javaKb = (rt.totalMemory() - rt.freeMemory()) / 1024L
        return Triple(info.totalPss, natKb, javaKb)
    }

    @Test
    fun benchmarkN30StableOnDeviceInference() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val ecapaWave = speechLikeWave(32000, baseHz = 185.0)
        val aasistWave = speechLikeWave(64600, baseHz = 210.0)

        val (pssBefore, natBefore, javaBefore) = memKb()
        val engine = AegisOnnxEngine(context, cacheSubdir = "onnx_p32_n30")
        try {
            val tE0 = System.nanoTime()
            val eCold = engine.runInference("ecapa_tdnn", ecapaWave, enroll = true)
            val eColdMs = (System.nanoTime() - tE0) / 1_000_000.0
            assertTrue("ECAPA cold failed: ${eCold.message}", eCold.available)
            val emb = eCold.embedding!!
            assertEquals(192, emb.size)
            assertTrue(emb.all { it.isFinite() })

            val eWarm = mutableListOf<Double>()
            for (i in 0 until 30) {
                val t0 = System.nanoTime()
                val res = engine.runInference("ecapa_tdnn", ecapaWave, enrolledEmbedding = emb)
                val dt = (System.nanoTime() - t0) / 1_000_000.0
                assertTrue(res.available)
                assertEquals("MATCH", res.status)
                assertTrue((res.score ?: 0.0) > 0.999)
                eWarm.add(dt)
            }
            val (pssEcapa, natEcapa, javaEcapa) = memKb()

            val tA0 = System.nanoTime()
            val aCold = engine.runInference("aasist", aasistWave)
            val aColdMs = (System.nanoTime() - tA0) / 1_000_000.0
            assertTrue("AASIST cold failed: ${aCold.message}", aCold.available)

            val aWarm = mutableListOf<Double>()
            for (i in 0 until 30) {
                val t0 = System.nanoTime()
                val res = engine.runInference("aasist", aasistWave)
                val dt = (System.nanoTime() - t0) / 1_000_000.0
                assertTrue(res.available)
                assertTrue(res.score != null && res.score!!.isFinite())
                aWarm.add(dt)
            }
            val (pssAasist, natAasist, javaAasist) = memKb()

            val tSwap0 = System.nanoTime()
            val s1 = engine.runInference("ecapa_tdnn", ecapaWave, enrolledEmbedding = emb)
            val s2 = engine.runInference("aasist", aasistWave)
            val swapMs = (System.nanoTime() - tSwap0) / 1_000_000.0
            assertTrue(s1.available && s2.available)

            engine.releaseIdleSessions()
            System.gc()
            val (pssAfter, natAfter, javaAfter) = memKb()

            val eSorted = eWarm.sorted()
            val aSorted = aWarm.sorted()
            println(
                "AEGIS_P32_BENCH_N30 " +
                    "n=30 " +
                    "ecapaColdMs=${"%.2f".format(eColdMs)} " +
                    "ecapaMinMs=${"%.2f".format(eSorted.first())} " +
                    "ecapaMedMs=${"%.2f".format(percentile(eSorted, 0.50))} " +
                    "ecapaP95Ms=${"%.2f".format(percentile(eSorted, 0.95))} " +
                    "ecapaMaxMs=${"%.2f".format(eSorted.last())} " +
                    "ecapaMeanMs=${"%.2f".format(eWarm.average())} " +
                    "aasistColdMs=${"%.2f".format(aColdMs)} " +
                    "aasistMinMs=${"%.2f".format(aSorted.first())} " +
                    "aasistMedMs=${"%.2f".format(percentile(aSorted, 0.50))} " +
                    "aasistP95Ms=${"%.2f".format(percentile(aSorted, 0.95))} " +
                    "aasistMaxMs=${"%.2f".format(aSorted.last())} " +
                    "aasistMeanMs=${"%.2f".format(aWarm.average())} " +
                    "swapMs=${"%.2f".format(swapMs)} " +
                    "pssBeforeKb=$pssBefore pssEcapaKb=$pssEcapa pssAasistKb=$pssAasist pssAfterKb=$pssAfter " +
                    "nativeBeforeKb=$natBefore nativeEcapaKb=$natEcapa nativeAasistKb=$natAasist nativeAfterKb=$natAfter " +
                    "javaBeforeKb=$javaBefore javaEcapaKb=$javaEcapa javaAasistKb=$javaAasist javaAfterKb=$javaAfter"
            )
            Arrays.fill(emb, 0.0f)
        } finally {
            engine.close()
            File(context.filesDir, "onnx_p32_n30").deleteRecursively()
        }
    }

    private fun storeTestWrapped(
        context: Context,
        prefsName: String,
        keyId: String,
        alias: String,
        b64Plain: String,
    ) {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(alias)) {
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            gen.init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            gen.generateKey()
        }
        val secretKey = (ks.getEntry(alias, null) as KeyStore.SecretKeyEntry).secretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val encrypted = cipher.doFinal(Base64.decode(b64Plain, Base64.NO_WRAP))
        val payload = Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(encrypted, Base64.NO_WRAP)
        assertTrue(context.getSharedPreferences(prefsName, Context.MODE_PRIVATE).edit().putString(keyId, payload).commit())
    }

    private fun readTestWrapped(
        context: Context,
        prefsName: String,
        keyId: String,
        alias: String,
    ): String? {
        val raw = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE).getString(keyId, null)
            ?: return null
        val parts = raw.split(":", limit = 2)
        if (parts.size != 2) return null
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val entry = ks.getEntry(alias, null) as? KeyStore.SecretKeyEntry ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            entry.secretKey as SecretKey,
            GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)),
        )
        return Base64.encodeToString(cipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)), Base64.NO_WRAP)
    }

    @Test
    fun verifyTestNamespaceEnrollmentPersistenceReplaceAndDelete() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // Dedicated test namespace; never touches production "aegis_wrapped_keys" or "aegis_ui_prefs".
        val testPrefsName = "aegis_p32_test_wrapped_keys"
        val testKeyId = "p32_test_ecapa_template"
        val testAlias = "aegis_master_$testKeyId"
        val waveA = speechLikeWave(32000, baseHz = 175.0)
        val waveB = speechLikeWave(32000, baseHz = 365.0)

        val engine1 = AegisOnnxEngine(context, cacheSubdir = "onnx_p32_enroll_1")
        try {
            // 1. Initial missing enrollment returns UNCERTAIN cleanly
            val missingRes = engine1.runInference("ecapa_tdnn", waveA, enrolledEmbedding = null)
            assertTrue(missingRes.available)
            assertEquals("UNCERTAIN", missingRes.status)
            assertNull(missingRes.score)

            // 2. Enroll synthetic Wave A -> encrypt in test KeyStore namespace
            val enrollA = engine1.runInference("ecapa_tdnn", waveA, enroll = true)
            assertTrue(enrollA.available)
            assertEquals("ENROLLED", enrollA.status)
            val b64A = AegisOnnxEngine.encodeEmbeddingBase64(enrollA.embedding!!)
            storeTestWrapped(context, testPrefsName, testKeyId, testAlias, b64A)
            Arrays.fill(enrollA.embedding, 0.0f)
        } finally {
            engine1.close()
            File(context.filesDir, "onnx_p32_enroll_1").deleteRecursively()
        }

        // 3. Simulate app/engine restart with brand-new AegisOnnxEngine instance
        val engine2 = AegisOnnxEngine(context, cacheSubdir = "onnx_p32_enroll_2")
        try {
            val restoredB64 = readTestWrapped(context, testPrefsName, testKeyId, testAlias)
            assertNotNull(restoredB64)
            val restoredEmb = AegisOnnxEngine.decodeEmbeddingBase64(restoredB64!!)!!
            assertEquals(192, restoredEmb.size)
            val verifyAA = engine2.runInference("ecapa_tdnn", waveA, enrolledEmbedding = restoredEmb)
            val verifyBA = engine2.runInference("ecapa_tdnn", waveB, enrolledEmbedding = restoredEmb)
            assertEquals("MATCH", verifyAA.status)
            assertTrue((verifyAA.score ?: 0.0) > 0.999)
            assertTrue((verifyBA.score ?: 1.0) < (verifyAA.score ?: 0.0))

            // 4. Replace enrollment with Wave B
            val enrollB = engine2.runInference("ecapa_tdnn", waveB, enroll = true)
            assertTrue(enrollB.available)
            val b64B = AegisOnnxEngine.encodeEmbeddingBase64(enrollB.embedding!!)
            storeTestWrapped(context, testPrefsName, testKeyId, testAlias, b64B)

            val replacedB64 = readTestWrapped(context, testPrefsName, testKeyId, testAlias)!!
            val replacedEmb = AegisOnnxEngine.decodeEmbeddingBase64(replacedB64)!!
            val verifyBB = engine2.runInference("ecapa_tdnn", waveB, enrolledEmbedding = replacedEmb)
            val verifyAB = engine2.runInference("ecapa_tdnn", waveA, enrolledEmbedding = replacedEmb)
            assertEquals("MATCH", verifyBB.status)
            assertTrue((verifyBB.score ?: 0.0) > 0.999)
            assertTrue((verifyAB.score ?: 1.0) < (verifyBB.score ?: 0.0))

            // 5. Delete test-only key + KeyStore alias -> verified absent
            context.getSharedPreferences(testPrefsName, Context.MODE_PRIVATE).edit().clear().commit()
            File(context.filesDir.parentFile, "shared_prefs/$testPrefsName.xml").delete()
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(testAlias)) ks.deleteEntry(testAlias)
            assertNull(readTestWrapped(context, testPrefsName, testKeyId, testAlias))
            assertFalse(ks.containsAlias(testAlias))

            println(
                "AEGIS_P32_ENROLL_LIFECYCLE verifyAA=${verifyAA.score} verifyBA=${verifyBA.score} " +
                    "verifyBB=${verifyBB.score} verifyAB=${verifyAB.score} deletedVerified=true"
            )
            Arrays.fill(restoredEmb, 0.0f)
            Arrays.fill(enrollB.embedding, 0.0f)
            Arrays.fill(replacedEmb, 0.0f)
        } finally {
            engine2.close()
            File(context.filesDir, "onnx_p32_enroll_2").deleteRecursively()
        }
    }

    @Test
    fun verifySoftwareWaveformTransformsOnDeviceNotPhysicalReplay() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val orig = speechLikeWave(64600, baseHz = 190.0)
        val repeated = orig.copyOf()
        val timeShifted = FloatArray(orig.size)
        val shift = 1920 // 120ms @ 16kHz
        System.arraycopy(orig, 0, timeShifted, shift, orig.size - shift)
        val ampScaled = FloatArray(orig.size) { orig[it] * 0.25f }
        // Simulate 8kHz downsample -> linear upsample back to 16kHz
        val resampled8k = FloatArray(orig.size) { idx ->
            val even = (idx / 2) * 2
            val next = min(even + 2, orig.size - 1)
            if (idx % 2 == 0) orig[even] else 0.5f * (orig[even] + orig[next])
        }
        val rng = Random(42)
        val noisy = FloatArray(orig.size) { idx ->
            (orig[idx] + rng.nextDouble(-0.08, 0.08).toFloat()).coerceIn(-1.0f, 1.0f)
        }

        val engine = AegisOnnxEngine(context, cacheSubdir = "onnx_p32_replay_sw")
        try {
            val enroll = engine.runInference("ecapa_tdnn", orig.copyOfRange(0, 32000), enroll = true)
            assertTrue(enroll.available)
            val emb = enroll.embedding!!

            val cases = listOf(
                "original" to orig,
                "repeated" to repeated,
                "time_shifted_120ms" to timeShifted,
                "scaled_0_25x" to ampScaled,
                "resampled_8k" to resampled8k,
                "noisy_uniform" to noisy,
            )
            val summary = StringBuilder("AEGIS_P32_REPLAY_SW")
            for ((name, sig) in cases) {
                val eRes = engine.runInference("ecapa_tdnn", sig.copyOfRange(0, 32000), enrolledEmbedding = emb)
                val aRes = engine.runInference("aasist", sig)
                assertTrue("ECAPA failed on $name", eRes.available)
                assertTrue("AASIST failed on $name", aRes.available)
                assertTrue(eRes.score != null && eRes.score!!.isFinite())
                assertTrue(aRes.score != null && aRes.score!!.isFinite())
                summary.append(" $name=ecapa:${"%.4f".format(eRes.score)},aasist:${"%.4f".format(aRes.score)}[${aRes.status}]")
            }
            println(summary.toString())
            Arrays.fill(emb, 0.0f)
        } finally {
            engine.close()
            File(context.filesDir, "onnx_p32_replay_sw").deleteRecursively()
        }
    }

    @Test
    fun verifyAudioRecordCancellationAndRecoveryOnHardware() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val sampleRate = 16000
        val minBuf = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(3200)

        // Cycle 1: Start real AudioRecord and cancel early (~250ms) + release cleanly
        var rec1: AudioRecord? = null
        for (src in intArrayOf(MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC)) {
            val cand = AudioRecord(src, sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, minBuf * 2)
            if (cand.state == AudioRecord.STATE_INITIALIZED) {
                rec1 = cand
                break
            }
            cand.release()
        }
        assertNotNull("Expected hardware AudioRecord init #1", rec1)
        rec1!!.startRecording()
        val buf = ShortArray(minBuf / 2)
        val firstRead = rec1.read(buf, 0, buf.size)
        rec1.stop()
        rec1.release()
        Arrays.fill(buf, 0.toShort())

        // Cycle 2: Immediate second AudioRecord acquisition confirms no resource leak/lockup
        var rec2: AudioRecord? = null
        for (src in intArrayOf(MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC)) {
            val cand = AudioRecord(src, sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, minBuf * 2)
            if (cand.state == AudioRecord.STATE_INITIALIZED) {
                rec2 = cand
                break
            }
            cand.release()
        }
        assertNotNull("Expected hardware AudioRecord re-init #2 after cancel", rec2)
        rec2!!.startRecording()
        val secondRead = rec2.read(buf, 0, buf.size)
        rec2.stop()
        rec2.release()
        Arrays.fill(buf, 0.toShort())
        assertTrue(firstRead >= 0 && secondRead >= 0)

        // Unsupported parameters return clean ERROR/UNINITIALIZED instead of crashing process
        val invalidMin = AudioRecord.getMinBufferSize(
            -1,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        )
        assertTrue(invalidMin <= 0)

        val audioExts = setOf("wav", "pcm", "m4a", "aac", "mp3", "ogg", "flac")
        val leftovers = listOf(context.filesDir, context.cacheDir).flatMap { root ->
            root.walkTopDown().filter { it.isFile && audioExts.contains(it.extension.lowercase()) }.toList()
        }
        assertEquals(0, leftovers.size)
        println("AEGIS_P32_AUDIO_LIFECYCLE firstRead=$firstRead secondRead=$secondRead invalidMin=$invalidMin leftovers=0")
    }
}
