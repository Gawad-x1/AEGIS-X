package com.aegisx.aegis_flutter

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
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
import kotlin.math.sin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AegisPhase31DeviceValidationInstrumentedTest {
    @get:Rule
    val micPermissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.RECORD_AUDIO)

    private fun richWave(numSamples: Int, baseHz: Double = 180.0): FloatArray {
        val out = FloatArray(numSamples)
        for (i in 0 until numSamples) {
            val t = i.toDouble() / 16000.0
            val phase = 2.0 * PI * (baseHz * t + 12.0 * sin(2.0 * PI * 4.0 * t))
            out[i] = (0.42 * sin(phase) + 0.18 * sin(3.0 * phase)).toFloat()
        }
        return out
    }

    private fun percentile(sorted: List<Double>, p: Double): Double {
        if (sorted.isEmpty()) return 0.0
        val idx = (ceil(p * sorted.size).toInt() - 1).coerceIn(0, sorted.size - 1)
        return sorted[idx]
    }

    private fun memorySnapshotKb(): Triple<Int, Long, Long> {
        val memInfo = Debug.MemoryInfo()
        Debug.getMemoryInfo(memInfo)
        val nativeKb = Debug.getNativeHeapAllocatedSize() / 1024L
        val rt = Runtime.getRuntime()
        val javaUsedKb = (rt.totalMemory() - rt.freeMemory()) / 1024L
        return Triple(memInfo.totalPss, nativeKb, javaUsedKb)
    }

    @Test
    fun benchmarkRepeatedOnDeviceOnnxLatencyAndMemory() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val ecapaWave = richWave(32000, baseHz = 180.0)
        val aasistWave = richWave(64600, baseHz = 210.0)

        val (pssBefore, natBefore, javaBefore) = memorySnapshotKb()
        val engine = AegisOnnxEngine(context, cacheSubdir = "onnx_p31_bench")
        try {
            // Cold loads (includes asset copy if first time + ORT session creation + 1st inference)
            val tEcapaCold0 = System.nanoTime()
            val ecapaCold = engine.runInference("ecapa_tdnn", ecapaWave, enroll = true)
            val ecapaColdMs = (System.nanoTime() - tEcapaCold0) / 1_000_000.0
            assertTrue("ECAPA cold inference failed: ${ecapaCold.message}", ecapaCold.available)
            val enrolled = ecapaCold.embedding!!

            val ecapaWarmMs = mutableListOf<Double>()
            for (i in 0 until 10) {
                val t0 = System.nanoTime()
                val res = engine.runInference("ecapa_tdnn", ecapaWave, enrolledEmbedding = enrolled)
                val dt = (System.nanoTime() - t0) / 1_000_000.0
                assertTrue(res.available)
                assertEquals("MATCH", res.status)
                ecapaWarmMs.add(dt)
            }
            val (pssEcapa, natEcapa, javaEcapa) = memorySnapshotKb()

            // Switch to AASIST (1-session LRU eviction + ORT session creation + 1st inference)
            val tAasistCold0 = System.nanoTime()
            val aasistCold = engine.runInference("aasist", aasistWave)
            val aasistColdMs = (System.nanoTime() - tAasistCold0) / 1_000_000.0
            assertTrue("AASIST cold inference failed: ${aasistCold.message}", aasistCold.available)

            val aasistWarmMs = mutableListOf<Double>()
            for (i in 0 until 10) {
                val t0 = System.nanoTime()
                val res = engine.runInference("aasist", aasistWave)
                val dt = (System.nanoTime() - t0) / 1_000_000.0
                assertTrue(res.available)
                aasistWarmMs.add(dt)
            }
            val (pssAasist, natAasist, javaAasist) = memorySnapshotKb()

            // Sequential dual-model swap (simulates sequential voice check pipeline)
            val tSwap0 = System.nanoTime()
            val swapEcapa = engine.runInference("ecapa_tdnn", ecapaWave, enrolledEmbedding = enrolled)
            val swapAasist = engine.runInference("aasist", aasistWave)
            val swapTotalMs = (System.nanoTime() - tSwap0) / 1_000_000.0
            assertTrue(swapEcapa.available && swapAasist.available)

            engine.releaseIdleSessions()
            System.gc()
            val (pssAfterRelease, natAfterRelease, javaAfterRelease) = memorySnapshotKb()

            val eSorted = ecapaWarmMs.sorted()
            val aSorted = aasistWarmMs.sorted()
            println(
                "AEGIS_P31_BENCH " +
                    "ecapaColdMs=${"%.2f".format(ecapaColdMs)} " +
                    "ecapaWarmMinMs=${"%.2f".format(eSorted.first())} " +
                    "ecapaWarmMedMs=${"%.2f".format(percentile(eSorted, 0.50))} " +
                    "ecapaWarmP95Ms=${"%.2f".format(percentile(eSorted, 0.95))} " +
                    "ecapaWarmMaxMs=${"%.2f".format(eSorted.last())} " +
                    "ecapaWarmMeanMs=${"%.2f".format(ecapaWarmMs.average())} " +
                    "aasistColdMs=${"%.2f".format(aasistColdMs)} " +
                    "aasistWarmMinMs=${"%.2f".format(aSorted.first())} " +
                    "aasistWarmMedMs=${"%.2f".format(percentile(aSorted, 0.50))} " +
                    "aasistWarmP95Ms=${"%.2f".format(percentile(aSorted, 0.95))} " +
                    "aasistWarmMaxMs=${"%.2f".format(aSorted.last())} " +
                    "aasistWarmMeanMs=${"%.2f".format(aasistWarmMs.average())} " +
                    "sequentialSwapBothMs=${"%.2f".format(swapTotalMs)} " +
                    "pssBeforeKb=$pssBefore pssEcapaKb=$pssEcapa pssAasistKb=$pssAasist pssAfterReleaseKb=$pssAfterRelease " +
                    "nativeBeforeKb=$natBefore nativeEcapaKb=$natEcapa nativeAasistKb=$natAasist nativeAfterReleaseKb=$natAfterRelease " +
                    "javaBeforeKb=$javaBefore javaEcapaKb=$javaEcapa javaAasistKb=$javaAasist javaAfterReleaseKb=$javaAfterRelease"
            )
            Arrays.fill(enrolled, 0.0f)
        } finally {
            engine.close()
            File(context.filesDir, "onnx_p31_bench").deleteRecursively()
        }
    }

    @Test
    fun verifyManifestAllowBackupDisabledAndKeyStoreLifecycle() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val flags = context.applicationInfo.flags
        val allowBackupEnabled = (flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        println("AEGIS_P31_SECURITY allowBackupEnabled=$allowBackupEnabled")
        assertFalse("ALLOW_BACKUP must be false in AndroidManifest", allowBackupEnabled)

        val engine = AegisOnnxEngine(context, cacheSubdir = "onnx_p31_ks")
        val prefsName = "aegis_wrapped_keys"
        val keyId = "p31_test_ecapa_template"
        val alias = "aegis_master_$keyId"
        try {
            val enrollWave = richWave(32000, baseHz = 180.0)
            val otherWave = richWave(32000, baseHz = 360.0)
            val out = engine.runInference("ecapa_tdnn", enrollWave, enroll = true)
            assertTrue(out.available)
            val emb = out.embedding!!
            val encodedB64 = AegisOnnxEngine.encodeEmbeddingBase64(emb)

            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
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
            val secretKey = gen.generateKey()

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val encrypted = cipher.doFinal(Base64.decode(encodedB64, Base64.NO_WRAP))
            val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
            val ctB64 = Base64.encodeToString(encrypted, Base64.NO_WRAP)
            val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            assertTrue(prefs.edit().putString(keyId, "$ivB64:$ctB64").commit())

            // Reload from SharedPreferences + AndroidKeyStore
            val stored = prefs.getString(keyId, null)!!
            assertFalse(stored.contains(encodedB64))
            val parts = stored.split(":", limit = 2)
            val entry = ks.getEntry(alias, null) as KeyStore.SecretKeyEntry
            val decCipher = Cipher.getInstance("AES/GCM/NoPadding")
            decCipher.init(
                Cipher.DECRYPT_MODE,
                entry.secretKey as SecretKey,
                GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)),
            )
            val unwrappedB64 = Base64.encodeToString(
                decCipher.doFinal(Base64.decode(parts[1], Base64.NO_WRAP)),
                Base64.NO_WRAP,
            )
            val unwrappedEmb = AegisOnnxEngine.decodeEmbeddingBase64(unwrappedB64)!!
            assertEquals(192, unwrappedEmb.size)

            val verifySame = engine.runInference("ecapa_tdnn", enrollWave, enrolledEmbedding = unwrappedEmb)
            val verifyDiff = engine.runInference("ecapa_tdnn", otherWave, enrolledEmbedding = unwrappedEmb)
            assertEquals("MATCH", verifySame.status)
            assertTrue((verifySame.score ?: 0.0) > 0.99)
            assertTrue((verifyDiff.score ?: 1.0) < 0.50)

            // Secure delete
            assertTrue(prefs.edit().remove(keyId).commit())
            ks.deleteEntry(alias)
            assertNull(prefs.getString(keyId, null))
            assertFalse(ks.containsAlias(alias))
            println(
                "AEGIS_P31_KEYSTORE wrappedLen=${stored.length} sameSim=${verifySame.score} " +
                    "diffSim=${verifyDiff.score} deletedVerified=true"
            )
            Arrays.fill(emb, 0.0f)
            Arrays.fill(unwrappedEmb, 0.0f)
        } finally {
            engine.close()
            File(context.filesDir, "onnx_p31_ks").deleteRecursively()
        }
    }

    @Test
    fun verifyIndependentModelFailureIsolationAndEdgeInputs() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val wave = richWave(64600, baseHz = 210.0)

        // Case A: ECAPA corrupt, AASIST valid -> AASIST still succeeds
        val dirA = File(context.filesDir, "onnx_p31_iso_a").apply { deleteRecursively(); mkdirs() }
        File(dirA, "ecapa_tdnn.onnx").writeBytes("CORRUPT_ECAPA".toByteArray())
        context.assets.open("models/aasist.onnx").use { inp ->
            File(dirA, "aasist.onnx").outputStream().use { out -> inp.copyTo(out) }
        }
        val engineA = AegisOnnxEngine(context, assetSubdir = "models", cacheSubdir = "onnx_p31_iso_a")
        try {
            val ecapaFail = engineA.runInference("ecapa_tdnn", wave)
            val aasistOk = engineA.runInference("aasist", wave)
            assertFalse(ecapaFail.available)
            assertEquals("MODEL_UNAVAILABLE", ecapaFail.status)
            assertTrue("AASIST should remain available when ECAPA fails", aasistOk.available)
            assertEquals("SPOOF_SUSPECTED", aasistOk.status)
        } finally {
            engineA.close()
            dirA.deleteRecursively()
        }

        // Case B: AASIST corrupt, ECAPA valid -> ECAPA still succeeds
        val dirB = File(context.filesDir, "onnx_p31_iso_b").apply { deleteRecursively(); mkdirs() }
        File(dirB, "aasist.onnx").writeBytes("CORRUPT_AASIST".toByteArray())
        context.assets.open("models/ecapa_tdnn.onnx").use { inp ->
            File(dirB, "ecapa_tdnn.onnx").outputStream().use { out -> inp.copyTo(out) }
        }
        val engineB = AegisOnnxEngine(context, assetSubdir = "models", cacheSubdir = "onnx_p31_iso_b")
        try {
            val aasistFail = engineB.runInference("aasist", wave)
            val ecapaOk = engineB.runInference("ecapa_tdnn", wave, enroll = true)
            assertFalse(aasistFail.available)
            assertEquals("MODEL_UNAVAILABLE", aasistFail.status)
            assertTrue("ECAPA should remain available when AASIST fails", ecapaOk.available)
            assertEquals("ENROLLED", ecapaOk.status)
        } finally {
            engineB.close()
            dirB.deleteRecursively()
        }

        // Edge inputs: empty, short <400, silence, extreme out-of-range
        val edgeEngine = AegisOnnxEngine(context, cacheSubdir = "onnx_p31_edge")
        try {
            val emptyEcapa = edgeEngine.runInference("ecapa_tdnn", FloatArray(0))
            val shortEcapa = edgeEngine.runInference("ecapa_tdnn", FloatArray(200))
            val silenceAasist = edgeEngine.runInference("aasist", FloatArray(64600))
            val clippedAasist = edgeEngine.runInference("aasist", FloatArray(64600) { if (it % 2 == 0) 2.5f else -2.5f })
            assertFalse(emptyEcapa.available)
            assertEquals("UNCERTAIN", shortEcapa.status)
            assertTrue(silenceAasist.available)
            assertTrue(clippedAasist.available)
            println(
                "AEGIS_P31_ISOLATION_EDGE emptyEcapa=${emptyEcapa.status} shortEcapa=${shortEcapa.status} " +
                    "silenceAasist=${silenceAasist.score} clippedAasist=${clippedAasist.score}"
            )
        } finally {
            edgeEngine.close()
            File(context.filesDir, "onnx_p31_edge").deleteRecursively()
        }
    }

    @Test
    fun verifyMicrophoneLeavesNoPersistedAudioFiles() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val sampleRate = 16000
        val minBuf = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(3200)
        var recorder: AudioRecord? = null
        for (src in intArrayOf(MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC)) {
            val cand = AudioRecord(src, sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, minBuf * 2)
            if (cand.state == AudioRecord.STATE_INITIALIZED) {
                recorder = cand
                break
            }
            cand.release()
        }
        assertNotNull(recorder)
        val rec = recorder!!
        val chunk = ShortArray(minBuf / 2)
        var total = 0
        rec.startRecording()
        val tEnd = System.currentTimeMillis() + 1200L
        while (System.currentTimeMillis() < tEnd) {
            val r = rec.read(chunk, 0, chunk.size)
            if (r > 0) total += r
        }
        rec.stop()
        rec.release()
        Arrays.fill(chunk, 0.toShort())
        assertTrue(total >= 12000)

        val audioExts = setOf("wav", "pcm", "m4a", "aac", "mp3", "ogg", "flac")
        val leftovers = listOf(context.filesDir, context.cacheDir).flatMap { root ->
            root.walkTopDown().filter { it.isFile && audioExts.contains(it.extension.lowercase()) }.map { it.name }.toList()
        }
        println("AEGIS_P31_AUDIO_HYGIENE samplesRead=$total leftoverAudioFiles=${leftovers.size}")
        assertEquals(0, leftovers.size)
    }
}
