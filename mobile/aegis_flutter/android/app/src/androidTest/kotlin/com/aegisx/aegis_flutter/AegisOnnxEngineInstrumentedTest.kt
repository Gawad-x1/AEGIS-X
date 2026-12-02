package com.aegisx.aegis_flutter

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.sin
import kotlin.math.sqrt
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AegisOnnxEngineInstrumentedTest {

    private fun sineWave(freqHz: Double, numSamples: Int, sampleRate: Int = 16000, amp: Double = 0.25): FloatArray {
        return FloatArray(numSamples) { i ->
            val t = i.toDouble() / sampleRate.toDouble()
            (amp * sin(2.0 * PI * freqHz * t)).toFloat()
        }
    }

    private fun fmSpeakerWave(numSamples: Int, sampleRate: Int = 16000): FloatArray {
        return FloatArray(numSamples) { i ->
            val t = i.toDouble() / sampleRate.toDouble()
            val phase = 2.0 * PI * (420.0 * t - (280.0 / (2.0 * PI * 7.0)) * kotlin.math.cos(2.0 * PI * 7.0 * t))
            (0.25 * sin(phase) + 0.15 * sin(2.0 * PI * 1650.0 * t)).toFloat()
        }
    }

    @Test
    fun verifyEcapaAndAasistLoadRunAndMatchPythonParity() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val engine = AegisOnnxEngine(context)

        try {
            // 1. ECAPA-TDNN deterministic 2.0s 180Hz waveform -> [1, 80, 201] fbank -> [1, 192] embedding
            val wavEcapa = sineWave(freqHz = 180.0, numSamples = 32000)
            val (fbank, nFrames) = engine.computeSpeechBrainFbank(wavEcapa)
            assertEquals("Expected 201 fbank frames for 32000 samples", 201, nFrames)
            assertEquals("Expected 80 * 201 fbank values", 80 * 201, fbank.size)

            val expectedFbankHead = floatArrayOf(
                31.206493f,
                8.570453f,
                -0.8162994f,
                -0.81632805f,
                1.2311745f,
            )
            var maxFbankDiff = 0.0f
            for (k in expectedFbankHead.indices) {
                maxFbankDiff = max(maxFbankDiff, abs(fbank[k] - expectedFbankHead[k]))
            }
            println("AEGIS_ANDROID_PARITY ECAPA_FBANK_MAX_DIFF=$maxFbankDiff")
            assertTrue("Fbank preprocessing parity diff=$maxFbankDiff exceeded 5e-2", maxFbankDiff < 5e-2f)

            val enrollOut = engine.runInference("ecapa_tdnn", wavEcapa, enroll = true)
            assertTrue("ECAPA enroll should succeed: ${enrollOut.message}", enrollOut.available)
            assertEquals("ENROLLED", enrollOut.status)
            assertArrayEquals(longArrayOf(1L, 80L, 201L), enrollOut.inputShape)
            assertArrayEquals(longArrayOf(1L, 192L), enrollOut.outputShape)

            val emb = enrollOut.embedding!!
            val norm = sqrt(emb.sumOf { (it * it).toDouble() })
            assertEquals("L2 norm must be 1.0", 1.0, norm, 1e-3)

            // Rich harmonic speech-like wave across all 192 ECAPA embedding dims against exact Python PyTorch reference
            val richWave = FloatArray(32000) { i ->
                val t = i.toDouble() / 16000.0
                var s = 0.0
                for (h in 1..19) {
                    s += (0.25 / h) * sin(2.0 * PI * 135.0 * h * t)
                }
                s.toFloat()
            }
            val (richFb, richFrames) = engine.computeSpeechBrainFbank(richWave)
            val fbLow = FloatArray(8) { m -> richFb[m * richFrames + 100] }
            val fbHigh = FloatArray(10) { i -> richFb[(70 + i) * richFrames + 100] }
            println("AEGIS_ANDROID_PARITY RICH_FBANK_F100_LOW=${fbLow.joinToString(",")}")
            println("AEGIS_ANDROID_PARITY RICH_FBANK_F100_HIGH=${fbHigh.joinToString(",")}")

            val richOut = engine.runInference("ecapa_tdnn", richWave, enroll = true)
            assertTrue("ECAPA rich wave should succeed: ${richOut.message}", richOut.available)
            val pyRichEmb = floatArrayOf(
                0.0838016f,0.0174085f,-0.0651267f,-0.0640199f,0.0073184f,0.0142723f,0.0170701f,-0.0367207f,
                -0.0424592f,0.1114511f,-0.0101638f,0.0516520f,-0.0545923f,0.0610927f,0.0709774f,-0.0177482f,
                0.2239715f,0.0619005f,0.1081066f,0.0755264f,-0.0171654f,0.1232795f,0.0563382f,0.1343455f,
                0.0615767f,0.0148583f,-0.0738111f,-0.0027679f,0.1093252f,0.0995320f,0.0081077f,0.0655992f,
                0.0134755f,-0.0267819f,-0.1950209f,0.0341006f,-0.0182594f,-0.0007773f,0.0833943f,-0.0092129f,
                0.0459551f,0.0586940f,0.0336824f,-0.1271919f,0.1624186f,0.0052564f,-0.0353921f,0.0618243f,
                -0.0037604f,0.1317252f,-0.0466167f,-0.0639219f,-0.0478644f,0.1248840f,-0.0176950f,0.0259684f,
                -0.0241137f,0.0999011f,-0.0208521f,-0.0380096f,0.0217069f,-0.0189942f,-0.0096931f,-0.0222997f,
                0.0181051f,-0.0230847f,0.0314313f,-0.1119970f,0.1064341f,-0.0036180f,0.1467197f,0.0684937f,
                0.0202297f,-0.0653133f,-0.0362844f,0.0426933f,-0.0173261f,0.0349377f,-0.0849421f,0.0331546f,
                0.1148032f,0.1238263f,0.0763933f,-0.0239393f,-0.0503988f,0.0540232f,0.0908427f,-0.0809930f,
                -0.0562149f,0.0703000f,-0.1158061f,-0.1281061f,-0.0258743f,0.2278556f,-0.0747018f,0.0295402f,
                0.0116851f,0.0355801f,0.0314890f,-0.0124888f,-0.0839923f,0.0306208f,-0.0704652f,0.0763548f,
                0.1017345f,-0.0164939f,0.0963598f,-0.0208644f,0.0349620f,0.0540253f,-0.1181350f,0.1025488f,
                0.0337263f,-0.0863346f,-0.0226289f,-0.0481899f,-0.0458959f,-0.1505414f,-0.0871485f,-0.1448067f,
                0.0520851f,0.0996298f,-0.0210902f,-0.1068613f,0.0602836f,-0.0153678f,-0.0260900f,-0.0310093f,
                -0.0466536f,0.1168834f,0.1026428f,0.0301627f,-0.0035708f,-0.0981622f,-0.0761255f,-0.1011031f,
                0.0128979f,-0.0211600f,0.0306342f,0.0136040f,-0.0769649f,0.0778532f,0.0742893f,0.0267578f,
                -0.0003682f,-0.0304355f,-0.0543802f,-0.0026984f,0.0934359f,0.0099098f,-0.0522799f,0.0511100f,
                -0.0214458f,-0.1509167f,0.0980005f,-0.0380539f,0.0127835f,-0.0855407f,-0.0339228f,-0.0348931f,
                -0.0796560f,0.0180832f,0.0472571f,0.0357810f,0.0477331f,0.0654923f,-0.0331144f,-0.0304934f,
                -0.0983947f,0.0396783f,0.0208103f,-0.0487788f,-0.0939992f,-0.0510406f,0.0724479f,-0.0323025f,
                0.1036823f,0.0972318f,0.0129171f,-0.0642689f,0.0305679f,0.0254699f,-0.0201297f,-0.0444314f,
                0.0644993f,-0.0321144f,-0.0892232f,-0.0557309f,0.0382001f,0.1234395f,-0.1280259f,-0.0327280f,
            )
            val richEmb = richOut.embedding!!
            var richMaxDiff = 0.0f
            var richDot = 0.0
            for (k in 0 until 192) {
                richMaxDiff = max(richMaxDiff, abs(richEmb[k] - pyRichEmb[k]))
                richDot += richEmb[k] * pyRichEmb[k]
            }
            println("AEGIS_ANDROID_PARITY ECAPA_RICH_192D_COS_SIM=$richDot MAX_ABS_DIFF=$richMaxDiff msg=${richOut.message}")
            println("AEGIS_ANDROID_PARITY ECAPA_RICH_EMB_HEAD=${richEmb.take(6).joinToString(",")}")

            // Run AASIST diagnostics BEFORE asserting on ECAPA parity so both telemetry lines are captured
            val wavAasist = sineWave(freqHz = 210.0, numSamples = 64600)
            val aasistOut = engine.runInference("aasist", wavAasist)
            assertTrue("AASIST inference should succeed: ${aasistOut.message}", aasistOut.available)
            assertEquals("SPOOF_SUSPECTED", aasistOut.status)
            assertArrayEquals(longArrayOf(1L, 1L, 64600L), aasistOut.inputShape)
            assertArrayEquals(longArrayOf(1L, 2L), aasistOut.outputShape)

            val logits = aasistOut.rawLogits!!
            val pyLogits = floatArrayOf(-5.17971277f, 4.51223421f)
            val logitDiff0 = abs(logits[0] - pyLogits[0])
            val logitDiff1 = abs(logits[1] - pyLogits[1])
            val spoofProbDiff = abs((aasistOut.score ?: 0.0) - 0.9999382495880127)
            println(
                "AEGIS_ANDROID_PARITY AASIST_LOGITS=[${logits[0]}, ${logits[1]}] " +
                    "LOGIT_DIFFS=[$logitDiff0, $logitDiff1] SPOOF_PROB=${aasistOut.score} " +
                    "PROB_DIFF=$spoofProbDiff msg=${aasistOut.message}"
            )
            assertTrue("AASIST logit0 diff=$logitDiff0", logitDiff0 < 1e-4f)
            assertTrue("AASIST logit1 diff=$logitDiff1", logitDiff1 < 1e-4f)
            assertTrue("AASIST spoof_prob diff=$spoofProbDiff", spoofProbDiff < 1e-5)

            assertTrue("ECAPA rich 192-D cosine vs Python=$richDot < 0.9999", richDot > 0.9999)
            assertTrue("ECAPA rich max abs diff=$richMaxDiff >= 2e-3", richMaxDiff < 2e-3f)

            // Pure sine 180Hz embedding parity after Double DFT precision fix
            val pyEmbHead = floatArrayOf(
                0.0268238f,
                0.0670697f,
                -0.0268634f,
                -0.0483025f,
                -0.0048432f,
                0.0351382f,
            )
            var maxEmbHeadDiff = 0.0f
            for (k in pyEmbHead.indices) {
                maxEmbHeadDiff = max(maxEmbHeadDiff, abs(emb[k] - pyEmbHead[k]))
            }
            println("AEGIS_ANDROID_PARITY ECAPA_SINE_EMB_HEAD_MAX_DIFF=$maxEmbHeadDiff msg=${enrollOut.message}")
            assertTrue("ECAPA sine embedding parity diff=$maxEmbHeadDiff exceeded 1e-2", maxEmbHeadDiff < 1e-2f)

            // Same speaker verify -> MATCH with similarity ~1.0; different speaker FM wave -> lower similarity
            val sameVerify = engine.runInference("ecapa_tdnn", wavEcapa, enrolledEmbedding = emb)
            assertTrue(sameVerify.available)
            assertEquals("MATCH", sameVerify.status)
            assertTrue("Same audio cosine should be > 0.99", (sameVerify.score ?: 0.0) > 0.99)

            val diffWave = fmSpeakerWave(32000)
            val diffVerify = engine.runInference("ecapa_tdnn", diffWave, enrolledEmbedding = emb)
            assertTrue(diffVerify.available)
            println("AEGIS_ANDROID_PARITY ECAPA_SAME_SIM=${sameVerify.score} DIFF_SIM=${diffVerify.score} DIFF_STATUS=${diffVerify.status}")
            assertTrue(
                "Different complex speaker wave must score below same-speaker match",
                (diffVerify.score ?: 1.0) < 0.35
            )
        } finally {
            engine.close()
        }
    }

    @Test
    fun verifyMissingAndCorruptModelsReturnModelUnavailable() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dummyWave = sineWave(freqHz = 180.0, numSamples = 64600)

        // 1. Missing model asset directory
        val missingEngine = AegisOnnxEngine(
            context = context,
            assetSubdir = "nonexistent_models_dir",
            cacheSubdir = "onnx_missing_test",
        )
        File(context.filesDir, "onnx_missing_test").deleteRecursively()
        val missingEcapa = missingEngine.runInference("ecapa_tdnn", dummyWave)
        val missingAasist = missingEngine.runInference("aasist", dummyWave)
        assertFalse(missingEcapa.available)
        assertEquals("MODEL_UNAVAILABLE", missingEcapa.status)
        assertNull(missingEcapa.score)
        assertFalse(missingAasist.available)
        assertEquals("MODEL_UNAVAILABLE", missingAasist.status)
        assertNull(missingAasist.score)
        missingEngine.close()

        // 2. Corrupt ONNX payload in cache directory
        val corruptCacheName = "onnx_corrupt_test"
        val corruptDir = File(context.filesDir, corruptCacheName)
        corruptDir.deleteRecursively()
        corruptDir.mkdirs()
        File(corruptDir, "ecapa_tdnn.onnx").writeBytes("CORRUPT_ONNX_HEADER".toByteArray())
        File(corruptDir, "aasist.onnx").writeBytes("BAD_BYTES".toByteArray())

        val corruptEngine = AegisOnnxEngine(
            context = context,
            assetSubdir = "models",
            cacheSubdir = corruptCacheName,
        )
        val corruptEcapa = corruptEngine.runInference("ecapa_tdnn", dummyWave)
        val corruptAasist = corruptEngine.runInference("aasist", dummyWave)
        assertFalse(corruptEcapa.available)
        assertEquals("MODEL_UNAVAILABLE", corruptEcapa.status)
        assertNull(corruptEcapa.score)
        assertFalse(corruptAasist.available)
        assertEquals("MODEL_UNAVAILABLE", corruptAasist.status)
        assertNull(corruptAasist.score)
        corruptEngine.close()
        corruptDir.deleteRecursively()
    }
}
