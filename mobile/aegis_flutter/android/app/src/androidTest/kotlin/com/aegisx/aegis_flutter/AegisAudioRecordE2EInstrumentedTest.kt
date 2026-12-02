package com.aegisx.aegis_flutter

import android.Manifest
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Arrays
import kotlin.math.sqrt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * End-to-end Android AudioRecord -> PCM16 -> Normalization -> ONNX ECAPA + AASIST test (TASK 1).
 *
 * NOTE: On Android Emulator (Pixel_10_Pro AVD), AudioRecord captures the emulator's virtual
 * microphone HAL stream rather than a physical handset microphone with live human speech.
 */
@RunWith(AndroidJUnit4::class)
class AegisAudioRecordE2EInstrumentedTest {

    @get:Rule
    val micPermissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.RECORD_AUDIO)

    @Test
    fun verifyLiveAudioRecordCapturePreprocessAndOnnxInference() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val sampleRate = 16000
        val minBuf = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT
        ).coerceAtLeast(3200)

        var recorder: AudioRecord? = null
        for (src in intArrayOf(MediaRecorder.AudioSource.VOICE_RECOGNITION, MediaRecorder.AudioSource.MIC)) {
            val cand = AudioRecord(
                src,
                sampleRate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                minBuf * 2
            )
            if (cand.state == AudioRecord.STATE_INITIALIZED) {
                recorder = cand
                break
            }
            cand.release()
        }
        assertTrue("AudioRecord failed to initialize at 16kHz mono PCM16", recorder != null)
        val rec = recorder!!

        val targetSamples = 16000 * 2 // 2.0 seconds
        val captured = ArrayList<Float>(targetSamples + 1024)
        val chunk = ShortArray(minBuf / 2)

        try {
            rec.startRecording()
            val deadlineNs = System.nanoTime() + 6_000_000_000L
            while (captured.size < targetSamples && System.nanoTime() < deadlineNs) {
                val n = rec.read(chunk, 0, chunk.size)
                if (n > 0) {
                    for (i in 0 until n) {
                        val norm = (chunk[i].toFloat() / 32768.0f).coerceIn(-1.0f, 1.0f)
                        captured.add(norm)
                        if (captured.size >= targetSamples) break
                    }
                    Arrays.fill(chunk, 0.toShort())
                }
            }
        } finally {
            try {
                if (rec.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    rec.stop()
                }
            } finally {
                rec.release()
            }
        }

        assertTrue("Captured too few live AudioRecord samples: ${captured.size}", captured.size >= 16000)

        val floatSamples = FloatArray(captured.size) { idx -> captured[idx] }
        captured.clear()

        // Verify normalization range [-1.0, 1.0] & RMS finite
        var sumSq = 0.0
        for (v in floatSamples) {
            assertTrue("Sample out of normalized [-1, 1] range: $v", v >= -1.0f && v <= 1.0f)
            sumSq += v * v
        }
        val rms = sqrt(sumSq / floatSamples.size)

        // Encode RIFF PCM16 WAV matching AegisPlatformPlugin.encodeMono16kWavBytes
        val dataBytes = floatSamples.size * 2
        val header = ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN)
        header.put("RIFF".toByteArray(Charsets.US_ASCII))
        header.putInt(36 + dataBytes)
        header.put("WAVE".toByteArray(Charsets.US_ASCII))
        header.put("fmt ".toByteArray(Charsets.US_ASCII))
        header.putInt(16)
        header.putShort(1.toShort())
        header.putShort(1.toShort())
        header.putInt(sampleRate)
        header.putInt(sampleRate * 2)
        header.putShort(2.toShort())
        header.putShort(16.toShort())
        header.put("data".toByteArray(Charsets.US_ASCII))
        header.putInt(dataBytes)
        val wavOut = ByteArrayOutputStream(44 + dataBytes)
        wavOut.write(header.array())
        val pcmBuf = ByteBuffer.allocate(dataBytes).order(ByteOrder.LITTLE_ENDIAN)
        for (v in floatSamples) pcmBuf.putShort((v.coerceIn(-1.0f, 1.0f) * 32767.0f).toInt().toShort())
        wavOut.write(pcmBuf.array())
        val wavBytes = wavOut.toByteArray()
        assertEquals(44 + dataBytes, wavBytes.size)
        assertEquals("RIFF", String(wavBytes, 0, 4, Charsets.US_ASCII))
        assertEquals("WAVE", String(wavBytes, 8, 4, Charsets.US_ASCII))

        // Execute ONNX ECAPA-TDNN + AASIST on live captured AudioRecord buffer
        val engine = AegisOnnxEngine(context)
        try {
            val ecapaRes = engine.runInference("ecapa_tdnn", floatSamples, enroll = true)
            val aasistRes = engine.runInference("aasist", floatSamples)
            println(
                "AEGIS_AUDIORECORD_E2E samples=${floatSamples.size} sr=$sampleRate rms=$rms " +
                    "wavBytes=${wavBytes.size} ecapaStatus=${ecapaRes.status} ecapaAvail=${ecapaRes.available} " +
                    "aasistStatus=${aasistRes.status} aasistScore=${aasistRes.score} aasistAvail=${aasistRes.available}"
            )
            assertTrue("ECAPA inference on AudioRecord buffer failed: ${ecapaRes.message}", ecapaRes.available)
            assertTrue("AASIST inference on AudioRecord buffer failed: ${aasistRes.message}", aasistRes.available)
            assertEquals("ENROLLED", ecapaRes.status)
        } finally {
            Arrays.fill(floatSamples, 0.0f)
            Arrays.fill(pcmBuf.array(), 0.toByte())
            Arrays.fill(wavBytes, 0.toByte())
            engine.close()
        }
    }
}
