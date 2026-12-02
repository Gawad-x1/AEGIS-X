package com.aegisx.aegis_flutter

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.util.Base64
import android.util.Log
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.FloatBuffer
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.log10
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

data class OnnxInferenceResult(
    val available: Boolean,
    val status: String,
    val score: Double?,
    val modelVersion: String,
    val message: String,
    val embedding: FloatArray? = null,
    val rawLogits: FloatArray? = null,
    val inputShape: LongArray? = null,
    val outputShape: LongArray? = null,
) {
    fun toMethodMap(): Map<String, Any?> = mapOf(
        "available" to available,
        "status" to status,
        "score" to score,
        "modelVersion" to modelVersion,
        "message" to message,
    )
}

/**
 * On-device ONNX Runtime Mobile engine for ECAPA-TDNN and AASIST (AX-803).
 *
 * Loads verified single-file `.onnx` assets into app-private storage for memory-safe
 * OrtSession creation and returns `MODEL_UNAVAILABLE` on any load or runtime failure.
 */
class AegisOnnxEngine internal constructor(
    private val context: Context,
    private val assetSubdir: String = "models",
    private val cacheSubdir: String = "onnx_models",
) {
    constructor(context: Context) : this(context, "models", "onnx_models")

    private val env: OrtEnvironment by lazy { OrtEnvironment.getEnvironment() }
    private var activeModelId: String? = null
    private var activeSession: OrtSession? = null
    private val sessionLock = Any()

    private val nFft = 400
    private val nBins = nFft / 2 + 1 // 201
    private val nMels = 80
    private val hopLength = 160

    // Precomputed Double-precision 80-bin HTK Mel filterbank & DFT tables for SpeechBrain ECAPA-TDNN (16kHz, n_fft=400).
    private val melFilters: Array<DoubleArray> by lazy {
        buildHtkMelFilterbank(nFft = nFft, sampleRate = 16000, nMels = nMels)
    }
    private val hannWindow: DoubleArray by lazy {
        DoubleArray(nFft) { n -> 0.5 - 0.5 * cos(2.0 * PI * n / nFft.toDouble()) }
    }
    private val dftCosTable: DoubleArray by lazy {
        DoubleArray(nBins * nFft) { idx ->
            val k = idx / nFft
            val n = idx % nFft
            cos(-2.0 * PI * k * n / nFft.toDouble())
        }
    }
    private val dftSinTable: DoubleArray by lazy {
        DoubleArray(nBins * nFft) { idx ->
            val k = idx / nFft
            val n = idx % nFft
            sin(-2.0 * PI * k * n / nFft.toDouble())
        }
    }

    private fun ensureModelFile(fileName: String): File {
        val dir = File(context.filesDir, cacheSubdir)
        if (!dir.exists()) dir.mkdirs()
        val outFile = File(dir, fileName)
        var refreshForAppUpdate = false
        if (assetSubdir == "models" && cacheSubdir == "onnx_models") {
            val stampFile = File(dir, "$fileName.stamp")
            val pkgStamp = try {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime.toString()
            } catch (t: Throwable) {
                Log.w("AEGIS_ONNX", "Package stamp lookup failed; defaulting to unknown", t)
                "unknown"
            }
            if (!stampFile.exists() || stampFile.readText() != pkgStamp) {
                refreshForAppUpdate = true
                stampFile.writeText(pkgStamp)
            }
        }
        if (refreshForAppUpdate || !outFile.exists() || outFile.length() == 0L) {
            val assetPath = if (assetSubdir.isEmpty()) fileName else "$assetSubdir/$fileName"
            context.assets.open(assetPath).use { input ->
                outFile.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
        }
        return outFile
    }

    private fun createLowMemorySessionOptions(): OrtSession.SessionOptions {
        return OrtSession.SessionOptions().apply {
            setCPUArenaAllocator(false)
            setMemoryPatternOptimization(false)
            setIntraOpNumThreads(2)
            setInterOpNumThreads(1)
        }
    }

    private fun getOrCreateSession(modelId: String): OrtSession {
        synchronized(sessionLock) {
            if (activeModelId == modelId && activeSession != null) {
                return activeSession!!
            }
            // Evict prior model before loading next so ECAPA (~84 MB) and AASIST are never resident simultaneously
            activeSession?.close()
            activeSession = null
            activeModelId = null

            val file = when (modelId) {
                "ecapa_tdnn" -> ensureModelFile("ecapa_tdnn.onnx")
                "aasist" -> ensureModelFile("aasist.onnx")
                else -> throw IllegalArgumentException("Unknown on-device modelId: $modelId")
            }
            createLowMemorySessionOptions().use { opts ->
                val created = env.createSession(file.absolutePath, opts)
                activeModelId = modelId
                activeSession = created
                return created
            }
        }
    }

    fun runInference(
        modelId: String,
        samples: FloatArray,
        enrolledEmbedding: FloatArray? = null,
        enroll: Boolean = false,
    ): OnnxInferenceResult {
        return try {
            when (modelId) {
                "aasist" -> runAasist(samples)
                "ecapa_tdnn" -> runEcapa(samples, enrolledEmbedding, enroll = enroll)
                else -> OnnxInferenceResult(
                    available = false,
                    status = "MODEL_UNAVAILABLE",
                    score = null,
                    modelVersion = "unavailable",
                    message = "Unsupported modelId: $modelId",
                )
            }
        } catch (t: Throwable) {
            Log.e("AEGIS_ONNX", "On-device ONNX inference failed for model=$modelId", t)
            OnnxInferenceResult(
                available = false,
                status = "MODEL_UNAVAILABLE",
                score = null,
                modelVersion = "unavailable",
                message = "On-device ONNX inference failed for $modelId: ${t.message ?: t.javaClass.simpleName}",
            )
        }
    }

    private fun runAasist(samples: FloatArray): OnnxInferenceResult {
        val targetLen = 64600
        val padded = FloatArray(targetLen)
        val copyLen = min(samples.size, targetLen)
        if (copyLen > 0) {
            System.arraycopy(samples, 0, padded, 0, copyLen)
        }

        val session = getOrCreateSession("aasist")
        val inputShape = longArrayOf(1L, 1L, targetLen.toLong())
        val t0 = System.nanoTime()
        return try {
            OnnxTensor.createTensor(env, FloatBuffer.wrap(padded), inputShape).use { inputTensor ->
                session.run(mapOf("waveform" to inputTensor)).use { outputs ->
                    val outInfo = outputs[0].info as? ai.onnxruntime.TensorInfo
                    val outShape = outInfo?.shape ?: longArrayOf(1L, 2L)
                    @Suppress("UNCHECKED_CAST")
                    val logits = (outputs[0].value as Array<FloatArray>)[0]
                    if (logits.size != 2 || logits.any { !it.isFinite() }) {
                        throw IllegalStateException("Invalid logits returned by AASIST ONNX.")
                    }
                    val bonafide = logits[0].toDouble()
                    val spoof = logits[1].toDouble()
                    val m = max(bonafide, spoof)
                    val eb = exp(bonafide - m)
                    val es = exp(spoof - m)
                    val spoofProb = es / (eb + es)
                    val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
                    val status = when {
                        spoofProb >= 0.60 -> "SPOOF_SUSPECTED"
                        spoofProb <= 0.40 -> "GENUINE"
                        else -> "UNCERTAIN"
                    }
                    OnnxInferenceResult(
                        available = true,
                        status = status,
                        score = spoofProb,
                        modelVersion = "clovaai/aasist-onnx-op18",
                        message = "On-device AASIST inference succeeded in ${"%.1f".format(elapsedMs)} ms.",
                        rawLogits = logits.copyOf(),
                        inputShape = inputShape,
                        outputShape = outShape,
                    )
                }
            }
        } finally {
            padded.fill(0.0f)
        }
    }

    private fun runEcapa(
        samples: FloatArray,
        enrolledEmbedding: FloatArray?,
        enroll: Boolean,
    ): OnnxInferenceResult {
        if (samples.size < 400) {
            return OnnxInferenceResult(
                available = false,
                status = "UNCERTAIN",
                score = null,
                modelVersion = "speechbrain/spkrec-ecapa-voxceleb-onnx-op18",
                message = "Audio too short (<400 samples) for ECAPA-TDNN fbank extraction.",
            )
        }

        val (fbankFlat, nFrames) = computeSpeechBrainFbank(samples)
        val session = getOrCreateSession("ecapa_tdnn")
        val inputShape = longArrayOf(1L, 80L, nFrames.toLong())
        val t0 = System.nanoTime()
        return try {
            OnnxTensor.createTensor(env, FloatBuffer.wrap(fbankFlat), inputShape).use { inputTensor ->
                session.run(mapOf("fbank" to inputTensor)).use { outputs ->
                    val outInfo = outputs[0].info as? ai.onnxruntime.TensorInfo
                    val outShape = outInfo?.shape ?: longArrayOf(1L, 192L)
                    @Suppress("UNCHECKED_CAST")
                    val emb = (outputs[0].value as Array<FloatArray>)[0]
                    if (emb.size != 192 || emb.any { !it.isFinite() }) {
                        throw IllegalStateException("Invalid 192-D embedding returned by ECAPA-TDNN ONNX.")
                    }
                    val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
                    if (enroll) {
                        OnnxInferenceResult(
                            available = true,
                            status = "ENROLLED",
                            score = 1.0,
                            modelVersion = "speechbrain/spkrec-ecapa-voxceleb-onnx-op18",
                            message = "On-device ECAPA-TDNN enrolled 192-D template in ${"%.1f".format(elapsedMs)} ms.",
                            embedding = emb.copyOf(),
                            inputShape = inputShape,
                            outputShape = outShape,
                        )
                    } else if (enrolledEmbedding != null && enrolledEmbedding.size == 192) {
                        val sim = cosineSimilarity(emb, enrolledEmbedding)
                        val status = when {
                            sim >= 0.35 -> "MATCH"
                            sim <= 0.20 -> "NON_MATCH"
                            else -> "UNCERTAIN"
                        }
                        OnnxInferenceResult(
                            available = true,
                            status = status,
                            score = sim,
                            modelVersion = "speechbrain/spkrec-ecapa-voxceleb-onnx-op18",
                            message = "On-device ECAPA-TDNN verified in ${"%.1f".format(elapsedMs)} ms (cosine=${"%.3f".format(sim)}).",
                            embedding = emb.copyOf(),
                            inputShape = inputShape,
                            outputShape = outShape,
                        )
                    } else {
                        OnnxInferenceResult(
                            available = true,
                            status = "UNCERTAIN",
                            score = null,
                            modelVersion = "speechbrain/spkrec-ecapa-voxceleb-onnx-op18",
                            message = "On-device ECAPA-TDNN extracted 192-D embedding in ${"%.1f".format(elapsedMs)} ms (no local template stored).",
                            embedding = emb.copyOf(),
                            inputShape = inputShape,
                            outputShape = outShape,
                        )
                    }
                }
            }
        } finally {
            fbankFlat.fill(0.0f)
        }
    }

    internal fun computeSpeechBrainFbank(samples: FloatArray): Pair<FloatArray, Int> {
        val pad = nFft / 2
        // Center-reflect padding matching torchaudio.transforms.MelSpectrogram(center=True)
        val paddedLen = samples.size + 2 * pad
        val padded = FloatArray(paddedLen)
        for (i in 0 until paddedLen) {
            val src = i - pad
            val idx = when {
                src < 0 -> min(-src, samples.size - 1)
                src >= samples.size -> max(0, 2 * samples.size - 2 - src)
                else -> src
            }
            padded[i] = samples[idx]
        }

        val nFrames = (paddedLen - nFft) / hopLength + 1
        val melLog = FloatArray(nMels * nFrames)
        val frame = DoubleArray(nFft)
        val powerSpec = DoubleArray(nBins)
        val cosT = dftCosTable
        val sinT = dftSinTable

        for (t in 0 until nFrames) {
            val offset = t * hopLength
            for (n in 0 until nFft) {
                frame[n] = padded[offset + n].toDouble() * hannWindow[n]
            }
            for (k in 0 until nBins) {
                var re = 0.0
                var im = 0.0
                val row = k * nFft
                for (n in 0 until nFft) {
                    val v = frame[n]
                    re += v * cosT[row + n]
                    im += v * sinT[row + n]
                }
                powerSpec[k] = re * re + im * im
            }
            for (m in 0 until nMels) {
                val filt = melFilters[m]
                var energy = 0.0
                for (k in 0 until nBins) {
                    energy += powerSpec[k] * filt[k]
                }
                melLog[m * nFrames + t] = (10.0 * log10(max(energy, 1e-10))).toFloat()
            }
        }

        // Sentence-level mean subtraction per Mel channel
        for (m in 0 until nMels) {
            val rowStart = m * nFrames
            var sum = 0.0
            for (t in 0 until nFrames) sum += melLog[rowStart + t]
            val mean = (sum / nFrames).toFloat()
            for (t in 0 until nFrames) melLog[rowStart + t] -= mean
        }

        return melLog to nFrames
    }

    private fun buildHtkMelFilterbank(nFft: Int, sampleRate: Int, nMels: Int): Array<DoubleArray> {
        val bins = nFft / 2 + 1
        fun hzToMel(hz: Double): Double = 2595.0 * log10(1.0 + hz / 700.0)
        fun melToHz(mel: Double): Double = 700.0 * (10.0.pow(mel / 2595.0) - 1.0)

        val melMin = hzToMel(0.0)
        val melMax = hzToMel(sampleRate / 2.0)
        val melPts = DoubleArray(nMels + 2) { i -> melMin + (melMax - melMin) * i / (nMels + 1) }
        val hzPts = DoubleArray(nMels + 2) { i -> melToHz(melPts[i]) }
        val fftFreqs = DoubleArray(bins) { k -> (sampleRate / 2.0) * k / (bins - 1) }

        return Array(nMels) { m ->
            val fLeft = hzPts[m]
            val fCenter = hzPts[m + 1]
            val fRight = hzPts[m + 2]
            DoubleArray(bins) { k ->
                val f = fftFreqs[k]
                when {
                    f >= fLeft && f <= fCenter && fCenter > fLeft -> (f - fLeft) / (fCenter - fLeft)
                    f > fCenter && f <= fRight && fRight > fCenter -> (fRight - f) / (fRight - fCenter)
                    else -> 0.0
                }
            }
        }
    }

    private fun cosineSimilarity(a: FloatArray, b: FloatArray): Double {
        var dot = 0.0
        var na = 0.0
        var nb = 0.0
        for (i in a.indices) {
            dot += a[i] * b[i]
            na += a[i] * a[i]
            nb += b[i] * b[i]
        }
        val denom = sqrt(na) * sqrt(nb)
        return if (denom > 1e-12) dot / denom else 0.0
    }

    fun releaseIdleSessions() {
        synchronized(sessionLock) {
            activeSession?.close()
            activeSession = null
            activeModelId = null
        }
    }

    fun close() {
        releaseIdleSessions()
    }

    companion object {
        fun encodeEmbeddingBase64(emb: FloatArray): String {
            val buf = ByteBuffer.allocate(emb.size * 4).order(ByteOrder.LITTLE_ENDIAN)
            for (v in emb) buf.putFloat(v)
            val bytes = buf.array()
            val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
            bytes.fill(0)
            return b64
        }

        fun decodeEmbeddingBase64(b64: String): FloatArray {
            val bytes = Base64.decode(b64, Base64.NO_WRAP)
            val count = bytes.size / 4
            val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val out = FloatArray(count) { buf.getFloat() }
            bytes.fill(0)
            return out
        }
    }
}
