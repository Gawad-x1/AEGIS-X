package com.aegisx.aegis_flutter.url

import android.content.Intent

data class ExtractedIntentUrl(
    val rawUrl: String,
    val source: String,
    val referrer: String? = null,
)

/**
 * Extracts shared/viewed URL candidates from supported Android Intents (ACTION_SEND, ACTION_VIEW).
 * Preserves full classification authority in Flutter's PureDartUrlClassifier + AegisUrlNormalizer.
 */
object AndroidIntentUrlExtractor {
    private val httpRegex = Regex("""https?://[^\s<>"'\)\]]+""", RegexOption.IGNORE_CASE)
    private val schemeRegex = Regex("""[a-zA-Z][a-zA-Z0-9+.\-]*:[^\s<>"']+""")

    fun extractFromIntent(intent: Intent?): ExtractedIntentUrl? {
        if (intent == null) return null
        val action = intent.action
        val referrer = intent.getStringExtra(Intent.EXTRA_REFERRER_NAME)

        if (action == Intent.ACTION_SEND) {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                ?: intent.getStringExtra(Intent.EXTRA_HTML_TEXT)
                ?: return null
            val candidate = extractCandidateFromText(sharedText) ?: return null
            return ExtractedIntentUrl(
                rawUrl = candidate,
                source = "ANDROID_ACTION_SEND",
                referrer = referrer,
            )
        }

        if (action == Intent.ACTION_VIEW) {
            val dataUri = intent.dataString?.trim()
            if (!dataUri.isNullOrEmpty()) {
                return ExtractedIntentUrl(
                    rawUrl = dataUri,
                    source = "ANDROID_ACTION_VIEW",
                    referrer = referrer,
                )
            }
        }

        return null
    }

    fun extractCandidateFromText(rawText: String): String? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return null
        val httpMatch = httpRegex.find(trimmed)?.value
        if (httpMatch != null) return trimTrailingPunctuation(httpMatch)

        val schemeMatch = schemeRegex.find(trimmed)?.value
        if (schemeMatch != null) return trimTrailingPunctuation(schemeMatch)

        return if (!trimmed.contains(' ')) trimTrailingPunctuation(trimmed) else null
    }

    private fun trimTrailingPunctuation(input: String): String {
        var out = input.trim()
        val alwaysStrip = setOf('.', ',', ';', '!', '?', '>')
        val pairedClosers = mapOf(')' to '(', ']' to '[', '}' to '{')
        while (out.isNotEmpty()) {
            val last = out.last()
            if (last in alwaysStrip) {
                out = out.dropLast(1)
            } else if (last in pairedClosers) {
                val opener = pairedClosers[last]!!
                val openCount = out.count { it == opener }
                val closeCount = out.count { it == last }
                if (closeCount > openCount) {
                    out = out.dropLast(1)
                } else {
                    break
                }
            } else {
                break
            }
        }
        return out
    }
}
