package com.aegisx.aegis_flutter.vpn

import org.json.JSONObject
import java.util.LinkedHashMap

/**
 * Thread-safe local domain blocklist and bounded duplicate-event suppressor for AegisVpnService.
 */
object DomainBlocklistMatcher {
    const val CONTROLLED_TEST_BLOCKED_DOMAIN = "phishing.test.aegisx.invalid"
    private const val MAX_CACHE_ENTRIES = 512
    private const val DEDUPE_WINDOW_MS = 3_000L

    @Volatile
    private var blockedDomains: Set<String> = setOf(CONTROLLED_TEST_BLOCKED_DOMAIN)

    private val recentEvents = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean =
            size > MAX_CACHE_ENTRIES
    }

    @Synchronized
    fun replaceDomains(domains: Collection<String>) {
        val next = HashSet<String>(domains.size + 1)
        next.add(CONTROLLED_TEST_BLOCKED_DOMAIN)
        for (raw in domains) {
            val clean = normalizeDomain(raw)
            if (clean.isNotEmpty()) {
                next.add(clean)
            }
        }
        blockedDomains = next
    }

    fun loadFromJsonString(jsonText: String): Int {
        val obj = JSONObject(jsonText)
        val arr = obj.optJSONArray("domains") ?: return blockedDomains.size
        val loaded = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val item = arr.optString(i, "")
            if (item.isNotBlank()) loaded.add(item)
        }
        replaceDomains(loaded)
        return blockedDomains.size
    }

    fun size(): Int = blockedDomains.size

    fun normalizeDomain(domain: String): String {
        var clean = domain.trim().lowercase()
        while (clean.endsWith(".")) {
            clean = clean.dropLast(1)
        }
        return clean
    }

    /**
     * Returns matched blocklisted domain (exact or subdomain suffix) or null if not blocklisted.
     * Unknown domains never return a block match.
     */
    fun matchBlockedDomain(domain: String): String? {
        val clean = normalizeDomain(domain)
        if (clean.isEmpty()) return null
        val snapshot = blockedDomains
        if (snapshot.contains(clean)) return clean

        val labels = clean.split('.')
        for (i in 1 until labels.size - 1) {
            val suffix = labels.subList(i, labels.size).joinToString(".")
            if (snapshot.contains(suffix)) return suffix
        }
        return null
    }

    @Synchronized
    fun shouldEmitEvent(key: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val prev = recentEvents[key]
        if (prev != null && (nowMs - prev) < DEDUPE_WINDOW_MS) {
            return false
        }
        recentEvents[key] = nowMs
        return true
    }

    @Synchronized
    fun clearCacheForTest() {
        recentEvents.clear()
    }
}
