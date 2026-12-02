package com.aegisx.aegis_flutter.vpn

import java.util.concurrent.atomic.AtomicInteger

enum class VpnLifecycleStatus(val wireValue: String) {
    DISCONNECTED("DISCONNECTED"),
    CONNECTING("CONNECTING"),
    ACTIVE("ACTIVE"),
    REVOKED("REVOKED"),
    ERROR("ERROR"),
}

interface VpnEventListener {
    fun onVpnEvent(payload: Map<String, Any?>)
}

/**
 * Shared thread-safe state registry for AegisVpnService and AegisPlatformPlugin.
 */
object AegisVpnState {
    @Volatile
    var status: VpnLifecycleStatus = VpnLifecycleStatus.DISCONNECTED
        private set

    @Volatile
    var consentGranted: Boolean = false

    @Volatile
    var otherVpnActive: Boolean = false

    @Volatile
    var lastThreatDomain: String? = null

    @Volatile
    var errorCode: String? = null

    private val blockedCounter = AtomicInteger(0)
    private val warningCounter = AtomicInteger(0)
    private val observedCounter = AtomicInteger(0)

    @Volatile
    private var listener: VpnEventListener? = null

    fun setListener(l: VpnEventListener?) {
        listener = l
    }

    fun updateStatus(
        next: VpnLifecycleStatus,
        error: String? = null,
        otherVpn: Boolean? = null,
    ) {
        status = next
        errorCode = error
        if (otherVpn != null) {
            otherVpnActive = otherVpn
        }
        emitStatus()
    }

    fun recordBlockedDomain(domain: String, source: String) {
        blockedCounter.incrementAndGet()
        lastThreatDomain = domain
        emitDomainEvent(domain = domain, source = source, blocked = true)
        emitStatus()
    }

    fun recordObservedDomain(domain: String, source: String) {
        observedCounter.incrementAndGet()
        emitDomainEvent(domain = domain, source = source, blocked = false)
    }

    fun resetCounters() {
        blockedCounter.set(0)
        warningCounter.set(0)
        observedCounter.set(0)
        lastThreatDomain = null
        errorCode = null
    }

    fun toStatusMap(): Map<String, Any?> = mapOf(
        "kind" to "status",
        "status" to status.wireValue,
        "consentGranted" to consentGranted,
        "blockedCount" to blockedCounter.get(),
        "warningCount" to warningCounter.get(),
        "observedCount" to observedCounter.get(),
        "lastThreatDomain" to lastThreatDomain,
        "otherVpnActive" to otherVpnActive,
        "errorCode" to errorCode,
    )

    private fun emitStatus() {
        listener?.onVpnEvent(toStatusMap())
    }

    private fun emitDomainEvent(domain: String, source: String, blocked: Boolean) {
        listener?.onVpnEvent(
            mapOf(
                "kind" to "domain_event",
                "domain" to domain,
                "source" to source,
                "blocked" to blocked,
                "timestampMs" to System.currentTimeMillis(),
            )
        )
    }
}
