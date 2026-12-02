package com.aegisx.aegis_flutter.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.aegisx.aegis_flutter.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Local-first, user-consented Android VpnService for DNS & destination metadata inspection.
 *
 * Limitations & privacy guarantees:
 * - Never performs TLS interception or installs a root CA.
 * - Inspects routed DNS queries (UDP/53) and destination metadata; encrypted HTTPS paths and
 *   query parameters remain invisible to VPN packet inspection.
 * - Unknown destinations are NEVER automatically treated as malicious.
 * - Excludes this app's own UID traffic via addDisallowedApplication to avoid routing loops.
 */
class AegisVpnService : VpnService() {
    companion object {
        const val TAG = "AEGIS_VPN"
        const val ACTION_START = "com.aegisx.aegis_flutter.vpn.START"
        const val ACTION_STOP = "com.aegisx.aegis_flutter.vpn.STOP"
        private const val CHANNEL_ID = "aegis_local_vpn_channel"
        private const val NOTIFICATION_ID = 7102
        private const val VIRTUAL_TUN_ADDR = "10.111.222.1"
        private const val VIRTUAL_DNS_ADDR = "10.111.222.2"
        private const val FALLBACK_UPSTREAM_DNS = "1.1.1.1"
        private const val MTU = 1500
    }

    private val running = AtomicBoolean(false)
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    @Volatile
    private var readerThread: Thread? = null
    @Volatile
    private var dnsExecutor: ThreadPoolExecutor? = null
    private val currentUpstreamDns = AtomicReference(FALLBACK_UPSTREAM_DNS)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val writeLock = Any()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            Log.i(TAG, "Received ACTION_STOP; shutting down local VPN safely.")
            stopVpnSession(newStatus = VpnLifecycleStatus.DISCONNECTED)
            stopSelf()
            return START_NOT_STICKY
        }

        // Never start silently without Android OS VPN consent.
        if (prepare(this) != null) {
            Log.w(TAG, "VpnService consent not granted; refusing silent start.")
            AegisVpnState.consentGranted = false
            AegisVpnState.updateStatus(VpnLifecycleStatus.REVOKED, error = "VPN_CONSENT_REQUIRED")
            stopSelf()
            return START_NOT_STICKY
        }

        AegisVpnState.consentGranted = true
        if (running.get()) {
            Log.i(TAG, "AegisVpnService already active.")
            return START_NOT_STICKY
        }

        startVpnSession()
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        Log.w(TAG, "OS revoked VPN permission (another VPN started or user disconnected).")
        AegisVpnState.consentGranted = false
        stopVpnSession(newStatus = VpnLifecycleStatus.REVOKED, error = "VPN_REVOKED_BY_OS")
        stopSelf()
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Leave state clean when user swipes away task if desired or continue foreground; keep leak-free
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        stopVpnSession(
            newStatus = if (AegisVpnState.status == VpnLifecycleStatus.REVOKED) {
                VpnLifecycleStatus.REVOKED
            } else {
                VpnLifecycleStatus.DISCONNECTED
            },
            error = AegisVpnState.errorCode,
        )
        super.onDestroy()
    }

    private fun startVpnSession() {
        ensureBlocklistAssetLoaded()
        val otherVpn = isAnotherVpnTransportActive()
        AegisVpnState.updateStatus(
            VpnLifecycleStatus.CONNECTING,
            otherVpn = otherVpn,
        )

        try {
            promoteToForeground()
            val upstreamDns = discoverSystemUpstreamDns()
            currentUpstreamDns.set(upstreamDns)
            registerConnectivityWatcher()
            val builder = Builder()
                .setSession("AEGIS-X Local URL Protection")
                .setMtu(MTU)
                .addAddress(VIRTUAL_TUN_ADDR, 30)
                .addDnsServer(VIRTUAL_DNS_ADDR)
                .addRoute(VIRTUAL_DNS_ADDR, 32)
            try {
                builder.addDisallowedApplication(packageName)
            } catch (exc: Exception) {
                Log.w(TAG, "addDisallowedApplication failed: ${exc.message}")
            }

            val fd = builder.establish()
            if (fd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null.")
                stopVpnSession(VpnLifecycleStatus.ERROR, error = "VPN_ESTABLISH_FAILED")
                stopSelf()
                return
            }

            tunInterface = fd
            running.set(true)
            dnsExecutor = ThreadPoolExecutor(
                2,
                4,
                30L,
                TimeUnit.SECONDS,
                ArrayBlockingQueue<Runnable>(64),
                ThreadPoolExecutor.DiscardOldestPolicy(),
            )
            AegisVpnState.updateStatus(
                VpnLifecycleStatus.ACTIVE,
                otherVpn = otherVpn,
            )
            Log.i(TAG, "Local VpnService ACTIVE virtualDns=$VIRTUAL_DNS_ADDR upstreamDns=$upstreamDns blocklistSize=${DomainBlocklistMatcher.size()}")

            val worker = Thread(
                { runPacketLoop(fd) },
                "AegisVpnTunLoop",
            ).apply { isDaemon = true }
            readerThread = worker
            worker.start()
        } catch (exc: Exception) {
            Log.e(TAG, "Failed to start AegisVpnService", exc)
            stopVpnSession(VpnLifecycleStatus.ERROR, error = exc.message ?: "VPN_START_EXCEPTION")
            stopSelf()
        }
    }

    private fun runPacketLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(MTU)

        try {
            while (running.get()) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read == 0) continue

                val parsed = AegisPacketInspector.parseIpv4Packet(buffer, read) ?: continue
                if (parsed.protocol == AegisPacketInspector.PROTO_UDP &&
                    parsed.dstPort == AegisPacketInspector.DNS_PORT &&
                    parsed.payloadLength >= 12
                ) {
                    val payloadCopy = buffer.copyOfRange(
                        parsed.payloadOffset,
                        parsed.payloadOffset + parsed.payloadLength,
                    )
                    dnsExecutor?.execute {
                        handleDnsPacket(parsed, payloadCopy, output, currentUpstreamDns.get())
                    }
                } else if (parsed.protocol == AegisPacketInspector.PROTO_TCP &&
                    parsed.dstPort == AegisPacketInspector.HTTPS_PORT &&
                    parsed.payloadLength >= 44
                ) {
                    val sni = AegisPacketInspector.extractTlsClientHelloSni(
                        buffer,
                        parsed.payloadOffset,
                        parsed.payloadLength,
                    )
                    if (sni != null && DomainBlocklistMatcher.shouldEmitEvent("sni|$sni")) {
                        if (DomainBlocklistMatcher.matchBlockedDomain(sni) != null) {
                            AegisVpnState.recordBlockedDomain(sni, "LOCAL_VPN_SNI")
                        } else {
                            AegisVpnState.recordObservedDomain(sni, "LOCAL_VPN_SNI")
                        }
                    }
                }
            }
        } catch (exc: Exception) {
            if (running.get()) {
                Log.w(TAG, "TUN packet loop terminated: ${exc.message}")
            }
        } finally {
            running.set(false)
        }
    }

    private fun handleDnsPacket(
        parsed: ParsedIpPacket,
        dnsPayload: ByteArray,
        tunOutput: FileOutputStream,
        upstreamDns: String,
    ) {
        val query = AegisPacketInspector.extractDnsQueryDomain(dnsPayload, 0, dnsPayload.size) ?: return
        val domain = query.domain
        val matchedRule = DomainBlocklistMatcher.matchBlockedDomain(domain)

        if (matchedRule != null) {
            Log.i(TAG, "Blocked DNS query domain=$domain rule=$matchedRule txId=${query.transactionId}")
            if (DomainBlocklistMatcher.shouldEmitEvent("dns_blk|$domain")) {
                AegisVpnState.recordBlockedDomain(domain, "LOCAL_VPN_DNS")
            }
            val nxPayload = AegisPacketInspector.buildBlockedDnsPayload(dnsPayload, dnsPayload.size, rcode = 3) ?: return
            val responseIpPacket = AegisPacketInspector.wrapDnsResponsePacket(parsed, nxPayload)
            writeToTun(tunOutput, responseIpPacket)
            return
        }

        if (DomainBlocklistMatcher.shouldEmitEvent("dns_obs|$domain")) {
            AegisVpnState.recordObservedDomain(domain, "LOCAL_VPN_DNS")
        }

        // Unknown / clean destination: relay transparently over protected upstream UDP socket.
        var sock: DatagramSocket? = null
        try {
            sock = DatagramSocket()
            if (!protect(sock)) {
                Log.w(TAG, "Failed to protect upstream DNS socket; dropping to prevent routing loop.")
                return
            }
            sock.soTimeout = 2500
            val upstreamAddr = InetAddress.getByName(upstreamDns)
            val reqPkt = DatagramPacket(dnsPayload, dnsPayload.size, upstreamAddr, AegisPacketInspector.DNS_PORT)
            sock.send(reqPkt)

            val respBuf = ByteArray(1400)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            sock.receive(respPkt)
            val replyPayload = respBuf.copyOfRange(0, respPkt.length)
            val responseIpPacket = AegisPacketInspector.wrapDnsResponsePacket(parsed, replyPayload)
            writeToTun(tunOutput, responseIpPacket)
        } catch (exc: Exception) {
            Log.w(TAG, "Upstream DNS relay error for domain=$domain: ${exc.message}")
        } finally {
            try {
                sock?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun writeToTun(tunOutput: FileOutputStream, packet: ByteArray) {
        if (!running.get()) return
        synchronized(writeLock) {
            try {
                if (running.get()) {
                    tunOutput.write(packet)
                }
            } catch (exc: Exception) {
                if (running.get()) {
                    Log.w(TAG, "TUN write failed: ${exc.message}")
                }
            }
        }
    }

    private fun stopVpnSession(newStatus: VpnLifecycleStatus, error: String? = null) {
        running.set(false)
        unregisterConnectivityWatcher()
        dnsExecutor?.shutdownNow()
        dnsExecutor = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        readerThread?.interrupt()
        readerThread = null
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        if (AegisVpnState.status != newStatus || error != null) {
            AegisVpnState.updateStatus(newStatus, error = error)
        }
    }

    private fun promoteToForeground() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "AEGIS-X Local URL Protection",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Displays status when AEGIS-X local DNS URL protection VPN is active."
            }
            nm.createNotificationChannel(ch)
        }

        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, AegisVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("AEGIS-X Local URL Guard Active")
            .setContentText("Monitoring DNS destinations locally; HTTPS paths stay encrypted.")
            .setContentIntent(openAppIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop Protection", stopIntent)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureBlocklistAssetLoaded() {
        if (DomainBlocklistMatcher.size() > 1) return
        try {
            val assetPath = "flutter_assets/assets/models/url_domain_blocklist.json"
            val json = assets.open(assetPath).bufferedReader().use { it.readText() }
            val loaded = DomainBlocklistMatcher.loadFromJsonString(json)
            Log.i(TAG, "Loaded $loaded malicious domains from Flutter asset.")
        } catch (exc: Exception) {
            Log.w(TAG, "Unable to read Flutter blocklist asset directly; keeping synchronized/test set: ${exc.message}")
        }
    }

    private fun discoverSystemUpstreamDns(): String {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNet = cm.activeNetwork ?: return FALLBACK_UPSTREAM_DNS
            val linkProps = cm.getLinkProperties(activeNet) ?: return FALLBACK_UPSTREAM_DNS
            for (addr in linkProps.dnsServers) {
                val host = addr.hostAddress ?: continue
                if (!host.contains(':') && host != VIRTUAL_DNS_ADDR && !host.startsWith("127.")) {
                    return host
                }
            }
        } catch (_: Exception) {
        }
        return FALLBACK_UPSTREAM_DNS
    }

    private fun registerConnectivityWatcher() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    currentUpstreamDns.set(discoverSystemUpstreamDns())
                }

                override fun onLost(network: Network) {
                    Log.w(TAG, "Underlying network lost; retaining safe fallback DNS until restored.")
                    currentUpstreamDns.set(FALLBACK_UPSTREAM_DNS)
                }
            }
            networkCallback = cb
            cm.registerNetworkCallback(req, cb)
        } catch (exc: Exception) {
            Log.w(TAG, "registerConnectivityWatcher failed: ${exc.message}")
        }
    }

    private fun unregisterConnectivityWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun isAnotherVpnTransportActive(): Boolean {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val activeNet = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(activeNet) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }
}
