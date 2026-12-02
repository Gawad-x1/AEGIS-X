package com.aegisx.aegis_flutter

import com.aegisx.aegis_flutter.url.AndroidIntentUrlExtractor
import com.aegisx.aegis_flutter.vpn.AegisPacketInspector
import com.aegisx.aegis_flutter.vpn.AegisVpnState
import com.aegisx.aegis_flutter.vpn.DomainBlocklistMatcher
import com.aegisx.aegis_flutter.vpn.VpnLifecycleStatus
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlProtectionUnitTest {
    private fun buildIpv4UdpDnsQuery(domain: String, txId: Int = 0x1234): ByteArray {
        val dns = ByteArrayOutputStream()
        // Header: txId, flags=0x0100 (RD), qd=1, an=0, ns=0, ar=0
        dns.write((txId ushr 8) and 0xFF)
        dns.write(txId and 0xFF)
        dns.write(0x01)
        dns.write(0x00)
        dns.write(0x00); dns.write(0x01)
        dns.write(0x00); dns.write(0x00)
        dns.write(0x00); dns.write(0x00)
        dns.write(0x00); dns.write(0x00)
        for (label in domain.split('.')) {
            val bytes = label.toByteArray(StandardCharsets.US_ASCII)
            dns.write(bytes.size)
            dns.write(bytes)
        }
        dns.write(0x00) // terminator
        dns.write(0x00); dns.write(0x01) // QTYPE A
        dns.write(0x00); dns.write(0x01) // QCLASS IN
        val dnsBytes = dns.toByteArray()

        val udpLen = 8 + dnsBytes.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        // src 10.111.222.1 -> dst 10.111.222.2
        pkt[12] = 10; pkt[13] = 111; pkt[14] = 222.toByte(); pkt[15] = 1
        pkt[16] = 10; pkt[17] = 111; pkt[18] = 222.toByte(); pkt[19] = 2
        // srcPort 54321, dstPort 53
        pkt[20] = (54321 ushr 8).toByte(); pkt[21] = (54321 and 0xFF).toByte()
        pkt[22] = 0; pkt[23] = 53
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte(); pkt[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsBytes, 0, pkt, 28, dnsBytes.size)
        return pkt
    }

    private fun buildTlsClientHelloPayload(sniHost: String): ByteArray {
        val hostBytes = sniHost.toByteArray(StandardCharsets.US_ASCII)
        val sniEntryLen = 1 + 2 + hostBytes.size
        val sniExtBodyLen = 2 + sniEntryLen
        val extTotalLen = 4 + sniExtBodyLen

        val helloBody = ByteArrayOutputStream()
        helloBody.write(0x03); helloBody.write(0x03) // TLS 1.2 client version
        helloBody.write(ByteArray(32)) // random
        helloBody.write(0x00) // session_id len
        helloBody.write(0x00); helloBody.write(0x02) // cipher suites len
        helloBody.write(0x13); helloBody.write(0x01)
        helloBody.write(0x01); helloBody.write(0x00) // compression
        helloBody.write((extTotalLen ushr 8) and 0xFF); helloBody.write(extTotalLen and 0xFF)
        helloBody.write(0x00); helloBody.write(0x00) // SNI extension type 0x0000
        helloBody.write((sniExtBodyLen ushr 8) and 0xFF); helloBody.write(sniExtBodyLen and 0xFF)
        helloBody.write((sniEntryLen ushr 8) and 0xFF); helloBody.write(sniEntryLen and 0xFF)
        helloBody.write(0x00) // host_name
        helloBody.write((hostBytes.size ushr 8) and 0xFF); helloBody.write(hostBytes.size and 0xFF)
        helloBody.write(hostBytes)
        val bodyBytes = helloBody.toByteArray()

        val record = ByteArrayOutputStream()
        val hsLen = 4 + bodyBytes.size
        record.write(0x16); record.write(0x03); record.write(0x01)
        record.write((hsLen ushr 8) and 0xFF); record.write(hsLen and 0xFF)
        record.write(0x01) // ClientHello
        record.write(0x00)
        record.write((bodyBytes.size ushr 8) and 0xFF); record.write(bodyBytes.size and 0xFF)
        record.write(bodyBytes)
        return record.toByteArray()
    }

    @Test
    fun packetInspectorExtractsDnsBuildsNxdomainAndReadsTlsSni() {
        val pkt = buildIpv4UdpDnsQuery("phishing.test.aegisx.invalid", txId = 0x4242)
        val parsed = AegisPacketInspector.parseIpv4Packet(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals(AegisPacketInspector.PROTO_UDP, parsed!!.protocol)
        assertEquals(53, parsed.dstPort)
        assertEquals("10.111.222.1", parsed.srcIp)
        assertEquals("10.111.222.2", parsed.dstIp)

        val q = AegisPacketInspector.extractDnsQueryDomain(pkt, parsed.payloadOffset, parsed.payloadLength)
        assertNotNull(q)
        assertEquals(0x4242, q!!.transactionId)
        assertEquals("phishing.test.aegisx.invalid", q.domain)

        val nxPayload = AegisPacketInspector.buildBlockedDnsPayload(
            pkt.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength),
            parsed.payloadLength,
            rcode = 3,
        )
        assertNotNull(nxPayload)
        assertEquals(3, nxPayload!![3].toInt() and 0x0F)

        val respIp = AegisPacketInspector.wrapDnsResponsePacket(parsed, nxPayload)
        val parsedResp = AegisPacketInspector.parseIpv4Packet(respIp, respIp.size)
        assertNotNull(parsedResp)
        assertEquals("10.111.222.2", parsedResp!!.srcIp)
        assertEquals("10.111.222.1", parsedResp.dstIp)
        assertEquals(53, parsedResp.srcPort)
        assertEquals(54321, parsedResp.dstPort)

        // Malformed short packets must safely return null
        assertNull(AegisPacketInspector.parseIpv4Packet(ByteArray(5), 5))

        // TLS SNI extraction
        val clientHello = buildTlsClientHelloPayload("portal.example.org")
        assertEquals(
            "portal.example.org",
            AegisPacketInspector.extractTlsClientHelloSni(clientHello, 0, clientHello.size),
        )
        assertNull(AegisPacketInspector.extractTlsClientHelloSni(ByteArray(10), 0, 10))
    }

    @Test
    fun domainBlocklistAndIntentExtractorHandleSubdomainsDedupeAndSharedUrls() {
        DomainBlocklistMatcher.clearCacheForTest()
        val count = DomainBlocklistMatcher.loadFromJsonString(
            """{"domains": ["evil-phish.example", "allegrolokalnie.pl-oferta847583.sbs"]}"""
        )
        assertTrue(count >= 3)
        assertEquals("evil-phish.example", DomainBlocklistMatcher.matchBlockedDomain("login.evil-phish.example."))
        assertNull(DomainBlocklistMatcher.matchBlockedDomain("wikipedia.org"))

        assertTrue(DomainBlocklistMatcher.shouldEmitEvent("dns_blk|evil-phish.example", 1_000L))
        assertFalse(DomainBlocklistMatcher.shouldEmitEvent("dns_blk|evil-phish.example", 2_000L))
        assertTrue(DomainBlocklistMatcher.shouldEmitEvent("dns_blk|evil-phish.example", 5_000L))

        assertEquals(
            "https://example.com/path?a=1",
            AndroidIntentUrlExtractor.extractCandidateFromText("Look at https://example.com/path?a=1!"),
        )
        assertEquals(
            "javascript:alert(1)",
            AndroidIntentUrlExtractor.extractCandidateFromText("javascript:alert(1)"),
        )

        AegisVpnState.resetCounters()
        AegisVpnState.updateStatus(VpnLifecycleStatus.ACTIVE, otherVpn = false)
        AegisVpnState.recordBlockedDomain("phishing.test.aegisx.invalid", "LOCAL_VPN_DNS")
        val statusMap = AegisVpnState.toStatusMap()
        assertEquals("ACTIVE", statusMap["status"])
        assertEquals(1, statusMap["blockedCount"])
        assertEquals("phishing.test.aegisx.invalid", statusMap["lastThreatDomain"])
    }
}
