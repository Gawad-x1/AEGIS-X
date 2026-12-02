package com.aegisx.aegis_flutter.vpn

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

data class ParsedIpPacket(
    val protocol: Int,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val transportHeaderOffset: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
)

data class DnsQueryInfo(
    val transactionId: Int,
    val domain: String,
    val qType: Int,
    val qClass: Int,
    val flags: Int,
)

/**
 * Bounds-checked IPv4/UDP/TCP/DNS/TLS-SNI packet inspector.
 *
 * Operates strictly on packet headers and unencrypted metadata (DNS QNAME + TLS ClientHello SNI).
 * Encrypted HTTPS paths/queries are never visible here and never guessed.
 */
object AegisPacketInspector {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val DNS_PORT = 53
    const val HTTPS_PORT = 443

    fun parseIpv4Packet(packet: ByteArray, length: Int): ParsedIpPacket? {
        if (length < 20 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val totalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val effectiveLen = if (totalLen in ihl..length) totalLen else length
        val proto = packet[9].toInt() and 0xFF
        val srcBytes = packet.copyOfRange(12, 16)
        val dstBytes = packet.copyOfRange(16, 20)
        val srcIp = formatIpv4(srcBytes)
        val dstIp = formatIpv4(dstBytes)

        if (proto == PROTO_UDP) {
            if (effectiveLen < ihl + 8) return null
            val srcPort = readUint16(packet, ihl)
            val dstPort = readUint16(packet, ihl + 2)
            val udpLen = readUint16(packet, ihl + 4)
            val payloadOffset = ihl + 8
            val maxAvail = effectiveLen - payloadOffset
            val payloadLen = (udpLen - 8).coerceIn(0, maxAvail)
            return ParsedIpPacket(
                protocol = proto,
                srcIpBytes = srcBytes,
                dstIpBytes = dstBytes,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                transportHeaderOffset = ihl,
                payloadOffset = payloadOffset,
                payloadLength = payloadLen,
            )
        }

        if (proto == PROTO_TCP) {
            if (effectiveLen < ihl + 20) return null
            val srcPort = readUint16(packet, ihl)
            val dstPort = readUint16(packet, ihl + 2)
            val dataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            if (dataOffset < 20 || effectiveLen < ihl + dataOffset) return null
            val payloadOffset = ihl + dataOffset
            return ParsedIpPacket(
                protocol = proto,
                srcIpBytes = srcBytes,
                dstIpBytes = dstBytes,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                transportHeaderOffset = ihl,
                payloadOffset = payloadOffset,
                payloadLength = effectiveLen - payloadOffset,
            )
        }

        return ParsedIpPacket(
            protocol = proto,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 0,
            dstPort = 0,
            transportHeaderOffset = ihl,
            payloadOffset = ihl,
            payloadLength = effectiveLen - ihl,
        )
    }

    fun extractDnsQueryDomain(packet: ByteArray, offset: Int, length: Int): DnsQueryInfo? {
        if (length < 12 || offset < 0 || offset + length > packet.size) return null
        val txId = readUint16(packet, offset)
        val flags = readUint16(packet, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null
        val qdCount = readUint16(packet, offset + 4)
        if (qdCount < 1) return null

        val limit = offset + length
        var pos = offset + 12
        val labels = ArrayList<String>(6)
        var hops = 0
        while (pos < limit && hops < 64) {
            hops++
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0) {
                // Queries rarely need pointer jumps; reject malformed loops cleanly
                return null
            }
            if (len > 63 || pos + 1 + len > limit) return null
            val label = String(packet, pos + 1, len, StandardCharsets.US_ASCII)
            labels.add(label)
            pos += 1 + len
        }
        if (labels.isEmpty() || pos + 4 > limit) return null
        val qType = readUint16(packet, pos)
        val qClass = readUint16(packet, pos + 2)
        val domain = labels.joinToString(".").lowercase()
        return DnsQueryInfo(
            transactionId = txId,
            domain = domain,
            qType = qType,
            qClass = qClass,
            flags = flags,
        )
    }

    /**
     * Wraps a raw DNS response payload back into an IPv4/UDP response addressed to the original requestor.
     */
    fun wrapDnsResponsePacket(request: ParsedIpPacket, dnsResponsePayload: ByteArray): ByteArray {
        val udpLen = 8 + dnsResponsePayload.size
        val ipLen = 20 + udpLen
        val out = ByteArray(ipLen)

        // IPv4 Header (20 bytes)
        out[0] = 0x45.toByte()
        out[1] = 0x00
        writeUint16(out, 2, ipLen)
        writeUint16(out, 4, 0)
        out[6] = 0x40.toByte() // DF
        out[7] = 0x00
        out[8] = 64.toByte() // TTL
        out[9] = PROTO_UDP.toByte()
        // Swap src <-> dst IP
        System.arraycopy(request.dstIpBytes, 0, out, 12, 4)
        System.arraycopy(request.srcIpBytes, 0, out, 16, 4)
        writeUint16(out, 10, computeIpv4HeaderChecksum(out, 20))

        // UDP Header (8 bytes)
        writeUint16(out, 20, request.dstPort)
        writeUint16(out, 22, request.srcPort)
        writeUint16(out, 24, udpLen)
        writeUint16(out, 26, 0) // Checksum filled below
        System.arraycopy(dnsResponsePayload, 0, out, 28, dnsResponsePayload.size)

        val udpCsum = computeUdpIpv4Checksum(
            srcIp = request.dstIpBytes,
            dstIp = request.srcIpBytes,
            udpSegment = out,
            udpOffset = 20,
            udpLength = udpLen,
        )
        writeUint16(out, 26, udpCsum)
        return out
    }

    /**
     * Builds a synthetic DNS NXDOMAIN (RCODE=3) or REFUSED (RCODE=5) payload for blocked domains.
     */
    fun buildBlockedDnsPayload(queryPayload: ByteArray, length: Int, rcode: Int = 3): ByteArray? {
        if (length < 12 || length > queryPayload.size) return null
        // Preserve question section, zero Answer/NS/AR counts
        val resp = queryPayload.copyOfRange(0, length)
        val reqFlags = readUint16(resp, 0 + 2)
        val rdBit = reqFlags and 0x0100
        val respFlags = 0x8080 or rdBit or (rcode and 0x0F) // QR=1, RA=1, RCODE=3 (NXDOMAIN)
        writeUint16(resp, 2, respFlags)
        writeUint16(resp, 6, 0) // ANCOUNT
        writeUint16(resp, 8, 0) // NSCOUNT
        writeUint16(resp, 10, 0) // ARCOUNT
        return resp
    }

    /**
     * Extracts Server Name Indication (SNI) hostname from an unencrypted TLS ClientHello payload, if present.
     */
    fun extractTlsClientHelloSni(packet: ByteArray, offset: Int, length: Int): String? {
        if (length < 44 || offset < 0 || offset + length > packet.size) return null
        val limit = offset + length
        // TLS Record Header: ContentType=0x16 (Handshake), Version 0x03 0x01..0x04
        if ((packet[offset].toInt() and 0xFF) != 0x16) return null
        if ((packet[offset + 1].toInt() and 0xFF) != 0x03) return null

        var pos = offset + 5
        if (pos + 4 > limit) return null
        // HandshakeType=0x01 (ClientHello)
        if ((packet[pos].toInt() and 0xFF) != 0x01) return null
        pos += 4 // type(1) + length(3)
        pos += 2 + 32 // client_version(2) + random(32)
        if (pos >= limit) return null

        // Session ID
        val sessionIdLen = packet[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > limit) return null

        // Cipher suites
        val cipherLen = readUint16(packet, pos)
        pos += 2 + cipherLen
        if (pos >= limit) return null

        // Compression methods
        val compLen = packet[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > limit) return null

        // Extensions
        val extTotalLen = readUint16(packet, pos)
        pos += 2
        val extEnd = (pos + extTotalLen).coerceAtMost(limit)
        while (pos + 4 <= extEnd) {
            val extType = readUint16(packet, pos)
            val extLen = readUint16(packet, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) break
            if (extType == 0x0000 && extLen >= 5) {
                var sniPos = pos + 2 // skip ServerNameList length
                val sniEnd = pos + extLen
                while (sniPos + 3 <= sniEnd) {
                    val nameType = packet[sniPos].toInt() and 0xFF
                    val nameLen = readUint16(packet, sniPos + 1)
                    sniPos += 3
                    if (sniPos + nameLen > sniEnd) break
                    if (nameType == 0 && nameLen > 0) {
                        val host = String(packet, sniPos, nameLen, StandardCharsets.US_ASCII)
                            .trim()
                            .lowercase()
                        if (host.isNotEmpty()) return host
                    }
                    sniPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    private fun formatIpv4(bytes: ByteArray): String =
        "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}.${bytes[3].toInt() and 0xFF}"

    private fun readUint16(buf: ByteArray, idx: Int): Int =
        ((buf[idx].toInt() and 0xFF) shl 8) or (buf[idx + 1].toInt() and 0xFF)

    private fun writeUint16(buf: ByteArray, idx: Int, value: Int) {
        buf[idx] = ((value ushr 8) and 0xFF).toByte()
        buf[idx + 1] = (value and 0xFF).toByte()
    }

    private fun computeIpv4HeaderChecksum(hdr: ByteArray, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i < len) {
            if (i != 10) {
                sum += ((hdr[i].toInt() and 0xFF) shl 8) or (hdr[i + 1].toInt() and 0xFF)
            }
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeUdpIpv4Checksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int,
    ): Int {
        var sum = 0L
        // Pseudo header
        sum += ((srcIp[0].toInt() and 0xFF) shl 8) or (srcIp[1].toInt() and 0xFF)
        sum += ((srcIp[2].toInt() and 0xFF) shl 8) or (srcIp[3].toInt() and 0xFF)
        sum += ((dstIp[0].toInt() and 0xFF) shl 8) or (dstIp[1].toInt() and 0xFF)
        sum += ((dstIp[2].toInt() and 0xFF) shl 8) or (dstIp[3].toInt() and 0xFF)
        sum += PROTO_UDP.toLong()
        sum += udpLength.toLong()

        var i = 0
        while (i < udpLength) {
            if (i != 6) {
                val b0 = udpSegment[udpOffset + i].toInt() and 0xFF
                val b1 = if (i + 1 < udpLength) (udpSegment[udpOffset + i + 1].toInt() and 0xFF) else 0
                sum += (b0 shl 8) or b1
            }
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = (sum.inv() and 0xFFFF).toInt()
        return if (res == 0) 0xFFFF else res
    }
}
