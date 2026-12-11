package com.quicbraslet.android.core

import java.security.SecureRandom

data class TlsSniResult(val sni: String, val sniMidOffset: Int)

object TlsSniParser {
    /**
     * Parse TLS ClientHello handshake body (starting at 0x01) and return SNI hostname.
     */
    fun parseClientHelloBody(ch: ByteArray, offset: Int = 0, length: Int = ch.size - offset): String? {
        try {
            if (length < 42 || (ch[offset].toInt() and 0xFF) != 0x01) return null
            val limit = offset + length
            var pos = offset + 38
            if (pos >= limit) return null
            val sidLen = ch[pos].toInt() and 0xFF
            pos += 1 + sidLen
            if (pos + 2 > limit) return null
            val csLen = ((ch[pos].toInt() and 0xFF) shl 8) or (ch[pos + 1].toInt() and 0xFF)
            pos += 2 + csLen
            if (pos >= limit) return null
            val compLen = ch[pos].toInt() and 0xFF
            pos += 1 + compLen
            if (pos + 2 > limit) return null
            val extLen = ((ch[pos].toInt() and 0xFF) shl 8) or (ch[pos + 1].toInt() and 0xFF)
            pos += 2
            val end = minOf(pos + extLen, limit)
            while (pos + 4 <= end) {
                val et = ((ch[pos].toInt() and 0xFF) shl 8) or (ch[pos + 1].toInt() and 0xFF)
                val el = ((ch[pos + 2].toInt() and 0xFF) shl 8) or (ch[pos + 3].toInt() and 0xFF)
                val dataStart = pos + 4
                pos = dataStart + el
                if (pos > end) break
                if (et == 0x0000 && el >= 5 && (ch[dataStart + 2].toInt() and 0xFF) == 0x00) {
                    val sLen = ((ch[dataStart + 3].toInt() and 0xFF) shl 8) or (ch[dataStart + 4].toInt() and 0xFF)
                    if (dataStart + 5 + sLen <= end && sLen in 1..253) {
                        return String(ch, dataStart + 5, sLen, Charsets.US_ASCII).lowercase()
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    /**
     * Parse a full TLS record (0x16 0x03 0x01..0x03 len[2] 0x01 ...) and find SNI + split offset.
     */
    fun parseTlsRecord(record: ByteArray, length: Int = record.size): TlsSniResult? {
        if (length < 48 || (record[0].toInt() and 0xFF) != 0x16 || (record[5].toInt() and 0xFF) != 0x01) {
            return null
        }
        val sni = parseClientHelloBody(record, 5, length - 5) ?: return null
        val needle = sni.toByteArray(Charsets.US_ASCII)
        val idx = indexOfBytes(record, length, needle)
        if (idx < 0) return null
        val mid = idx + maxOf(1, needle.size / 2)
        return TlsSniResult(sni, mid)
    }

    /**
     * Split a single TLS ClientHello record into two RFC 5246/8446-compliant TLS Plaintext records
     * right across the middle of the SNI hostname (paired with TCP OOB for non-root DPI bypass).
     */
    fun splitTlsRecordAt(record: ByteArray, splitOffsetInRecord: Int): Pair<ByteArray, ByteArray>? {
        if (record.size < 12 || (record[0].toInt() and 0xFF) != 0x16) return null
        val declaredLen = ((record[3].toInt() and 0xFF) shl 8) or (record[4].toInt() and 0xFF)
        if (5 + declaredLen > record.size) return null
        val sp = (splitOffsetInRecord - 5).coerceIn(1, declaredLen - 1)
        val len1 = sp
        val len2 = declaredLen - sp
        val extraTail = record.size - (5 + declaredLen)

        val r1 = ByteArray(5 + len1)
        r1[0] = record[0]; r1[1] = record[1]; r1[2] = record[2]
        r1[3] = ((len1 ushr 8) and 0xFF).toByte()
        r1[4] = (len1 and 0xFF).toByte()
        System.arraycopy(record, 5, r1, 5, len1)

        val r2 = ByteArray(5 + len2 + extraTail)
        r2[0] = record[0]; r2[1] = record[1]; r2[2] = record[2]
        r2[3] = ((len2 ushr 8) and 0xFF).toByte()
        r2[4] = (len2 and 0xFF).toByte()
        System.arraycopy(record, 5 + len1, r2, 5, len2)
        if (extraTail > 0) {
            System.arraycopy(record, 5 + declaredLen, r2, 5 + len2, extraTail)
        }
        return r1 to r2
    }

    private fun indexOfBytes(haystack: ByteArray, limit: Int, needle: ByteArray): Int {
        if (needle.isEmpty() || limit < needle.size) return -1
        val last = limit - needle.size
        outer@ for (i in 0..last) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}

data class DnsQuestion(
    val qname: String,
    val qtype: Int,
    val qclass: Int,
    val qEnd: Int,
    val hasEdns: Boolean
)

object DnsParser {
    fun parseQuestion(payload: ByteArray, length: Int = payload.size): DnsQuestion? {
        if (length < 17) return null
        val flags = ((payload[2].toInt() and 0xFF) shl 8) or (payload[3].toInt() and 0xFF)
        val qdCount = ((payload[4].toInt() and 0xFF) shl 8) or (payload[5].toInt() and 0xFF)
        val arCount = ((payload[10].toInt() and 0xFF) shl 8) or (payload[11].toInt() and 0xFF)
        if ((flags and 0x8000) != 0 || qdCount != 1) return null

        var pos = 12
        val labels = ArrayList<String>(4)
        while (pos < length) {
            val llen = payload[pos].toInt() and 0xFF
            pos++
            if (llen == 0) break
            if ((llen and 0xC0) != 0 || pos + llen > length) return null
            labels.add(String(payload, pos, llen, Charsets.US_ASCII))
            pos += llen
        }
        if (pos + 4 > length) return null
        val qtype = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        val qclass = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
        return DnsQuestion(labels.joinToString(".").lowercase(), qtype, qclass, pos + 4, arCount > 0)
    }

    fun buildEmptyNoError(query: ByteArray, qEnd: Int, hasEdns: Boolean): ByteArray {
        val rd = query[2].toInt() and 0x01
        val flags = 0x8080 or (rd shl 8)
        val ednsLen = if (hasEdns) 11 else 0
        val out = ByteArray(qEnd + ednsLen)
        out[0] = query[0]
        out[1] = query[1]
        out[2] = ((flags ushr 8) and 0xFF).toByte()
        out[3] = (flags and 0xFF).toByte()
        out[4] = 0; out[5] = 1 // QDCOUNT = 1
        out[6] = 0; out[7] = 0 // ANCOUNT = 0
        out[8] = 0; out[9] = 0 // NSCOUNT = 0
        out[10] = 0; out[11] = (if (hasEdns) 1 else 0).toByte()
        System.arraycopy(query, 12, out, 12, qEnd - 12)
        if (hasEdns) {
            // OPT RR: root(0) type=41(00 29) udp=1232(04 d0) rcode/ver/z(00 00 00 00) rdlen=0(00 00)
            val edns = byteArrayOf(0x00, 0x00, 0x29, 0x04, 0xD0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
            System.arraycopy(edns, 0, out, qEnd, edns.size)
        }
        return out
    }
}

object DiscordVoiceHelper {
    const val DECOY_REPEATS = 6
    private val rng = SecureRandom()

    fun isVoicePort(port: Int): Boolean = port in 50000..50100 || port in 19294..19344

    fun isDiscoveryOrStun(payload: ByteArray, length: Int = payload.size): Boolean {
        if (length == 74 &&
            payload[0].toInt() == 0x00 && payload[1].toInt() == 0x01 &&
            payload[2].toInt() == 0x00 && payload[3].toInt() == 0x46
        ) {
            return true
        }
        if (length >= 20 &&
            payload[0].toInt() == 0x00 && payload[1].toInt() == 0x01 &&
            (payload[4].toInt() and 0xFF) == 0x21 && (payload[5].toInt() and 0xFF) == 0x12 &&
            (payload[6].toInt() and 0xFF) == 0xA4 && (payload[7].toInt() and 0xFF) == 0x42
        ) {
            return true
        }
        return false
    }

    fun buildDecoyPacket(): ByteArray {
        val out = ByteArray(1200)
        rng.nextBytes(out)
        out[0] = 0xC5.toByte()
        out[1] = 0x00; out[2] = 0x00; out[3] = 0x00; out[4] = 0x01
        out[5] = 0x14 // 20B DCID
        out[26] = 0x00; out[27] = 0x00; out[28] = 0x44; out[29] = 0x9E.toByte()
        return out
    }
}
