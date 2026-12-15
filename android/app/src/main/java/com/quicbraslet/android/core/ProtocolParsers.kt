package com.quicbraslet.android.core

import java.security.SecureRandom

data class TlsSniResult(
    val sni: String,
    val sniMidOffset: Int,
    val splitOffsets: List<Int> = listOf(sniMidOffset),
)

object TlsSniParser {
    /**
     * Parse TLS ClientHello handshake body (starting at 0x01) and return (sniLower, offsetInCh, len).
     */
    fun parseClientHelloBodyWithOffset(ch: ByteArray, offset: Int = 0, length: Int = ch.size - offset): Triple<String, Int, Int>? {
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
                        val host = String(ch, dataStart + 5, sLen, Charsets.US_ASCII).lowercase()
                        return Triple(host, dataStart + 5, sLen)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    /**
     * Parse TLS ClientHello handshake body (starting at 0x01) and return SNI hostname.
     */
    fun parseClientHelloBody(ch: ByteArray, offset: Int = 0, length: Int = ch.size - offset): String? {
        return parseClientHelloBodyWithOffset(ch, offset, length)?.first
    }

    /**
     * Compute smart SNI split offsets inside the TLS record so BOTH long subdomain keywords
     * (e.g. "youtubei." / "instagram.") AND the second-level domain ("googlevideo", "fbcdn",
     * "cdninstagram", "youtube", "googleapis") are broken in every segment/record.
     */
    fun computeSplitOffsets(sni: String, sniStartInRecord: Int): List<Int> {
        val clean = sni.lowercase().trimEnd('.')
        val labels = clean.split('.')
        val cuts = ArrayList<Int>(2)
        // Cut 1: break long leading subdomain label (e.g. "youtubei.googleapis.com" -> "yo"|"utubei...")
        if (labels.size >= 3 && labels[0].length >= 4) {
            cuts.add(sniStartInRecord + 2)
        }
        // Cut 2: always break middle of the registrable Second-Level Domain (e.g. "googlevideo", "fbcdn",
        // "cdninstagram", "youtube", "googleapis", and "pclead" for 2-label TLDs like "*.co.uk" / "*.com.cn")
        if (labels.size >= 2) {
            val multiPartSld = labels.size >= 3 &&
                labels.last().length == 2 &&
                labels[labels.size - 2] in setOf("co", "com", "org", "net", "gov", "edu", "ac", "ne", "or")
            val targetIdx = if (multiPartSld) labels.size - 3 else labels.size - 2
            val sld = labels[targetIdx]
            var sldStart = 0
            for (i in 0 until targetIdx) {
                sldStart += labels[i].length + 1
            }
            if (sldStart >= 0 && sld.isNotEmpty()) {
                val sldMid = sniStartInRecord + sldStart + maxOf(1, sld.length / 2)
                if (cuts.isEmpty() || sldMid > cuts.last()) {
                    cuts.add(sldMid)
                }
            }
        }
        if (cuts.isEmpty()) {
            cuts.add(sniStartInRecord + maxOf(1, clean.length / 2))
        }
        return cuts
    }

    /**
     * Parse a full TLS record (0x16 0x03 0x01..0x03 len[2] 0x01 ...) and find SNI + smart split offsets.
     */
    fun parseTlsRecord(record: ByteArray, length: Int = record.size): TlsSniResult? {
        if (length < 48 || (record[0].toInt() and 0xFF) != 0x16 || (record[5].toInt() and 0xFF) != 0x01) {
            return null
        }
        val parsed = parseClientHelloBodyWithOffset(record, 5, length - 5) ?: return null
        val (sni, idx, _len) = parsed
        val cuts = computeSplitOffsets(sni, idx)
        return TlsSniResult(sni, cuts.last(), cuts)
    }

    /**
     * Split a single TLS ClientHello record into two RFC 5246/8446-compliant TLS Plaintext records
     * right across the specified offset (paired with TCP OOB for non-root DPI bypass).
     */
    fun splitTlsRecordAt(record: ByteArray, splitOffsetInRecord: Int): Pair<ByteArray, ByteArray>? {
        val recs = splitTlsRecordMulti(record, listOf(splitOffsetInRecord)) ?: return null
        if (recs.size < 2) return null
        return recs[0] to recs[1]
    }

    /**
     * Split a single TLS ClientHello record into N+1 valid RFC 5246/8446 TLS Plaintext records
     * at all given offsets in record coordinates (breaking both subdomain keyword and SLD!).
     */
    fun splitTlsRecordMulti(record: ByteArray, splitOffsetsInRecord: List<Int>): List<ByteArray>? {
        if (record.size < 12 || (record[0].toInt() and 0xFF) != 0x16) return null
        val declaredLen = ((record[3].toInt() and 0xFF) shl 8) or (record[4].toInt() and 0xFF)
        if (5 + declaredLen > record.size || declaredLen < 2) return null
        val pts = splitOffsetsInRecord
            .map { (it - 5).coerceIn(1, declaredLen - 1) }
            .distinct()
            .sorted()
        if (pts.isEmpty()) return null
        val extraTail = record.size - (5 + declaredLen)
        val out = ArrayList<ByteArray>(pts.size + 1)
        var prev = 0
        for (p in pts) {
            val len = p - prev
            if (len <= 0) continue
            val r = ByteArray(5 + len)
            r[0] = record[0]; r[1] = record[1]; r[2] = record[2]
            r[3] = ((len ushr 8) and 0xFF).toByte()
            r[4] = (len and 0xFF).toByte()
            System.arraycopy(record, 5 + prev, r, 5, len)
            out.add(r)
            prev = p
        }
        val lastLen = declaredLen - prev
        val last = ByteArray(5 + lastLen + extraTail)
        last[0] = record[0]; last[1] = record[1]; last[2] = record[2]
        last[3] = ((lastLen ushr 8) and 0xFF).toByte()
        last[4] = (lastLen and 0xFF).toByte()
        System.arraycopy(record, 5 + prev, last, 5, lastLen)
        if (extraTail > 0) {
            System.arraycopy(record, 5 + declaredLen, last, 5 + lastLen, extraTail)
        }
        out.add(last)
        return out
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

    fun buildAQuery(host: String, txId: Int = 0x4251): ByteArray? {
        val clean = host.lowercase().trim().trimEnd('.')
        if (clean.isEmpty() || !clean.contains('.')) return null
        val labels = clean.split('.')
        val body = java.io.ByteArrayOutputStream(64)
        body.write((txId ushr 8) and 0xFF); body.write(txId and 0xFF)
        body.write(0x01); body.write(0x00) // standard query, RD=1
        body.write(0x00); body.write(0x01) // QDCOUNT=1
        body.write(0x00); body.write(0x00) // ANCOUNT=0
        body.write(0x00); body.write(0x00) // NSCOUNT=0
        body.write(0x00); body.write(0x00) // ARCOUNT=0
        for (lbl in labels) {
            val b = lbl.toByteArray(Charsets.US_ASCII)
            if (b.isEmpty() || b.size > 63) return null
            body.write(b.size)
            body.write(b)
        }
        body.write(0x00)
        body.write(0x00); body.write(0x01) // QTYPE = A (1)
        body.write(0x00); body.write(0x01) // QCLASS = IN (1)
        return body.toByteArray()
    }

    private fun skipDnsName(buf: ByteArray, start: Int, len: Int): Int {
        var pos = start
        var steps = 0
        while (pos < len && steps < 128) {
            steps++
            val b = buf[pos].toInt() and 0xFF
            if (b == 0) return pos + 1
            if ((b and 0xC0) == 0xC0) {
                return if (pos + 2 <= len) pos + 2 else -1
            }
            if ((b and 0xC0) != 0) return -1
            pos += 1 + b
        }
        return -1
    }

    fun parseAAnswers(resp: ByteArray, length: Int = resp.size): List<String> {
        if (length < 12) return emptyList()
        val qdCount = ((resp[4].toInt() and 0xFF) shl 8) or (resp[5].toInt() and 0xFF)
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        if (anCount <= 0 || anCount > 64) return emptyList()
        var pos = 12
        for (i in 0 until qdCount) {
            pos = skipDnsName(resp, pos, length)
            if (pos < 0 || pos + 4 > length) return emptyList()
            pos += 4
        }
        val out = ArrayList<String>(anCount)
        for (i in 0 until anCount) {
            pos = skipDnsName(resp, pos, length)
            if (pos < 0 || pos + 10 > length) break
            val rtype = ((resp[pos].toInt() and 0xFF) shl 8) or (resp[pos + 1].toInt() and 0xFF)
            val rclass = ((resp[pos + 2].toInt() and 0xFF) shl 8) or (resp[pos + 3].toInt() and 0xFF)
            val rdlen = ((resp[pos + 8].toInt() and 0xFF) shl 8) or (resp[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > length) break
            if (rtype == 1 && rclass == 1 && rdlen == 4) {
                val ip = "${resp[pos].toInt() and 0xFF}.${resp[pos + 1].toInt() and 0xFF}.${resp[pos + 2].toInt() and 0xFF}.${resp[pos + 3].toInt() and 0xFF}"
                out.add(ip)
            }
            pos += rdlen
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
