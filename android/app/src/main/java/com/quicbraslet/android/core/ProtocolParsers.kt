package com.quicbraslet.android.core

data class TlsSniResult(
    val sni: String,
    val sniMidOffset: Int,
    val splitOffsets: List<Int> = listOf(sniMidOffset),
    val hasEchExtension: Boolean = false,
)

object TlsSniParser {
    private const val EXT_SERVER_NAME = 0x0000
    private const val EXT_ECH = 0xFE0D

    data class ClientHelloDetails(
        val sni: String,
        val sniOffsetInCh: Int,
        val sniLength: Int,
        val hasEchExtension: Boolean,
    )

    fun parseClientHelloDetails(ch: ByteArray, offset: Int = 0, length: Int = ch.size - offset): ClientHelloDetails? {
        try {
            if (offset < 0 || length < 42 || offset + length > ch.size || (ch[offset].toInt() and 0xFF) != 0x01) {
                return null
            }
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
            var foundSni: Triple<String, Int, Int>? = null
            var hasEch = false
            while (pos + 4 <= end) {
                val et = ((ch[pos].toInt() and 0xFF) shl 8) or (ch[pos + 1].toInt() and 0xFF)
                val el = ((ch[pos + 2].toInt() and 0xFF) shl 8) or (ch[pos + 3].toInt() and 0xFF)
                val ebStart = pos + 4
                val ebEnd = ebStart + el
                if (ebEnd > end) return null
                pos = ebEnd
                if (et == EXT_ECH) {
                    hasEch = true
                } else if (et == EXT_SERVER_NAME && el >= 5) {
                    val sniListLen = ((ch[ebStart].toInt() and 0xFF) shl 8) or (ch[ebStart + 1].toInt() and 0xFF)
                    if (sniListLen + 2 > el) return null
                    val sniListEnd = ebStart + 2 + sniListLen
                    if ((ch[ebStart + 2].toInt() and 0xFF) == 0x00) {
                        val sLen = ((ch[ebStart + 3].toInt() and 0xFF) shl 8) or (ch[ebStart + 4].toInt() and 0xFF)
                        val nameStart = ebStart + 5
                        val nameEnd = nameStart + sLen
                        if (sLen in 1..253 && nameEnd <= sniListEnd && nameEnd <= ebEnd) {
                            val host = String(ch, nameStart, sLen, Charsets.US_ASCII).lowercase()
                            foundSni = Triple(host, nameStart, sLen)
                        } else {
                            return null
                        }
                    }
                }
            }
            val s = foundSni ?: return null
            return ClientHelloDetails(s.first, s.second, s.third, hasEch)
        } catch (_: Exception) {
        }
        return null
    }

    /**
     * Parse TLS ClientHello handshake body (starting at 0x01) and return (sniLower, offsetInCh, len).
     */
    fun parseClientHelloBodyWithOffset(ch: ByteArray, offset: Int = 0, length: Int = ch.size - offset): Triple<String, Int, Int>? {
        val d = parseClientHelloDetails(ch, offset, length) ?: return null
        return Triple(d.sni, d.sniOffsetInCh, d.sniLength)
    }

    /**
     * Parse TLS ClientHello handshake body (starting at 0x01) and return true if ECH (0xfe0d) extension is present.
     */
    fun hasEchExtension(record: ByteArray, length: Int = record.size): Boolean {
        if (length < 48 || length > record.size || (record[0].toInt() and 0xFF) != 0x16 || (record[5].toInt() and 0xFF) != 0x01) {
            return false
        }
        val declaredLen = ((record[3].toInt() and 0xFF) shl 8) or (record[4].toInt() and 0xFF)
        if (declaredLen < 42 || 5 + declaredLen > length) {
            return false
        }
        return parseClientHelloDetails(record, 5, declaredLen)?.hasEchExtension == true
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
    fun computeSniCutOffsets(sni: String, sniStartInRecord: Int): List<Int> =
        computeSplitOffsets(sni, sniStartInRecord)

    fun computeSplitOffsets(sni: String, sniStartInRecord: Int): List<Int> {
        val clean = sni.trim().lowercase().trimEnd('.')
        val labels = clean.split('.')
        val cuts = ArrayList<Int>(2)
        // Cut 1: break long leading subdomain label only when >= 3 labels and labels[0].length >= 4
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
                if (cuts.isEmpty() || kotlin.math.abs(sldMid - cuts.last()) >= 2) {
                    cuts.add(sldMid)
                }
            }
        }
        if (cuts.isEmpty()) {
            cuts.add(sniStartInRecord + maxOf(1, clean.length / 2))
        }
        return cuts.distinct().sorted()
    }

    /**
     * Parse a full TLS record (0x16 0x03 0x01..0x03 len[2] 0x01 ...) and find SNI + smart split offsets + ECH flag.
     */
    fun parseTlsRecord(record: ByteArray, length: Int = record.size): TlsSniResult? {
        if (length < 48 || length > record.size || (record[0].toInt() and 0xFF) != 0x16 || (record[5].toInt() and 0xFF) != 0x01) {
            return null
        }
        val declaredLen = ((record[3].toInt() and 0xFF) shl 8) or (record[4].toInt() and 0xFF)
        if (declaredLen < 42 || 5 + declaredLen > length) {
            return null
        }
        val details = parseClientHelloDetails(record, 5, declaredLen) ?: return null
        val cuts = computeSplitOffsets(details.sni, details.sniOffsetInCh)
        return TlsSniResult(details.sni, cuts.last(), cuts, details.hasEchExtension)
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
        return splitTlsRecordWithVersions(record, splitOffsetsInRecord, ver1 = -1, ver2 = -1)
    }

    /**
     * IEEE S&P 2025 TLSREC_VER_SPLIT (SPLIT_0300_0304 / SPLIT_0300_0300):
     * Split a TLS ClientHello record at [splitOffsetsInRecord] with [ver1] on record 0
     * and [ver2] on subsequent records (pass -1 to preserve original record version bytes).
     */
    fun splitTlsRecordWithVersions(
        record: ByteArray,
        splitOffsetsInRecord: List<Int>,
        ver1: Int = 0x0300,
        ver2: Int = 0x0304,
    ): List<ByteArray>? {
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
        val v1Hi = if (ver1 >= 0) ((ver1 ushr 8) and 0xFF).toByte() else record[1]
        val v1Lo = if (ver1 >= 0) (ver1 and 0xFF).toByte() else record[2]
        val v2Hi = if (ver2 >= 0) ((ver2 ushr 8) and 0xFF).toByte() else record[1]
        val v2Lo = if (ver2 >= 0) (ver2 and 0xFF).toByte() else record[2]
        var prev = 0
        var idx = 0
        for (p in pts) {
            val len = p - prev
            if (len <= 0) continue
            val r = ByteArray(5 + len)
            r[0] = record[0]
            r[1] = if (idx == 0) v1Hi else v2Hi
            r[2] = if (idx == 0) v1Lo else v2Lo
            r[3] = ((len ushr 8) and 0xFF).toByte()
            r[4] = (len and 0xFF).toByte()
            System.arraycopy(record, 5 + prev, r, 5, len)
            out.add(r)
            prev = p
            idx++
        }
        val lastLen = declaredLen - prev
        val last = ByteArray(5 + lastLen + extraTail)
        last[0] = record[0]
        last[1] = if (idx == 0) v1Hi else v2Hi
        last[2] = if (idx == 0) v1Lo else v2Lo
        last[3] = ((lastLen ushr 8) and 0xFF).toByte()
        last[4] = (lastLen and 0xFF).toByte()
        System.arraycopy(record, 5 + prev, last, 5, lastLen)
        if (extraTail > 0) {
            System.arraycopy(record, 5 + declaredLen, last, 5 + lastLen, extraTail)
        }
        out.add(last)
        return out
    }

    /**
     * Build a single contiguous byte buffer containing all split TLS records for single-write() delivery.
     */
    fun buildSingleWriteTlsRecords(
        record: ByteArray,
        splitOffsetsInRecord: List<Int>,
        ver1: Int = 0x0300,
        ver2: Int = 0x0304,
    ): ByteArray? {
        val recs = splitTlsRecordWithVersions(record, splitOffsetsInRecord, ver1, ver2) ?: return null
        if (recs.size < 2) return null
        var total = 0
        for (r in recs) total += r.size
        val out = ByteArray(total)
        var off = 0
        for (r in recs) {
            System.arraycopy(r, 0, out, off, r.size)
            off += r.size
        }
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
    const val QTYPE_A = 1
    const val QTYPE_TXT = 16
    const val QTYPE_AAAA = 28
    const val QTYPE_HTTPS = 65
    const val QCLASS_IN = 1
    const val OPT_TYPE = 41
    const val EDNS_UDP_SIZE = 1232
    const val MAX_LABEL_LEN = 63
    const val MAX_QNAME_WIRE_LEN = 255

    fun encodeQname(name: String): ByteArray? {
        val clean = name.trim().trim('.')
        if (clean.isEmpty()) return null
        val parts = clean.split('.').filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        var total = 1
        for (p in parts) {
            if (p.length > MAX_LABEL_LEN) return null
            total += 1 + p.length
        }
        if (total > MAX_QNAME_WIRE_LEN) return null
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            val pb = p.toByteArray(Charsets.US_ASCII)
            out[pos++] = pb.size.toByte()
            System.arraycopy(pb, 0, out, pos, pb.size)
            pos += pb.size
        }
        out[pos] = 0
        return out
    }

    fun decodeQname(packet: ByteArray, offset: Int, length: Int = packet.size): Pair<String, Int>? {
        val labels = ArrayList<String>(8)
        var pos = offset
        var jumped = false
        var endPos = offset
        val seenPtrs = HashSet<Int>(8)
        for (step in 0 until 128) {
            if (pos < 0 || pos >= length) return null
            val b = packet[pos].toInt() and 0xFF
            if (b == 0) {
                if (!jumped) endPos = pos + 1
                return labels.joinToString(".") to endPos
            }
            if ((b and 0xC0) == 0xC0) {
                if (pos + 1 >= length) return null
                val ptr = ((b and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                if (ptr >= length || !seenPtrs.add(ptr)) return null
                if (!jumped) {
                    endPos = pos + 2
                    jumped = true
                }
                pos = ptr
                continue
            }
            if ((b and 0xC0) != 0) return null
            pos++
            if (pos + b > length) return null
            labels.add(String(packet, pos, b, Charsets.US_ASCII))
            pos += b
        }
        return null
    }

    /**
     * Build RFC 1035 + RFC 6891 EDNS0 (1232B) standard recursive DNS TXT query.
     * Preserves exact mixed-case [qname] for DNS 0x20 resolver compatibility.
     */
    fun buildTxtQuery(txId: Int, qname: String, ednsUdpSize: Int = EDNS_UDP_SIZE): ByteArray? {
        val qWire = encodeQname(qname) ?: return null
        val total = 12 + qWire.size + 4 + 11
        val out = ByteArray(total)
        out[0] = ((txId ushr 8) and 0xFF).toByte()
        out[1] = (txId and 0xFF).toByte()
        out[2] = 0x01; out[3] = 0x00 // RD=1
        out[4] = 0x00; out[5] = 0x01 // QDCOUNT=1
        out[6] = 0x00; out[7] = 0x00 // ANCOUNT=0
        out[8] = 0x00; out[9] = 0x00 // NSCOUNT=0
        out[10] = 0x00; out[11] = 0x01 // ARCOUNT=1 (EDNS0 OPT)
        var pos = 12
        System.arraycopy(qWire, 0, out, pos, qWire.size)
        pos += qWire.size
        out[pos++] = 0x00; out[pos++] = QTYPE_TXT.toByte()
        out[pos++] = 0x00; out[pos++] = QCLASS_IN.toByte()
        // OPT RR: root(0), TYPE=41(0x0029), UDP payload=ednsUdpSize, ext_rcode/ver/flags=0, rdlen=0
        out[pos++] = 0x00
        out[pos++] = 0x00; out[pos++] = OPT_TYPE.toByte()
        out[pos++] = ((ednsUdpSize ushr 8) and 0xFF).toByte()
        out[pos++] = (ednsUdpSize and 0xFF).toByte()
        out[pos++] = 0x00; out[pos++] = 0x00
        out[pos++] = 0x00; out[pos++] = 0x00
        out[pos++] = 0x00; out[pos] = 0x00
        return out
    }

    /**
     * Parse RFC 1035 TXT response, returning (txId, concatenated TXT bytes) or null on malformed packet.
     */
    fun parseTxtResponse(packet: ByteArray, length: Int = packet.size): Pair<Int, ByteArray>? {
        if (length < 12) return null
        val txId = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return null
        val qdCount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val anCount = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        if (qdCount > 8 || anCount > 64) return null
        var pos = 12
        for (i in 0 until qdCount) {
            val q = decodeQname(packet, pos, length) ?: return null
            pos = q.second + 4
            if (pos > length) return null
        }
        val out = java.io.ByteArrayOutputStream(256)
        for (i in 0 until anCount) {
            val rrName = decodeQname(packet, pos, length) ?: break
            pos = rrName.second
            if (pos + 10 > length) break
            val rtype = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val rdlen = ((packet[pos + 8].toInt() and 0xFF) shl 8) or (packet[pos + 9].toInt() and 0xFF)
            pos += 10
            val end = pos + rdlen
            if (end > length) break
            if (rtype == QTYPE_TXT) {
                var p = pos
                while (p < end) {
                    val slen = packet[p].toInt() and 0xFF
                    p++
                    if (p + slen > end) return null
                    out.write(packet, p, slen)
                    p += slen
                }
            }
            pos = end
        }
        return txId to out.toByteArray()
    }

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
        return buildRcodeOnlyResponse(query, qEnd, rcode = 0, hasEdns = hasEdns)
    }

    fun buildNxDomain(query: ByteArray, qEnd: Int, hasEdns: Boolean): ByteArray {
        return buildRcodeOnlyResponse(query, qEnd, rcode = 3, hasEdns = hasEdns)
    }

    private fun buildRcodeOnlyResponse(query: ByteArray, qEnd: Int, rcode: Int, hasEdns: Boolean): ByteArray {
        val rd = query[2].toInt() and 0x01
        val flags = 0x8080 or (rd shl 8) or (rcode and 0x0F)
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

    /**
     * Build a clean RFC 1035 DNS A response carrying up to 4 IPv4 answers while preserving the
     * client's transaction ID, RD flag, exact question wire bytes, and optional EDNS0 OPT RR.
     */
    fun buildAResponse(
        query: ByteArray,
        qEnd: Int,
        ips: List<String>,
        ttl: Int = 120,
        hasEdns: Boolean = false,
    ): ByteArray? {
        if (query.size < qEnd || qEnd < 17) return null
        val octetsList = ArrayList<ByteArray>(4)
        for (ip in ips) {
            if (octetsList.size >= 4) break
            val parts = ip.split('.')
            if (parts.size != 4) continue
            val b0 = parts[0].toIntOrNull() ?: continue
            val b1 = parts[1].toIntOrNull() ?: continue
            val b2 = parts[2].toIntOrNull() ?: continue
            val b3 = parts[3].toIntOrNull() ?: continue
            if (b0 !in 0..255 || b1 !in 0..255 || b2 !in 0..255 || b3 !in 0..255) continue
            octetsList.add(byteArrayOf(b0.toByte(), b1.toByte(), b2.toByte(), b3.toByte()))
        }
        if (octetsList.isEmpty()) return null
        val rd = query[2].toInt() and 0x01
        val flags = 0x8080 or (rd shl 8)
        val ednsLen = if (hasEdns) 11 else 0
        val out = ByteArray(qEnd + octetsList.size * 16 + ednsLen)
        out[0] = query[0]
        out[1] = query[1]
        out[2] = ((flags ushr 8) and 0xFF).toByte()
        out[3] = (flags and 0xFF).toByte()
        out[4] = 0; out[5] = 1 // QDCOUNT = 1
        out[6] = ((octetsList.size ushr 8) and 0xFF).toByte()
        out[7] = (octetsList.size and 0xFF).toByte()
        out[8] = 0; out[9] = 0 // NSCOUNT = 0
        out[10] = 0; out[11] = (if (hasEdns) 1 else 0).toByte()
        System.arraycopy(query, 12, out, 12, qEnd - 12)
        var pos = qEnd
        val safeTtl = ttl.coerceIn(10, 3600)
        for (oct in octetsList) {
            out[pos++] = 0xC0.toByte(); out[pos++] = 0x0C // pointer to question QNAME
            out[pos++] = 0x00; out[pos++] = 0x01 // TYPE = A
            out[pos++] = 0x00; out[pos++] = 0x01 // CLASS = IN
            out[pos++] = ((safeTtl ushr 24) and 0xFF).toByte()
            out[pos++] = ((safeTtl ushr 16) and 0xFF).toByte()
            out[pos++] = ((safeTtl ushr 8) and 0xFF).toByte()
            out[pos++] = (safeTtl and 0xFF).toByte()
            out[pos++] = 0x00; out[pos++] = 0x04 // RDLENGTH = 4
            out[pos++] = oct[0]; out[pos++] = oct[1]; out[pos++] = oct[2]; out[pos++] = oct[3]
        }
        if (hasEdns) {
            val edns = byteArrayOf(0x00, 0x00, 0x29, 0x04, 0xD0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
            System.arraycopy(edns, 0, out, pos, edns.size)
        }
        return out
    }

    /**
     * Extract RFC 1035 RCODE (0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, 5=REFUSED) from a DNS response,
     * or -1 if packet is malformed or not a DNS response (QR=0).
     */
    fun parseRcode(resp: ByteArray, length: Int = resp.size): Int {
        if (length < 12) return -1
        val flags = ((resp[2].toInt() and 0xFF) shl 8) or (resp[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return -1
        return flags and 0x0F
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
    const val MAX_TRIGGERS_PER_FLOW = 3
    const val RETRANSMIT_WINDOW_MS = 8_000L
    const val IDLE_RESET_MS = 30_000L
    const val VOICE_PIN_MIN_OK_PINGS = 4
    const val VOICE_PIN_PONG_FRESH_MS = 12_000L
    const val VOICE_PIN_PING_OVERDUE_MS = 2_000L

    fun isVoicePort(port: Int): Boolean =
        port == 3478 ||
            port == 3482 ||
            port in 596..599 ||
            port == 1400 ||
            port in 19294..19344 ||
            port in 49152..65535

    fun isVoiceOrStunPort(port: Int): Boolean = isVoicePort(port)

    fun isDiscordVoicePort(port: Int): Boolean =
        port in 19294..19344 || port in 49152..65535

    fun isIpDiscoveryPacket(payload: ByteArray, length: Int = payload.size): Boolean {
        return length == 74 && length <= payload.size &&
            payload[0].toInt() == 0x00 && payload[1].toInt() == 0x01 &&
            payload[2].toInt() == 0x00 && payload[3].toInt() == 0x46
    }

    fun extractDiscordDiscoverySsrc(payload: ByteArray, length: Int = payload.size): Long? {
        if (!isIpDiscoveryPacket(payload, length)) return null
        return ((payload[4].toLong() and 0xFFL) shl 24) or
            ((payload[5].toLong() and 0xFFL) shl 16) or
            ((payload[6].toLong() and 0xFFL) shl 8) or
            (payload[7].toLong() and 0xFFL)
    }

    fun isDiscordUdpPing(payload: ByteArray, length: Int = payload.size): Boolean {
        return length == 8 && length <= payload.size &&
            (payload[0].toInt() and 0xFF) == 0x13 &&
            (payload[1].toInt() and 0xFF) == 0x37 &&
            (payload[2].toInt() and 0xFF) == 0xCA &&
            (payload[3].toInt() and 0xFF) == 0xFE
    }

    fun isDiscordUdpPong(payload: ByteArray, length: Int = payload.size): Boolean {
        if (length != 8 || length > payload.size) return false
        val b0 = payload[0].toInt() and 0xFF
        val b1 = payload[1].toInt() and 0xFF
        val b2 = payload[2].toInt() and 0xFF
        val b3 = payload[3].toInt() and 0xFF
        return b0 == 0x13 && b1 == 0x37 &&
            ((b2 == 0xF0 && b3 == 0x0D) || (b2 == 0xCA && b3 == 0xFE))
    }

    fun isStunPacket(payload: ByteArray, length: Int = payload.size): Boolean {
        if (length < 20 || length > payload.size) return false
        if ((payload[0].toInt() and 0xC0) != 0) return false
        if ((payload[3].toInt() and 3) != 0) return false
        val msgLen = ((payload[2].toInt() and 0xFF) shl 8) or (payload[3].toInt() and 0xFF)
        if (msgLen != length - 20) return false
        // RFC 5389 / 8489 STUN magic cookie 0x2112A442 at bytes 4..7
        return (payload[4].toInt() and 0xFF) == 0x21 &&
            (payload[5].toInt() and 0xFF) == 0x12 &&
            (payload[6].toInt() and 0xFF) == 0xA4 &&
            (payload[7].toInt() and 0xFF) == 0x42
    }

    fun isDiscoveryOrStun(payload: ByteArray, length: Int = payload.size): Boolean {
        return isIpDiscoveryPacket(payload, length) || isStunPacket(payload, length)
    }

    /**
     * Default UDP fake payload matching bol-van/zapret `--filter-l7=discord,stun --dpi-desync=fake`:
     * 64 zero bytes (never mimics QUIC Initial 0xC5 00 00 00 01, which TSPU actively blocks).
     */
    fun buildDecoyPacket(): ByteArray = ByteArray(64)
}

/**
 * Smart retransmit-gated voice bypass (parity with Windows Rust `StunVoiceTracker`):
 * - First packet of a new flow (or slow STUN keepalive > 8s later) passes clean without fakes.
 * - If Discord/STUN retransmits within 8s, inject up to 3 decoy bursts, then stay silent during the call.
 */
class StunVoiceTracker {
    private data class FlowKey(val assocId: Long, val dstIp: String, val dstPort: Int)
    private data class FlowState(var seen: Int, var injected: Int, var lastTsMs: Long)

    private val flows = HashMap<FlowKey, FlowState>()
    private val seenDstIps = HashSet<String>()

    /** Returns `null` if no decoy should be sent; otherwise `Boolean` indicating first-seen dstIp for logging. */
    @Synchronized
    fun shouldInject(
        assocId: Long,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray,
        length: Int = payload.size,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean? {
        val isDisc = DiscordVoiceHelper.isIpDiscoveryPacket(payload, length)
        if (!isDisc && !DiscordVoiceHelper.isStunPacket(payload, length)) {
            return null
        }
        val key = FlowKey(assocId, dstIp, dstPort)
        val prev = flows[key]
        var seen = prev?.seen ?: 0
        var injected = prev?.injected ?: 0
        val lastTs = prev?.lastTsMs ?: (nowMs - 120_000L)
        val elapsed = (nowMs - lastTs).coerceAtLeast(0L)
        if (elapsed > DiscordVoiceHelper.IDLE_RESET_MS) {
            seen = 0
            injected = 0
        }
        if (flows.size >= 512 && prev == null) {
            val cutoff = DiscordVoiceHelper.IDLE_RESET_MS * 2L
            val it = flows.entries.iterator()
            while (it.hasNext()) {
                if (nowMs - it.next().value.lastTsMs > cutoff) it.remove()
            }
            if (flows.size >= 512) {
                var oldestKey: FlowKey? = null
                var oldestTs = Long.MAX_VALUE
                for ((k, st) in flows) {
                    if (st.lastTsMs < oldestTs) {
                        oldestTs = st.lastTsMs
                        oldestKey = k
                    }
                }
                if (oldestKey != null) flows.remove(oldestKey)
            }
        }
        // First packet of a flow (or slow periodic STUN keepalive > 8s later): pass clean without fakes.
        if (seen == 0 || (!isDisc && elapsed > DiscordVoiceHelper.RETRANSMIT_WINDOW_MS)) {
            if (prev != null) {
                prev.seen = 1
                prev.injected = 0
                prev.lastTsMs = nowMs
            } else {
                flows[key] = FlowState(1, 0, nowMs)
            }
            return null
        }
        if (injected >= DiscordVoiceHelper.MAX_TRIGGERS_PER_FLOW) {
            if (prev != null) {
                prev.seen = seen + 1
                prev.injected = injected
                prev.lastTsMs = nowMs
            } else {
                flows[key] = FlowState(seen + 1, injected, nowMs)
            }
            return null
        }
        if (prev != null) {
            prev.seen = seen + 1
            prev.injected = injected + 1
            prev.lastTsMs = nowMs
        } else {
            flows[key] = FlowState(seen + 1, injected + 1, nowMs)
        }
        val newlySeen = if (seenDstIps.size < 1024) seenDstIps.add(dstIp) else false
        return newlySeen
    }

    @Synchronized
    fun clear() {
        flows.clear()
        seenDstIps.clear()
    }
}

sealed class VoiceEchoAction {
    object Pass : VoiceEchoAction()
    data class DropRedundantRotate(val activeAssocId: Long, val logOnce: Boolean) : VoiceEchoAction()
}

/**
 * Prevents Discord's blind 60-second UDP socket rotation from abandoning a proven-healthy
 * UDP association on TSPU-filtered Cloudflare voice servers (104.29.x.x:193xx).
 * Mirrors Windows Rust `VoiceSocketGuard`: watches only 8-byte 0x1337CAFE pings/pongs
 * and 74-byte IP Discovery echo packets; never touches SRTP media and unpins immediately on stall or new call.
 */
class VoiceSocketGuard {
    private data class EndpointKey(val dstIp: String, val dstPort: Int)
    private data class EndpointState(
        var activeAssocId: Long? = null,
        var activeSsrc: Long? = null,
        var consecutiveOk: Int = 0,
        var lastPongMs: Long? = null,
        var lastPingSeq: Int? = null,
        var lastPingAssocId: Long? = null,
        var unansweredPingSinceMs: Long? = null,
        var pinnedLoggedAssocId: Long? = null,
        var lastActivityMs: Long = 0L,
    )

    private val endpoints = HashMap<EndpointKey, EndpointState>()

    private fun readSeq(payload: ByteArray): Int =
        ((payload[4].toInt() and 0xFF) shl 24) or
            ((payload[5].toInt() and 0xFF) shl 16) or
            ((payload[6].toInt() and 0xFF) shl 8) or
            (payload[7].toInt() and 0xFF)

    private fun prune(key: EndpointKey, nowMs: Long) {
        if (endpoints.size >= 128 && !endpoints.containsKey(key)) {
            val it = endpoints.entries.iterator()
            while (it.hasNext()) {
                if (nowMs - it.next().value.lastActivityMs >= 300_000L) it.remove()
            }
            if (endpoints.size >= 128) {
                var oldestKey: EndpointKey? = null
                var oldestTs = Long.MAX_VALUE
                for ((k, st) in endpoints) {
                    if (st.lastActivityMs < oldestTs) {
                        oldestTs = st.lastActivityMs
                        oldestKey = k
                    }
                }
                if (oldestKey != null) endpoints.remove(oldestKey)
            }
        }
    }

    @Synchronized
    fun onOutboundPing(
        assocId: Long,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray,
        length: Int = payload.size,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (!DiscordVoiceHelper.isDiscordVoicePort(dstPort) || !DiscordVoiceHelper.isDiscordUdpPing(payload, length)) {
            return false
        }
        val key = EndpointKey(dstIp, dstPort)
        prune(key, nowMs)
        val seq = readSeq(payload)
        val st = endpoints.getOrPut(key) { EndpointState(lastActivityMs = nowMs) }
        if (st.lastPingAssocId == assocId && st.lastPingSeq == seq) {
            return false // duplicate outbound packet
        }
        val lastPong = st.lastPongMs
        if (st.unansweredPingSinceMs != null ||
            st.lastPingAssocId != assocId ||
            (lastPong != null && (nowMs - lastPong) > DiscordVoiceHelper.VOICE_PIN_PONG_FRESH_MS)
        ) {
            st.consecutiveOk = 0
            st.pinnedLoggedAssocId = null
        }
        st.unansweredPingSinceMs = nowMs
        st.lastPingAssocId = assocId
        st.lastPingSeq = seq
        st.lastActivityMs = nowMs
        return true
    }

    @Synchronized
    fun onInboundPong(
        serverIp: String,
        serverPort: Int,
        assocId: Long,
        payload: ByteArray,
        length: Int = payload.size,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        if (!DiscordVoiceHelper.isDiscordVoicePort(serverPort) || !DiscordVoiceHelper.isDiscordUdpPong(payload, length)) {
            return false
        }
        val st = endpoints[EndpointKey(serverIp, serverPort)] ?: return false
        val seq = readSeq(payload)
        if (st.lastPingAssocId != assocId || st.lastPingSeq != seq) {
            return false
        }
        // Consume matching ping once; late or duplicate replies cannot restore streak.
        val sentAt = st.unansweredPingSinceMs ?: return false
        st.unansweredPingSinceMs = null
        if (nowMs - sentAt > DiscordVoiceHelper.VOICE_PIN_PING_OVERDUE_MS) {
            st.consecutiveOk = 0
            st.pinnedLoggedAssocId = null
            return false
        }
        if (st.activeAssocId == assocId) {
            st.consecutiveOk = (st.consecutiveOk + 1).coerceAtMost(Int.MAX_VALUE - 1)
        } else {
            st.activeAssocId = assocId
            st.consecutiveOk = 1
            st.pinnedLoggedAssocId = null
        }
        st.lastPongMs = nowMs
        st.lastActivityMs = nowMs
        return true
    }

    @Synchronized
    fun onOutboundEcho(
        assocId: Long,
        dstIp: String,
        dstPort: Int,
        payload: ByteArray,
        length: Int = payload.size,
        nowMs: Long = System.currentTimeMillis(),
        isAssocAlive: (Long) -> Boolean,
    ): VoiceEchoAction {
        if (!DiscordVoiceHelper.isDiscordVoicePort(dstPort)) return VoiceEchoAction.Pass
        val ssrc = DiscordVoiceHelper.extractDiscordDiscoverySsrc(payload, length) ?: return VoiceEchoAction.Pass
        val key = EndpointKey(dstIp, dstPort)
        prune(key, nowMs)
        val st = endpoints.getOrPut(key) { EndpointState(lastActivityMs = nowMs) }

        val prevSsrc = st.activeSsrc
        if (prevSsrc != null && prevSsrc != ssrc) {
            endpoints[key] = EndpointState(activeSsrc = ssrc, lastActivityMs = nowMs)
            return VoiceEchoAction.Pass
        }

        val activeId = st.activeAssocId
        if (activeId != null && activeId != assocId) {
            val lastPong = st.lastPongMs
            val pongFresh = lastPong != null && (nowMs - lastPong) <= DiscordVoiceHelper.VOICE_PIN_PONG_FRESH_MS
            val unanswered = st.unansweredPingSinceMs
            val noOverduePing = unanswered == null || (nowMs - unanswered) <= DiscordVoiceHelper.VOICE_PIN_PING_OVERDUE_MS
            if (st.consecutiveOk >= DiscordVoiceHelper.VOICE_PIN_MIN_OK_PINGS &&
                pongFresh &&
                noOverduePing &&
                isAssocAlive(activeId)
            ) {
                if (st.activeSsrc == null) st.activeSsrc = ssrc
                val logOnce = st.pinnedLoggedAssocId != activeId
                st.pinnedLoggedAssocId = activeId
                st.lastActivityMs = nowMs
                return VoiceEchoAction.DropRedundantRotate(activeId, logOnce)
            }
        }

        st.activeSsrc = ssrc
        st.lastActivityMs = nowMs
        return VoiceEchoAction.Pass
    }

    @Synchronized
    fun clear() {
        endpoints.clear()
    }
}
