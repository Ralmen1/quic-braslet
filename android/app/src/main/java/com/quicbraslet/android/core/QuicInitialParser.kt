package com.quicbraslet.android.core

import java.util.TreeMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-Kotlin RFC 9000 / RFC 9001 / RFC 9369 (QUIC v1 & v2) public Initial envelope decryptor.
 * Uses only standard JDK javax.crypto (HmacSHA256, AES-128-GCM, AES-128-ECB) - zero native libs!
 */
object QuicInitialParser {
    const val QUIC_V1 = 0x00000001
    const val QUIC_V2 = 0x6B3343CF

    private val SALT_V1 = hexToBytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    private val SALT_V2 = hexToBytes("0dede3def700a6db819381be6e269dcbf9bd2ed9")

    private data class InitialKeys(val key: ByteArray, val iv: ByteArray, val hp: ByteArray)

    fun extractClientScid(datagram: ByteArray, length: Int = datagram.size): ByteArray {
        if (length < 8 || (datagram[0].toInt() and 0x80) == 0) return ByteArray(0)
        val dcidLen = datagram[5].toInt() and 0xFF
        val scidLenPos = 6 + dcidLen
        if (scidLenPos >= length) return ByteArray(0)
        val scidLen = datagram[scidLenPos].toInt() and 0xFF
        if (scidLen <= 0 || scidLen > 20 || scidLenPos + 1 + scidLen > length) return ByteArray(0)
        return datagram.copyOfRange(scidLenPos + 1, scidLenPos + 1 + scidLen)
    }

    fun isStatelessReset(datagram: ByteArray, expectedScid: ByteArray, length: Int = datagram.size): Boolean {
        if (expectedScid.isEmpty() || length <= 0) return false
        if ((datagram[0].toInt() and 0x80) != 0) return false
        if (length < maxOf(21, 1 + expectedScid.size + 16)) return false
        for (i in expectedScid.indices) {
            if (datagram[1 + i] != expectedScid[i]) return true
        }
        return false
    }

    fun extractCryptoFrames(datagram: ByteArray, length: Int = datagram.size): List<Pair<Int, ByteArray>> {
        if (length < 32 || (datagram[0].toInt() and 0x80) == 0) return emptyList()
        val version = readInt32(datagram, 1)
        if (version != QUIC_V1 && version != QUIC_V2) return emptyList()
        val pktType = (datagram[0].toInt() ushr 4) and 0x03
        val isInitial = (version == QUIC_V1 && pktType == 0) || (version == QUIC_V2 && pktType == 1)
        if (!isInitial) return emptyList()

        val dcidLen = datagram[5].toInt() and 0xFF
        if (6 + dcidLen >= length) return emptyList()
        val dcid = datagram.copyOfRange(6, 6 + dcidLen)
        val scidLenPos = 6 + dcidLen
        val scidLen = datagram[scidLenPos].toInt() and 0xFF
        var pos = scidLenPos + 1 + scidLen
        if (pos >= length) return emptyList()

        // Token length + token
        val tokVar = decodeVarInt(datagram, pos, length) ?: return emptyList()
        val tokLen = tokVar.first.toInt()
        pos = tokVar.second + tokLen
        if (pos >= length) return emptyList()

        // Remaining payload length (PN + ciphertext + 16B GCM tag)
        val lenVar = decodeVarInt(datagram, pos, length) ?: return emptyList()
        val remLen = lenVar.first.toInt()
        val pnOffset = lenVar.second
        if (remLen < 20 || pnOffset + remLen > length) return emptyList()
        val sampleOffset = pnOffset + 4
        if (sampleOffset + 16 > pnOffset + remLen) return emptyList()

        return try {
            val keys = deriveClientInitialKeys(dcid, version)
            val sample = datagram.copyOfRange(sampleOffset, sampleOffset + 16)
            val hpCipher = Cipher.getInstance("AES/ECB/NoPadding")
            hpCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.hp, "AES"))
            val mask = hpCipher.doFinal(sample)

            val firstByte = (datagram[0].toInt() and 0xFF) xor ((mask[0].toInt() and 0xFF) and 0x0F)
            val pnLen = (firstByte and 0x03) + 1
            if (pnOffset + pnLen + 16 > pnOffset + remLen) return emptyList()

            val header = datagram.copyOfRange(0, pnOffset + pnLen)
            header[0] = firstByte.toByte()
            var pn = 0L
            for (i in 0 until pnLen) {
                val b = (datagram[pnOffset + i].toInt() and 0xFF) xor (mask[1 + i].toInt() and 0xFF)
                header[pnOffset + i] = b.toByte()
                pn = (pn shl 8) or b.toLong()
            }

            val nonce = keys.iv.copyOf()
            for (i in 0 until 8) {
                val shift = (7 - i) * 8
                val pnByte = ((pn ushr shift) and 0xFFL).toInt()
                nonce[nonce.size - 8 + i] = ((nonce[nonce.size - 8 + i].toInt() and 0xFF) xor pnByte).toByte()
            }

            val ctStart = pnOffset + pnLen
            val ctLen = remLen - pnLen
            val gcm = Cipher.getInstance("AES/GCM/NoPadding")
            gcm.init(Cipher.DECRYPT_MODE, SecretKeySpec(keys.key, "AES"), GCMParameterSpec(128, nonce))
            gcm.updateAAD(header)
            val plaintext = gcm.doFinal(datagram, ctStart, ctLen)

            parseCryptoFrames(plaintext)
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseCryptoFrames(pt: ByteArray): List<Pair<Int, ByteArray>> {
        val out = ArrayList<Pair<Int, ByteArray>>()
        var pos = 0
        val n = pt.size
        while (pos < n) {
            val ftype = pt[pos].toInt() and 0xFF
            pos++
            when (ftype) {
                0x00 -> continue // PADDING
                0x01 -> continue // PING
                0x02, 0x03 -> { // ACK / ACK_ECN
                    val la = decodeVarInt(pt, pos, n) ?: break
                    val ad = decodeVarInt(pt, la.second, n) ?: break
                    val rc = decodeVarInt(pt, ad.second, n) ?: break
                    val fr = decodeVarInt(pt, rc.second, n) ?: break
                    pos = fr.second
                    var ranges = rc.first.toInt()
                    var ok = true
                    while (ranges > 0) {
                        val gap = decodeVarInt(pt, pos, n)
                        if (gap == null) {
                            ok = false
                            break
                        }
                        val len = decodeVarInt(pt, gap.second, n)
                        if (len == null) {
                            ok = false
                            break
                        }
                        pos = len.second
                        ranges--
                    }
                    if (!ok) break
                    if (ftype == 0x03) {
                        val e1 = decodeVarInt(pt, pos, n) ?: break
                        val e2 = decodeVarInt(pt, e1.second, n) ?: break
                        val e3 = decodeVarInt(pt, e2.second, n) ?: break
                        pos = e3.second
                    }
                }
                0x06 -> { // CRYPTO
                    val offVar = decodeVarInt(pt, pos, n) ?: break
                    val lenVar = decodeVarInt(pt, offVar.second, n) ?: break
                    val dataStart = lenVar.second
                    val dataLen = lenVar.first.toInt()
                    if (dataLen < 0 || dataStart + dataLen > n) break
                    out.add(offVar.first.toInt() to pt.copyOfRange(dataStart, dataStart + dataLen))
                    pos = dataStart + dataLen
                }
                else -> break // Stop cleanly on unknown frame in Initial
            }
        }
        return out
    }

    class StreamReassembler {
        private val chunks = TreeMap<Int, ByteArray>()

        fun add(offset: Int, data: ByteArray) {
            if (data.isEmpty() || offset < 0) return
            val existing = chunks[offset]
            if (existing == null || data.size > existing.size) {
                chunks[offset] = data
            }
        }

        fun extractSni(): String? {
            if (chunks.isEmpty()) return null
            // Merge adjacent/overlapping spans (handles shuffled post-quantum MLKEM768 ClientHello!)
            val spans = ArrayList<ByteArray>()
            var curStart = -1
            var curBuf = ByteArray(0)
            for ((off, chunk) in chunks) {
                if (curStart < 0) {
                    curStart = off
                    curBuf = chunk.copyOf()
                } else if (off <= curStart + curBuf.size) {
                    val overlap = (curStart + curBuf.size) - off
                    if (overlap < chunk.size) {
                        val extra = chunk.size - overlap
                        val next = ByteArray(curBuf.size + extra)
                        System.arraycopy(curBuf, 0, next, 0, curBuf.size)
                        System.arraycopy(chunk, overlap, next, curBuf.size, extra)
                        curBuf = next
                    }
                } else {
                    spans.add(curBuf)
                    curStart = off
                    curBuf = chunk.copyOf()
                }
            }
            if (curStart >= 0) spans.add(curBuf)

            for (sp in spans) {
                if (sp.size >= 42 && (sp[0].toInt() and 0xFF) == 0x01) {
                    val sni = TlsSniParser.parseClientHelloBody(sp)
                    if (sni != null) return sni
                }
                val scanned = scanSniInBytes(sp)
                if (scanned != null) return scanned
            }
            return null
        }
    }

    private fun scanSniInBytes(buf: ByteArray): String? {
        val n = buf.size
        var i = 0
        while (i + 9 < n) {
            if (buf[i].toInt() == 0 && buf[i + 1].toInt() == 0 && buf[i + 6].toInt() == 0) {
                val extLen = ((buf[i + 2].toInt() and 0xFF) shl 8) or (buf[i + 3].toInt() and 0xFF)
                val listLen = ((buf[i + 4].toInt() and 0xFF) shl 8) or (buf[i + 5].toInt() and 0xFF)
                val nameLen = ((buf[i + 7].toInt() and 0xFF) shl 8) or (buf[i + 8].toInt() and 0xFF)
                if (nameLen in 4..253 && listLen == nameLen + 3 && extLen == listLen + 2 && i + 9 + nameLen <= n) {
                    val host = String(buf, i + 9, nameLen, Charsets.US_ASCII).lowercase()
                    if ('.' in host && host.all { it.isLetterOrDigit() || it in ".-_" }) {
                        return host
                    }
                }
            }
            i++
        }
        return null
    }

    private fun deriveClientInitialKeys(dcid: ByteArray, version: Int): InitialKeys {
        val salt = if (version == QUIC_V2) SALT_V2 else SALT_V1
        val initialSecret = hkdfExtract(salt, dcid)
        val clientSecret = hkdfExpandLabel(initialSecret, "client in", 32)
        val keyLabel = if (version == QUIC_V2) "quicv2 key" else "quic key"
        val ivLabel = if (version == QUIC_V2) "quicv2 iv" else "quic iv"
        val hpLabel = if (version == QUIC_V2) "quicv2 hp" else "quic hp"
        return InitialKeys(
            key = hkdfExpandLabel(clientSecret, keyLabel, 16),
            iv = hkdfExpandLabel(clientSecret, ivLabel, 12),
            hp = hkdfExpandLabel(clientSecret, hpLabel, 16)
        )
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpandLabel(secret: ByteArray, label: String, length: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArray(2 + 1 + fullLabel.size + 1 + 1)
        info[0] = ((length ushr 8) and 0xFF).toByte()
        info[1] = (length and 0xFF).toByte()
        info[2] = fullLabel.size.toByte()
        System.arraycopy(fullLabel, 0, info, 3, fullLabel.size)
        info[3 + fullLabel.size] = 0 // empty context
        info[4 + fullLabel.size] = 1 // counter = 1
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        return mac.doFinal(info).copyOf(length)
    }

    private fun decodeVarInt(buf: ByteArray, offset: Int, limit: Int): Pair<Long, Int>? {
        if (offset >= limit) return null
        val first = buf[offset].toInt() and 0xFF
        val prefix = first ushr 6
        val len = 1 shl prefix
        if (offset + len > limit) return null
        var v = (first and 0x3F).toLong()
        for (i in 1 until len) {
            v = (v shl 8) or (buf[offset + i].toInt() and 0xFF).toLong()
        }
        return v to (offset + len)
    }

    private fun readInt32(buf: ByteArray, off: Int): Int {
        return ((buf[off].toInt() and 0xFF) shl 24) or
            ((buf[off + 1].toInt() and 0xFF) shl 16) or
            ((buf[off + 2].toInt() and 0xFF) shl 8) or
            (buf[off + 3].toInt() and 0xFF)
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
