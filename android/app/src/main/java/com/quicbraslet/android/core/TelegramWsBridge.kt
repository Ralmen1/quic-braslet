package com.quicbraslet.android.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Transparent Zero-VPS Telegram MTProto-over-WebSocket bridge (inspired by tg-ws-proxy).
 *
 * When a mobile carrier blackholes Telegram's AS62041 subnets at TCP SYN, this bridge
 * transparently wraps Telegram Android's raw Obfuscated2 TCP stream into RFC 6455 binary
 * WebSocket frames routed through Cloudflare-proxied Telegram /apiws endpoints (0 bytes on VPS,
 * zero proxy configuration required inside Telegram, end-to-end MTProto encryption preserved).
 */
object TelegramWsBridge {

    private const val PROTO_ABRIDGED = 0xEFEFEFEF.toInt()
    private const val PROTO_INTERMEDIATE = 0xEEEEEEEE.toInt()
    private const val PROTO_PADDED_INTERMEDIATE = 0xDDDDDDDD.toInt()

    private val rng = SecureRandom()

    // Public community Cloudflare-proxied /apiws domains (encoded to avoid naive static scraping,
    // matching Flowseal/tg-ws-proxy open community pool)
    private val DEFAULT_ENCODED_DOMAINS = listOf(
        "virkgj.com",
        "vmmzovy.com",
        "mkuosckvso.com",
        "zaewayzmplad.com",
        "twdmbzcm.com",
        "awzwsldi.com",
        "clngqrflngqin.com",
        "tjacxbqtj.com",
        "bxaxtxmrw.com",
        "vwbmtmoi.com",
    )

    private val decodedDefaults: List<String> by lazy {
        DEFAULT_ENCODED_DOMAINS.map { decodeCfDomain(it) }
    }

    private val cooldownUntilMs = ConcurrentHashMap<String, Long>()
    @Volatile private var preferredDomain: String? = null
    @Volatile private var preferPlainWs80: Boolean = false
    @Volatile private var directTgBlockedUntilMs: Long = 0L

    fun isDirectTgKnownBlocked(): Boolean = System.currentTimeMillis() < directTgBlockedUntilMs

    fun markDirectTgBlocked() {
        directTgBlockedUntilMs = System.currentTimeMillis() + 60_000L
    }

    fun clearDirectTgBlocked() {
        directTgBlockedUntilMs = 0L
    }

    fun decodeCfDomain(enc: String): String {
        if (!enc.endsWith(".com")) return enc
        val prefix = enc.substring(0, enc.length - 4)
        val n = prefix.count { it in 'a'..'z' || it in 'A'..'Z' }
        val sb = StringBuilder(prefix.length + 6)
        for (c in prefix) {
            when (c) {
                in 'a'..'z' -> sb.append((((c - 'a') - n).mod(26) + 'a'.code).toChar())
                in 'A'..'Z' -> sb.append((((c - 'A') - n).mod(26) + 'A'.code).toChar())
                else -> sb.append(c)
            }
        }
        sb.append(".co.uk")
        return sb.toString()
    }

    /**
     * Map any official Telegram DC IPv4/IPv6 address to its DC number (1..5).
     */
    fun inferDcFromIp(ip: String): Int {
        val clean = ip.lowercase().substringBefore("%")
        if (clean.contains(":")) {
            val groups = clean.split(":")
            if (groups.size >= 4) {
                val g3 = groups[3].trimStart('0')
                when (g3) {
                    "f001" -> return 1
                    "f002" -> return 2
                    "f003" -> return 3
                    "f004" -> return 4
                    "f005" -> return 5
                }
            }
            if (clean.startsWith("2001:b28:f23f")) return 5
            if (clean.startsWith("2001:b28:f23d")) return 1
            return 2
        }
        val parts = clean.split(".")
        if (parts.size != 4) return 2
        val a = parts[0].toIntOrNull() ?: return 2
        val b = parts[1].toIntOrNull() ?: return 2
        val c = parts[2].toIntOrNull() ?: return 2
        val d = parts[3].toIntOrNull() ?: return 2
        if (a == 149 && b == 154) {
            return when {
                c == 175 && d in 100..255 -> 3
                c == 175 -> 1
                c == 167 && d in 90..99 -> 4
                c == 167 -> 2
                c in 164..166 -> 4
                c == 171 -> 5
                else -> 2
            }
        }
        if (a == 91 && b == 108) {
            return if (c in 56..59) 5 else 4
        }
        if (a == 95 && b == 161) return 4
        return 2
    }

    data class Obf2Info(
        val dcId: Int,
        val protoTag: Int,
        val shadowDec: Cipher,
    )

    /**
     * Inspect a direct Telegram client's 64-byte Obfuscated2 init packet (read-only).
     * Returns null if the bytes are TLS/HTTP or not valid Obfuscated2.
     */
    fun parseDirectObf2Init(init: ByteArray, dstIp: String): Obf2Info? {
        if (init.size < 64) return null
        val b0 = init[0].toInt() and 0xFF
        val b1 = init[1].toInt() and 0xFF
        val b2 = init[2].toInt() and 0xFF
        // Never treat TLS ClientHello or plaintext HTTP as Obfuscated2
        if (b0 == 0x16 && b1 == 0x03 && b2 in 0..4) return null
        if (b0 == 'G'.code || b0 == 'P'.code || b0 == 'H'.code || b0 == 'O'.code) {
            val head4 = String(init, 0, 4, Charsets.US_ASCII)
            if (head4 == "GET " || head4 == "POST" || head4 == "HEAD" || head4 == "OPTI") return null
        }

        return try {
            val key = init.copyOfRange(8, 40)
            val iv = init.copyOfRange(40, 56)
            val cipher = Cipher.getInstance("AES/CTR/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            val dec = cipher.update(init, 0, 64) ?: return null
            if (dec.size < 64) return null
            val tag = ((dec[56].toInt() and 0xFF) shl 24) or
                ((dec[57].toInt() and 0xFF) shl 16) or
                ((dec[58].toInt() and 0xFF) shl 8) or
                (dec[59].toInt() and 0xFF)
            if (tag != PROTO_ABRIDGED && tag != PROTO_INTERMEDIATE && tag != PROTO_PADDED_INTERMEDIATE) {
                return null
            }
            val dcSigned = ((dec[60].toInt() and 0xFF) or ((dec[61].toInt() and 0xFF) shl 8)).toShort().toInt()
            val dcFromInit = kotlin.math.abs(dcSigned)
            val dc = if (dcFromInit in 1..5) dcFromInit else inferDcFromIp(dstIp)
            Obf2Info(dc, tag, cipher)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Splits raw MTProto Obfuscated2 TCP stream bytes into individual MTProto transport packets
     * so each packet is delivered cleanly in its own RFC 6455 binary WebSocket frame to /apiws.
     */
    class MtprotoPacketSplitter(private val protoTag: Int, private val shadowCipher: Cipher) {
        private val cipherBuf = ByteArrayOutputStream(8192)
        private val plainBuf = ByteArrayOutputStream(8192)
        private var disabled = false

        fun feed(chunk: ByteArray, length: Int): List<ByteArray> {
            if (length <= 0) return emptyList()
            if (disabled) return listOf(chunk.copyOf(length))
            val plain = try {
                shadowCipher.update(chunk, 0, length) ?: ByteArray(0)
            } catch (_: Exception) {
                disabled = true
                return flushWith(chunk, length)
            }
            if (plain.size != length) {
                disabled = true
                return flushWith(chunk, length)
            }
            cipherBuf.write(chunk, 0, length)
            plainBuf.write(plain, 0, length)

            val cArr = cipherBuf.toByteArray()
            val pArr = plainBuf.toByteArray()
            val total = cArr.size
            val parts = ArrayList<ByteArray>(2)
            var off = 0

            while (off < total) {
                val pktLen = nextPacketLen(pArr, off, total - off) ?: break
                if (pktLen <= 0 || pktLen > 4 * 1024 * 1024) {
                    parts.add(cArr.copyOfRange(off, total))
                    off = total
                    disabled = true
                    break
                }
                parts.add(cArr.copyOfRange(off, off + pktLen))
                off += pktLen
            }

            if (off > 0) {
                cipherBuf.reset()
                plainBuf.reset()
                if (off < total) {
                    cipherBuf.write(cArr, off, total - off)
                    plainBuf.write(pArr, off, total - off)
                }
            }
            return parts
        }

        private fun flushWith(chunk: ByteArray, length: Int): List<ByteArray> {
            val out = if (cipherBuf.size() > 0) {
                cipherBuf.write(chunk, 0, length)
                val all = cipherBuf.toByteArray()
                cipherBuf.reset()
                plainBuf.reset()
                all
            } else {
                chunk.copyOf(length)
            }
            return listOf(out)
        }

        private fun nextPacketLen(p: ByteArray, off: Int, avail: Int): Int? {
            if (avail <= 0) return null
            if (protoTag == PROTO_ABRIDGED) {
                val first = p[off].toInt() and 0xFF
                val headerLen: Int
                val payloadLen: Long
                if (first == 0x7F || first == 0xFF) {
                    if (avail < 4) return null
                    val words = (p[off + 1].toLong() and 0xFFL) or
                        ((p[off + 2].toLong() and 0xFFL) shl 8) or
                        ((p[off + 3].toLong() and 0xFFL) shl 16)
                    headerLen = 4
                    payloadLen = words * 4L
                } else {
                    headerLen = 1
                    payloadLen = (first and 0x7F).toLong() * 4L
                }
                if (payloadLen <= 0L || headerLen + payloadLen > 4L * 1024L * 1024L) return 0
                val pktLen = (headerLen + payloadLen).toInt()
                return if (avail < pktLen) null else pktLen
            }
            if (protoTag == PROTO_INTERMEDIATE || protoTag == PROTO_PADDED_INTERMEDIATE) {
                if (avail < 4) return null
                val rawLen = (p[off].toLong() and 0xFFL) or
                    ((p[off + 1].toLong() and 0xFFL) shl 8) or
                    ((p[off + 2].toLong() and 0xFFL) shl 16) or
                    ((p[off + 3].toLong() and 0xFFL) shl 24)
                val payloadLen = rawLen and 0x7FFFFFFFL
                if (payloadLen <= 0L || 4L + payloadLen > 4L * 1024L * 1024L) return 0
                val pktLen = (4L + payloadLen).toInt()
                return if (avail < pktLen) null else pktLen
            }
            return 0
        }
    }

    /**
     * Bridge an accepted Telegram Android SOCKS5 client transparently through Cloudflare WebSocket (/apiws).
     * Returns true if a valid Obfuscated2 session was bridged.
     */
    fun bridgeDirectClient(
        cli: Socket,
        cliIn: InputStream,
        cliOut: OutputStream,
        dstHost: String,
        dstPort: Int,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): Boolean {
        val t0 = System.currentTimeMillis()
        cli.soTimeout = 6000
        val initBuf = ByteArray(64)
        var got = 0
        try {
            while (got < 64) {
                val r = cliIn.read(initBuf, got, 64 - got)
                if (r <= 0) {
                    if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] EOF reading 64B init ($dstHost:$dstPort got=$got)")
                    return false
                }
                got += r
                // Abort early if first 4 bytes are TLS or HTTP
                if (got >= 4) {
                    val b0 = initBuf[0].toInt() and 0xFF
                    val b1 = initBuf[1].toInt() and 0xFF
                    val b2 = initBuf[2].toInt() and 0xFF
                    if (b0 == 0x16 && b1 == 0x03 && b2 in 0..4) return false
                }
            }
        } catch (e: Exception) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] ERR reading init ($dstHost:$dstPort): ${e.javaClass.simpleName}")
            return false
        }
        cli.soTimeout = 0

        val obf = parseDirectObf2Init(initBuf, dstHost)
        if (obf == null) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] Not direct Obf2 ($dstHost:$dstPort b0=0x${Integer.toHexString(initBuf[0].toInt() and 0xFF)})")
            return false
        }

        val wsConn = openCfWebSocket(obf.dcId, protectSocket, cid, dbg) ?: return false
        val (wsSock, wsIn, wsOut, chosenHost) = wsConn
        val wsWriteLock = Any()

        try {
            // Frame 1: exact 64-byte Obfuscated2 init packet
            synchronized(wsWriteLock) {
                writeWsFrame(wsOut, 0x02, initBuf, 0, 64)
                wsOut.flush()
            }
            if (dbg) {
                RuntimeStats.debug(
                    "[DEV-TGWS#$cid] CONNECTED DC${obf.dcId} ($dstHost:$dstPort) -> $chosenHost (${System.currentTimeMillis() - t0}ms)"
                )
            }

            var txBytes = 64L
            var rxBytes = 0L
            val splitter = MtprotoPacketSplitter(obf.protoTag, obf.shadowDec)

            // Thread: WebSocket -> Telegram Android client
            val rxThread = Thread({
                try {
                    while (!wsSock.isClosed && !cli.isClosed) {
                        val frame = readWsFrame(wsIn) ?: break
                        when (frame.opcode) {
                            0x01, 0x02, 0x00 -> {
                                if (frame.payload.isNotEmpty()) {
                                    cliOut.write(frame.payload)
                                    cliOut.flush()
                                    rxBytes += frame.payload.size
                                }
                            }
                            0x09 -> { // Ping -> reply Pong
                                synchronized(wsWriteLock) {
                                    writeWsFrame(wsOut, 0x0A, frame.payload, 0, frame.payload.size)
                                    wsOut.flush()
                                }
                            }
                            0x08 -> break // Close
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    try { cli.shutdownOutput() } catch (_: Exception) {}
                    try { cli.shutdownInput() } catch (_: Exception) {}
                }
            }, "tgws-rx-$cid").apply { isDaemon = true }
            rxThread.start()

            // Current thread: Telegram Android client -> WebSocket
            val buf = ByteArray(16384)
            try {
                while (!wsSock.isClosed && !cli.isClosed) {
                    val n = cliIn.read(buf)
                    if (n <= 0) break
                    val parts = splitter.feed(buf, n)
                    if (parts.isNotEmpty()) {
                        synchronized(wsWriteLock) {
                            for (p in parts) {
                                writeWsFrame(wsOut, 0x02, p, 0, p.size)
                                txBytes += p.size
                            }
                            wsOut.flush()
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                try {
                    synchronized(wsWriteLock) {
                        writeWsFrame(wsOut, 0x08, ByteArray(0), 0, 0)
                        wsOut.flush()
                    }
                } catch (_: Exception) {}
                try { wsSock.close() } catch (_: Exception) {}
            }
            try { rxThread.join(2000) } catch (_: Exception) {}
            if (dbg) {
                val dur = System.currentTimeMillis() - t0
                RuntimeStats.debug("[DEV-TGWS#$cid] END DC${obf.dcId} via $chosenHost tx=${txBytes}B rx=${rxBytes}B dur=${dur}ms")
            }
            return true
        } finally {
            try { wsSock.close() } catch (_: Exception) {}
        }
    }

    private data class WsConn(
        val sock: Socket,
        val inp: BufferedInputStream,
        val out: OutputStream,
        val label: String,
    )

    private fun openCfWebSocket(
        dcId: Int,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): WsConn? {
        val now = System.currentTimeMillis()
        val domains = ArrayList<String>(decodedDefaults.size + 1)
        preferredDomain?.let { domains.add(it) }
        for (d in decodedDefaults) {
            if (d !in domains) domains.add(d)
        }

        // Try up to 4 candidates over strict WSS TLS (never downgrade to plaintext ws://)
        var attempts = 0
        for (dom in domains) {
            if (attempts >= 4) break
            val host = "kws$dcId.$dom"
            val cdKey = "$dom:true"
            val cdUntil = cooldownUntilMs[cdKey]
            if (cdUntil != null && now < cdUntil) continue
            attempts++
            val conn = tryConnectWs(host, true, protectSocket, cid, dbg)
            if (conn != null) {
                preferredDomain = dom
                cooldownUntilMs.remove(cdKey)
                return conn
            } else {
                cooldownUntilMs[cdKey] = System.currentTimeMillis() + 30_000L
            }
        }
        return null
    }

    private fun tryConnectWs(
        host: String,
        useTls: Boolean,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): WsConn? {
        var raw: Socket? = null
        var sock: Socket? = null
        try {
            val port = if (useTls) 443 else 80
            val resolved = try {
                InetAddress.getAllByName(host).firstOrNull { it is Inet4Address } ?: InetAddress.getByName(host)
            } catch (_: Exception) {
                InetAddress.getByName(host)
            }
            raw = Socket()
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(resolved, port), 3000)
            sock = if (useTls) {
                val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = sf.createSocket(raw, host, port, true) as SSLSocket
                ssl.soTimeout = 3500
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
                ssl
            } else {
                raw.soTimeout = 3500
                raw
            }
            val keyBytes = ByteArray(16)
            rng.nextBytes(keyBytes)
            val wsKey = Base64.getEncoder().encodeToString(keyBytes)
            val expectedAccept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1")
                    .digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
            )
            val req = "GET /apiws HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $wsKey\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "Sec-WebSocket-Protocol: binary\r\n\r\n"
            val out = sock.getOutputStream()
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()

            val inp = BufferedInputStream(sock.getInputStream(), 32768)
            val statusLine = readAsciiLine(inp)
            var upgradeOk = false
            var acceptOk = false
            while (true) {
                val line = readAsciiLine(inp)
                if (line.isEmpty()) break
                val idx = line.indexOf(':')
                if (idx > 0) {
                    val k = line.substring(0, idx).trim().lowercase()
                    val v = line.substring(idx + 1).trim()
                    if (k == "upgrade" && v.equals("websocket", ignoreCase = true)) upgradeOk = true
                    if (k == "sec-websocket-accept" && v == expectedAccept) acceptOk = true
                }
            }
            if (!statusLine.contains(" 101 ") || !upgradeOk || !acceptOk) {
                if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] WS fail $host: status=$statusLine upg=$upgradeOk acc=$acceptOk")
                try { sock.close() } catch (_: Exception) {}
                return null
            }
            sock.soTimeout = 0
            return WsConn(sock, inp, out, "$host:${if (useTls) 443 else 80}")
        } catch (e: Exception) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] WS err $host (tls=$useTls): ${e.javaClass.simpleName}:${e.message}")
            try { sock?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
            return null
        }
    }

    private fun readAsciiLine(inp: InputStream): String {
        val sb = StringBuilder(64)
        while (true) {
            val b = inp.read()
            if (b == -1 || b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
            if (sb.length > 2048) break
        }
        return sb.toString()
    }

    private data class WsFrame(val opcode: Int, val payload: ByteArray)

    private fun readWsFrame(inp: InputStream): WsFrame? {
        val h0 = inp.read()
        if (h0 == -1) return null
        val h1 = inp.read()
        if (h1 == -1) return null
        val opcode = h0 and 0x0F
        val masked = (h1 and 0x80) != 0
        var len = (h1 and 0x7F).toLong()
        if (len == 126L) {
            val b0 = inp.read(); val b1 = inp.read()
            if (b0 == -1 || b1 == -1) return null
            len = (((b0 and 0xFF) shl 8) or (b1 and 0xFF)).toLong()
        } else if (len == 127L) {
            var v = 0L
            for (i in 0 until 8) {
                val b = inp.read()
                if (b == -1) return null
                v = (v shl 8) or (b.toLong() and 0xFF)
            }
            len = v
        }
        if (len < 0 || len > 16 * 1024 * 1024) return null
        val mask = if (masked) readExactBytes(inp, 4) ?: return null else null
        val payload = readExactBytes(inp, len.toInt()) ?: return null
        if (mask != null) {
            for (i in payload.indices) {
                payload[i] = ((payload[i].toInt() and 0xFF) xor (mask[i and 3].toInt() and 0xFF)).toByte()
            }
        }
        return WsFrame(opcode, payload)
    }

    private fun writeWsFrame(out: OutputStream, opcode: Int, data: ByteArray, off: Int, len: Int) {
        val mask = ByteArray(4)
        rng.nextBytes(mask)
        val hdr = ByteArrayOutputStream(14)
        hdr.write(0x80 or (opcode and 0x0F))
        when {
            len < 126 -> hdr.write(0x80 or len)
            len < 65536 -> {
                hdr.write(0x80 or 126)
                hdr.write((len ushr 8) and 0xFF)
                hdr.write(len and 0xFF)
            }
            else -> {
                hdr.write(0x80 or 127)
                val l = len.toLong()
                for (shift in 56 downTo 0 step 8) {
                    hdr.write(((l ushr shift) and 0xFF).toInt())
                }
            }
        }
        hdr.write(mask)
        out.write(hdr.toByteArray())
        if (len > 0) {
            val masked = ByteArray(len)
            for (i in 0 until len) {
                masked[i] = ((data[off + i].toInt() and 0xFF) xor (mask[i and 3].toInt() and 0xFF)).toByte()
            }
            out.write(masked)
        }
    }

    private fun readExactBytes(inp: InputStream, n: Int): ByteArray? {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(b, off, n - off)
            if (r <= 0) return null
            off += r
        }
        return b
    }
}
