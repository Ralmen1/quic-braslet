package com.quicbraslet.android.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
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

    private val DC_IPV6_MAP = mapOf(
        1 to "2001:b28:f23d:f001::a",
        2 to "2001:67c:4e8:f002::a",
        3 to "2001:b28:f23d:f003::a",
        4 to "2001:67c:4e8:f004::a",
        5 to "2001:b28:f23f:f005::a",
    )

    // Clean Cloudflare Anycast IPv4 edge pool for carriers that blackhole free-tier 104.21/172.67/188.114 on TCP:443.
    // Every IP below is an official Cloudflare Anycast edge serving full verified TLS 1.3 HTTPS certs for proxied zones.
    internal val CF_ANYCAST_FALLBACK_IPS = listOf(
        "104.18.2.2",
        "162.159.135.42",
        "172.64.155.1",
        "104.18.0.1",
        "104.19.192.1",
        "104.18.32.7",
        "162.159.136.234",
    )

    private val cooldownUntilMs = ConcurrentHashMap<String, Long>()
    private val deadCfIps = ConcurrentHashMap<String, Long>()
    private val cfHandshakeSem = java.util.concurrent.Semaphore(4)
    @Volatile private var preferredDomain: String? = null
    @Volatile private var preferredCfIp: String? = null
    @Volatile private var cfOobBlockedUntilMs: Long = 0L
    @Volatile private var preferWs80UntilMs: Long = 0L
    @Volatile private var directTgBlockedUntilMs: Long = 0L
    @Volatile private var ipv6DcBlockedUntilMs: Long = 0L
    @Volatile private var cfV6BlockedUntilMs: Long = 0L
    @Volatile private var loggedDirectV6: Boolean = false

    fun isDirectTgKnownBlocked(): Boolean = System.currentTimeMillis() < directTgBlockedUntilMs

    fun markDirectTgBlocked() {
        directTgBlockedUntilMs = System.currentTimeMillis() + 300_000L
    }

    fun clearDirectTgBlocked() {
        directTgBlockedUntilMs = 0L
        ipv6DcBlockedUntilMs = 0L
        cfV6BlockedUntilMs = 0L
        cfOobBlockedUntilMs = 0L
        preferWs80UntilMs = 0L
        preferredCfIp = null
        cooldownUntilMs.clear()
        deadCfIps.clear()
        loggedDirectV6 = false
    }

    /** Reads one follow-up chunk from the client (e.g. MTProto req_pq after the 64-byte header) with a short timeout. */
    internal fun readFollowUpChunk(cli: Socket, cliIn: InputStream, timeoutMs: Int): ByteArray? {
        return try {
            cli.soTimeout = timeoutMs
            val buf = ByteArray(16384)
            val n = cliIn.read(buf)
            if (n > 0) buf.copyOf(n) else null
        } catch (_: Exception) {
            null
        } finally {
            try { cli.soTimeout = 0 } catch (_: Exception) {}
        }
    }

    private fun isDeadCfIp(ip: String): Boolean {
        val until = deadCfIps[ip] ?: return false
        if (System.currentTimeMillis() < until) return true
        deadCfIps.remove(ip, until)
        return false
    }

    private fun markDeadCfIp(ip: String) {
        if (deadCfIps.size > 128) deadCfIps.clear()
        deadCfIps[ip] = System.currentTimeMillis() + 300_000L
        if (preferredCfIp == ip) preferredCfIp = null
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
        preRead: ByteArray? = null,
    ): Boolean {
        val t0 = System.currentTimeMillis()
        cli.soTimeout = 6000
        val initBuf = ByteArray(64)
        var got = 0
        val preExtraInit: ByteArray? = if (preRead != null && preRead.isNotEmpty()) {
            val take = minOf(64, preRead.size)
            System.arraycopy(preRead, 0, initBuf, 0, take)
            got = take
            if (preRead.size > 64) preRead.copyOfRange(64, preRead.size) else null
        } else {
            null
        }
        var preExtra: ByteArray? = preExtraInit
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
        // Telegram DC never replies to the bare 64-byte Obfuscated2 header: make sure the first real MTProto
        // request (req_pq) is in hand before probing the direct IPv6 path, otherwise every probe would time out.
        if (preExtra == null || preExtra.isEmpty()) {
            preExtra = readFollowUpChunk(cli, cliIn, 1500)
        }

        // Tier 1: Direct official Telegram IPv6 DC (0 third-party relays, full speed) with post-SYN probe!
        val now = System.currentTimeMillis()
        if (!dstHost.contains(":") && now >= ipv6DcBlockedUntilMs) {
            val v6Ip = DC_IPV6_MAP[obf.dcId] ?: DC_IPV6_MAP[2]!!
            val v6Sock = openDirectIpv6Dc(v6Ip, protectSocket, cid, dbg)
            if (v6Sock != null) {
                var v6Alive = false
                try {
                    val upIn = v6Sock.getInputStream()
                    val upOut = v6Sock.getOutputStream()
                    upOut.write(initBuf, 0, 64)
                    var txBytes = 64L
                    if (preExtra != null && preExtra.isNotEmpty()) {
                        upOut.write(preExtra)
                        txBytes += preExtra.size
                    }
                    upOut.flush()
                    RuntimeStats.totalTxBytes.addAndGet(txBytes)

                    // Probe first reply from IPv6 DC so post-SYN DPI drops (Beeline/MTS/TSPU) immediately fall through to WSS!
                    v6Sock.soTimeout = 1800
                    val firstRxBuf = ByteArray(16384)
                    val firstRx = try { upIn.read(firstRxBuf) } catch (_: Exception) { -1 }
                    if (firstRx > 0) {
                        v6Alive = true
                        v6Sock.soTimeout = 0
                        cliOut.write(firstRxBuf, 0, firstRx)
                        cliOut.flush()
                        var rxBytes = firstRx.toLong()
                        RuntimeStats.totalRxBytes.addAndGet(rxBytes)
                        if (!loggedDirectV6) {
                            loggedDirectV6 = true
                            RuntimeStats.log("[TELEGRAM] DC${obf.dcId} -> прямой IPv6 (0 серверов)")
                        }
                        if (dbg) {
                            RuntimeStats.debug("[DEV-TGWS#$cid] DIRECT-V6 DC${obf.dcId} ($dstHost:$dstPort) -> [$v6Ip]:443 (${System.currentTimeMillis() - t0}ms)")
                        }
                        try {
                            v6Sock.sendBufferSize = 512 * 1024
                            v6Sock.receiveBufferSize = 512 * 1024
                            cli.sendBufferSize = 512 * 1024
                            cli.receiveBufferSize = 512 * 1024
                        } catch (_: Exception) {}
                        val rxThread = Thread({
                            val rbuf = ByteArray(131072)
                            try {
                                while (!v6Sock.isClosed && !cli.isClosed) {
                                    val n = upIn.read(rbuf)
                                    if (n <= 0) break
                                    cliOut.write(rbuf, 0, n)
                                    cliOut.flush()
                                    rxBytes += n
                                    RuntimeStats.totalRxBytes.addAndGet(n.toLong())
                                }
                            } catch (_: Exception) {
                            } finally {
                                try { cli.shutdownOutput() } catch (_: Exception) {}
                            }
                        }, "tgv6-rx-$cid").apply { isDaemon = true }
                        rxThread.start()
                        val tbuf = ByteArray(131072)
                        try {
                            while (!v6Sock.isClosed && !cli.isClosed) {
                                val n = cliIn.read(tbuf)
                                if (n <= 0) break
                                upOut.write(tbuf, 0, n)
                                upOut.flush()
                                txBytes += n
                                RuntimeStats.totalTxBytes.addAndGet(n.toLong())
                            }
                        } catch (_: Exception) {
                        } finally {
                            try { v6Sock.shutdownOutput() } catch (_: Exception) {}
                        }
                        try { rxThread.join(2000) } catch (_: Exception) {}
                        if (dbg) {
                            val dur = System.currentTimeMillis() - t0
                            RuntimeStats.debug("[DEV-TGWS#$cid] END DIRECT-V6 DC${obf.dcId} tx=${txBytes}B rx=${rxBytes}B dur=${dur}ms")
                        }
                        return true
                    } else {
                        ipv6DcBlockedUntilMs = System.currentTimeMillis() + 300_000L
                        if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] V6-DC post-SYN drop [$v6Ip]:443 -> fallback WSS")
                    }
                } catch (_: Exception) {
                    if (!v6Alive) ipv6DcBlockedUntilMs = System.currentTimeMillis() + 300_000L
                } finally {
                    try { v6Sock.close() } catch (_: Exception) {}
                }
            } else {
                ipv6DcBlockedUntilMs = System.currentTimeMillis() + 300_000L
            }
        }

        // Tier 2: Cloudflare WSS (/apiws) over IPv6 first, then IPv4 with TLS ClientHello split
        val wsConn = openCfWebSocket(obf.dcId, protectSocket, cid, dbg) ?: return false
        val (wsSock, wsIn, wsOut, chosenHost) = wsConn
        val wsWriteLock = Any()

        try {
            val splitter = MtprotoPacketSplitter(obf.protoTag, obf.shadowDec)
            var txBytes = 64L
            // Frame 1: exact 64-byte Obfuscated2 init packet (+ any pre-read trailing MTProto bytes)
            synchronized(wsWriteLock) {
                writeWsFrame(wsOut, 0x02, initBuf, 0, 64)
                if (preExtra != null && preExtra.isNotEmpty()) {
                    val initParts = splitter.feed(preExtra, preExtra.size)
                    for (p in initParts) {
                        writeWsFrame(wsOut, 0x02, p, 0, p.size)
                        txBytes += p.size
                    }
                }
                wsOut.flush()
            }
            RuntimeStats.totalTxBytes.addAndGet(txBytes)
            if (dbg) {
                RuntimeStats.debug(
                    "[DEV-TGWS#$cid] CONNECTED DC${obf.dcId} ($dstHost:$dstPort) -> $chosenHost (${System.currentTimeMillis() - t0}ms)"
                )
            }

            var rxBytes = 0L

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
                                    RuntimeStats.totalRxBytes.addAndGet(frame.payload.size.toLong())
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
            try {
                wsSock.sendBufferSize = 512 * 1024
                wsSock.receiveBufferSize = 512 * 1024
                cli.sendBufferSize = 512 * 1024
                cli.receiveBufferSize = 512 * 1024
            } catch (_: Exception) {}
            val buf = ByteArray(65536)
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
                                RuntimeStats.totalTxBytes.addAndGet(p.size.toLong())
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

    private fun openDirectIpv6Dc(
        ip6: String,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): Socket? {
        var s: Socket? = null
        return try {
            s = Socket()
            protectSocket(s)
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(InetAddress.getByName(ip6), 443), 1500)
            s.soTimeout = 0
            s
        } catch (e: Exception) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] V6-DC err [$ip6]:443: ${e.javaClass.simpleName}:${e.message}")
            try { s?.close() } catch (_: Exception) {}
            null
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

        // Fast path if WSS :443 was already proven blocked on this carrier recently
        if (now < preferWs80UntilMs) {
            var ws80Attempts = 0
            for (dom in domains) {
                if (ws80Attempts >= 2) break
                val host = "kws$dcId.$dom"
                ws80Attempts++
                val conn = tryConnectWs(host, useTls = false, protectSocket, cid, dbg)
                if (conn != null) {
                    preferredDomain = dom
                    return conn
                }
            }
            preferWs80UntilMs = 0L
        }

        // Phase 1 (Primary): Strict verified WSS TLS 1.3 (:443) across DNS + clean Cloudflare Anycast IPs
        var attempts = 0
        for (dom in domains) {
            if (attempts >= 4) break
            val host = "kws$dcId.$dom"
            val cdKey = "$dom:true"
            val cdUntil = cooldownUntilMs[cdKey]
            if (cdUntil != null && now < cdUntil) continue
            attempts++
            val conn = tryConnectWs(host, useTls = true, protectSocket, cid, dbg)
            if (conn != null) {
                preferredDomain = dom
                cooldownUntilMs.remove(cdKey)
                preferWs80UntilMs = 0L
                return conn
            } else {
                cooldownUntilMs[cdKey] = System.currentTimeMillis() + 30_000L
            }
        }

        // Phase 2 (Last-resort fallback ONLY if all TLS :443 endpoints failed on this carrier):
        // WS :80 carries Telegram's already end-to-end encrypted MTProto 2.0 + Obfuscated2 stream.
        var ws80Attempts = 0
        for (dom in domains) {
            if (ws80Attempts >= 2) break
            val host = "kws$dcId.$dom"
            ws80Attempts++
            val conn = tryConnectWs(host, useTls = false, protectSocket, cid, dbg)
            if (conn != null) {
                preferredDomain = dom
                preferWs80UntilMs = System.currentTimeMillis() + 180_000L
                return conn
            }
        }
        return null
    }

    /**
     * Wraps a connected TCP Socket so the very first TLS ClientHello record written by SSLSocket
     * is buffered across fragmented writes (Android Conscrypt frequently writes the 5-byte TLS
     * record header separately!) and split across the SNI into multiple valid RFC 5246/8446 TLS
     * records (+ optional TCP OOB byte), while preserving full TLS 1.3 + HTTPS cert verification.
     */
    internal class TlsClientHelloSplitSocket(
        private val delegate: Socket,
        private val useOob: Boolean = true,
        private val sleepMs: Long = 4L,
        private val useVerSplit: Boolean = false,
    ) : Socket() {
        private val splitOut: OutputStream = object : FilterOutputStream(delegate.getOutputStream()) {
            private var didSplit = false
            private val pending = ByteArrayOutputStream(2048)
            private var expectedTotal = -1

            private fun emitRawAndFinish(data: ByteArray) {
                didSplit = true
                pending.reset()
                out.write(data)
                out.flush()
            }

            private fun tryFlushSplit() {
                val cur = pending.toByteArray()
                if (cur.isEmpty()) return
                if ((cur[0].toInt() and 0xFF) != 0x16) {
                    emitRawAndFinish(cur)
                    return
                }
                if (cur.size < 5) return
                if ((cur[1].toInt() and 0xFF) != 0x03 || (cur[2].toInt() and 0xFF) !in 0x00..0x04) {
                    emitRawAndFinish(cur)
                    return
                }
                if (expectedTotal < 0) {
                    val recLen = ((cur[3].toInt() and 0xFF) shl 8) or (cur[4].toInt() and 0xFF)
                    if (recLen < 8 || 5 + recLen > 16384) {
                        emitRawAndFinish(cur)
                        return
                    }
                    expectedTotal = 5 + recLen
                }
                if (cur.size < expectedTotal) return

                didSplit = true
                pending.reset()
                val parsed = TlsSniParser.parseTlsRecord(cur, expectedTotal)
                val cuts = parsed?.splitOffsets
                    ?: listOf(5 + minOf(maxOf(2, (expectedTotal - 5) / 3), expectedTotal - 7))
                if (useVerSplit) {
                    val single = TlsSniParser.buildSingleWriteTlsRecords(cur, cuts, ver1 = 0x0300, ver2 = 0x0304)
                    if (single != null) {
                        out.write(single)
                        out.flush()
                        return
                    }
                }
                val recs = TlsSniParser.splitTlsRecordMulti(cur, cuts)
                if (recs != null && recs.size >= 2) {
                    for ((i, rec) in recs.withIndex()) {
                        out.write(rec)
                        out.flush()
                        if (i == 0 && useOob) {
                            try { delegate.sendUrgentData(0x61) } catch (_: Exception) {}
                        }
                        if (i < recs.size - 1 && sleepMs > 0L) {
                            try { Thread.sleep(sleepMs) } catch (_: InterruptedException) {}
                        }
                    }
                } else {
                    out.write(cur)
                    out.flush()
                }
            }

            override fun write(b: Int) {
                if (didSplit) {
                    out.write(b)
                    return
                }
                pending.write(b)
                tryFlushSplit()
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                if (didSplit) {
                    out.write(b, off, len)
                    return
                }
                pending.write(b, off, len)
                tryFlushSplit()
            }

            override fun flush() {
                if (didSplit) {
                    out.flush()
                }
            }
        }

        override fun getInputStream(): InputStream = delegate.getInputStream()
        override fun getOutputStream(): OutputStream = splitOut
        override fun close() = delegate.close()
        override fun isClosed(): Boolean = delegate.isClosed
        override fun isConnected(): Boolean = delegate.isConnected
        override fun isBound(): Boolean = delegate.isBound
        override fun getInetAddress(): InetAddress? = delegate.inetAddress
        override fun getPort(): Int = delegate.port
        override fun getLocalAddress(): InetAddress = delegate.localAddress
        override fun getLocalPort(): Int = delegate.localPort
        override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
        override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout(): Int = delegate.soTimeout
        override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
        override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
        override fun shutdownInput() = delegate.shutdownInput()
        override fun shutdownOutput() = delegate.shutdownOutput()
        override fun isInputShutdown(): Boolean = delegate.isInputShutdown
        override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
    }

    private fun tryConnectWs(
        host: String,
        useTls: Boolean,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): WsConn? {
        val port = if (useTls) 443 else 80
        val allAddrs = try {
            InetAddress.getAllByName(host).toList()
        } catch (e: Exception) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] DNS err $host: ${e.javaClass.simpleName}:${e.message}")
            emptyList()
        }
        val now = System.currentTimeMillis()
        val v6 = allAddrs.firstOrNull { it is Inet6Address }

        // Prefer Cloudflare IPv6 first (much less throttled by TSPU on dual-stack networks)
        if (v6 != null && now >= cfV6BlockedUntilMs) {
            val connV6 = tryConnectWsAddr(host, v6, port, useTls, splitTls = false, useOob = false, protectSocket, cid, dbg)
            if (connV6 != null) return connV6
            cfV6BlockedUntilMs = System.currentTimeMillis() + 300_000L
        }

        // Build ordered IPv4 candidate list: cached working CF IP -> non-dead DNS IPv4s -> clean Anycast IPv4 edges
        val v4Targets = ArrayList<InetAddress>(6)
        val seenIp = HashSet<String>()
        fun addIpStr(ipStr: String?) {
            if (ipStr.isNullOrBlank() || !seenIp.add(ipStr)) return
            if (useTls && isDeadCfIp(ipStr)) return
            try {
                v4Targets.add(InetAddress.getByName(ipStr))
            } catch (_: Exception) {}
        }

        if (useTls) {
            addIpStr(preferredCfIp)
        }
        for (a in allAddrs) {
            if (a is Inet4Address) {
                addIpStr(a.hostAddress)
            }
        }
        if (useTls) {
            var addedFallback = 0
            for (ip in CF_ANYCAST_FALLBACK_IPS) {
                if (addedFallback >= 3) break
                if (ip !in seenIp && !isDeadCfIp(ip)) {
                    addIpStr(ip)
                    addedFallback++
                }
            }
        } else if (v4Targets.isEmpty()) {
            addIpStr(CF_ANYCAST_FALLBACK_IPS.first())
        }

        for (target in v4Targets.take(4)) {
            val ipStr = target.hostAddress ?: continue
            if (useTls && isDeadCfIp(ipStr)) continue
            if (useTls) {
                cfHandshakeSem.acquire()
                try {
                    if (isDeadCfIp(ipStr)) continue
                    val tryOob = System.currentTimeMillis() >= cfOobBlockedUntilMs
                    if (tryOob) {
                        val (connOob, connectFailed) = tryConnectWsAddrDetailed(host, target, port, useTls = true, splitTls = true, useOob = true, protectSocket, cid, dbg)
                        if (connOob != null) {
                            preferredCfIp = ipStr
                            deadCfIps.remove(ipStr)
                            return connOob
                        }
                        if (connectFailed) {
                            markDeadCfIp(ipStr)
                            continue
                        }
                    }
                    val (connNoOob, _) = tryConnectWsAddrDetailed(host, target, port, useTls = true, splitTls = true, useOob = false, protectSocket, cid, dbg)
                    if (connNoOob != null) {
                        preferredCfIp = ipStr
                        deadCfIps.remove(ipStr)
                        if (tryOob) {
                            // OOB timed out on this carrier while plain split succeeded -> skip OOB for 5 min
                            cfOobBlockedUntilMs = System.currentTimeMillis() + 300_000L
                        }
                        return connNoOob
                    }
                    // Both OOB and non-OOB failed (TCP connect or TLS read timeout) -> cooldown this IP
                    markDeadCfIp(ipStr)
                } finally {
                    cfHandshakeSem.release()
                }
            } else {
                val conn80 = tryConnectWsAddr(host, target, port, useTls = false, splitTls = false, useOob = false, protectSocket, cid, dbg)
                if (conn80 != null) return conn80
            }
        }
        return null
    }

    private fun tryConnectWsAddr(
        host: String,
        resolved: InetAddress,
        port: Int,
        useTls: Boolean,
        splitTls: Boolean,
        useOob: Boolean,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): WsConn? = tryConnectWsAddrDetailed(host, resolved, port, useTls, splitTls, useOob, protectSocket, cid, dbg).first

    private fun tryConnectWsAddrDetailed(
        host: String,
        resolved: InetAddress,
        port: Int,
        useTls: Boolean,
        splitTls: Boolean,
        useOob: Boolean,
        protectSocket: (Socket) -> Boolean,
        cid: Int,
        dbg: Boolean,
    ): Pair<WsConn?, Boolean> {
        var raw: Socket? = null
        var sock: Socket? = null
        var connected = false
        val ipTag = if (resolved is Inet6Address) "v6" else "v4"
        val ipStr = resolved.hostAddress ?: "?"
        try {
            raw = Socket()
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(resolved, port), if (resolved is Inet6Address) 1600 else 1800)
            connected = true
            sock = if (useTls) {
                val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
                val baseSock: Socket = if (splitTls) TlsClientHelloSplitSocket(raw, useOob = useOob) else raw
                val ssl = sf.createSocket(baseSock, host, port, true) as SSLSocket
                ssl.soTimeout = 2200
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
                ssl
            } else {
                raw.soTimeout = 2200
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
                if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] WS fail $host@$ipStr ($ipTag split=$splitTls oob=$useOob): status=$statusLine upg=$upgradeOk acc=$acceptOk")
                try { sock.close() } catch (_: Exception) {}
                return null to false
            }
            sock.soTimeout = 0
            return WsConn(sock, inp, out, "$host:$port@$ipStr($ipTag)") to false
        } catch (e: Exception) {
            if (dbg) RuntimeStats.debug("[DEV-TGWS#$cid] WS err $host@$ipStr ($ipTag tls=$useTls split=$splitTls oob=$useOob): ${e.javaClass.simpleName}:${e.message}")
            try { sock?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
            return null to !connected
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
        val hdrLen = when {
            len < 126 -> 6
            len < 65536 -> 8
            else -> 14
        }
        val frame = ByteArray(hdrLen + len)
        frame[0] = (0x80 or (opcode and 0x0F)).toByte()
        var pos = 2
        when {
            len < 126 -> frame[1] = (0x80 or len).toByte()
            len < 65536 -> {
                frame[1] = (0x80 or 126).toByte()
                frame[2] = ((len ushr 8) and 0xFF).toByte()
                frame[3] = (len and 0xFF).toByte()
                pos = 4
            }
            else -> {
                frame[1] = (0x80 or 127).toByte()
                val l = len.toLong()
                for (i in 0 until 8) {
                    frame[2 + i] = ((l ushr (56 - i * 8)) and 0xFF).toByte()
                }
                pos = 10
            }
        }
        frame[pos] = mask[0]
        frame[pos + 1] = mask[1]
        frame[pos + 2] = mask[2]
        frame[pos + 3] = mask[3]
        val m0 = mask[0].toInt() and 0xFF
        val m1 = mask[1].toInt() and 0xFF
        val m2 = mask[2].toInt() and 0xFF
        val m3 = mask[3].toInt() and 0xFF
        val bodyOff = pos + 4
        var i = 0
        while (i + 3 < len) {
            frame[bodyOff + i] = ((data[off + i].toInt() and 0xFF) xor m0).toByte()
            frame[bodyOff + i + 1] = ((data[off + i + 1].toInt() and 0xFF) xor m1).toByte()
            frame[bodyOff + i + 2] = ((data[off + i + 2].toInt() and 0xFF) xor m2).toByte()
            frame[bodyOff + i + 3] = ((data[off + i + 3].toInt() and 0xFF) xor m3).toByte()
            i += 4
        }
        while (i < len) {
            frame[bodyOff + i] = ((data[off + i].toInt() and 0xFF) xor (mask[i and 3].toInt() and 0xFF)).toByte()
            i++
        }
        out.write(frame)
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
