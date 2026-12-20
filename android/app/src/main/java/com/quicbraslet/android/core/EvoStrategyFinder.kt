package com.quicbraslet.android.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.Random
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * 6-gene DPI bypass strategy genome compatible byte-for-byte with Windows Rust `evo1:...` codec.
 */
data class StrategyGenome(
    val ver1: Int,
    val ver2: Int,
    val splitMode: String,
    val cutMode: String,
    val delayMs: Int,
    val extra: String,
) {
    fun code(): String {
        if (splitMode == "plain") return "evo1:PLAIN"
        return String.format(
            Locale.US,
            "evo1:%04x/%04x:%s:%s:%dms:%s",
            ver1 and 0xFFFF,
            ver2 and 0xFFFF,
            splitMode,
            cutMode,
            delayMs,
            extra,
        )
    }

    fun cleanlinessBonus(): Double {
        if (splitMode == "plain") return 20.0
        var score = 15.0
        if (extra.startsWith("ttl")) {
            score -= 8.0
        } else if (extra == "oob") {
            score -= 3.0
        }
        if (splitMode == "tls_1w") {
            score += 2.0
        }
        if (delayMs > 0) {
            score -= minOf(4.0, delayMs * 0.25)
        }
        return score
    }
}

data class ProbeResult(
    val genome: StrategyGenome,
    val score: Double,
    val stage: String, // IP_BLOCK | DROP | RST | TLS_OK | THROTTLE_16KB | PASS
    val httpStatus: String,
    val bodyBytes: Int,
    val ms: Int,
    val err: String = "",
)

data class EvoResult(
    val family: String,
    val host: String,
    val resolvedIp: String,
    val status: String, // NOT_BLOCKED | IP_BLOCKED | PASS | UNVERIFIED | THROTTLE_16KB | FAIL | CANCELLED
    val bestCode: String,
    val score: Double,
    val verified2Of2: Boolean,
    val ms: Int,
    val bodyBytes: Int,
    val candidatesCount: Int,
    val passCount: Int,
    val details: String = "",
) {
    fun canAutoSave(): Boolean {
        if (!verified2Of2) return false
        if (EvoStrategyFinder.familyTarget(family)?.id != family) return false
        val parsed = EvoStrategyFinder.parseEvoCode(bestCode) ?: return false
        return when (status) {
            "NOT_BLOCKED" -> parsed.splitMode == "plain"
            "PASS" -> parsed.splitMode != "plain"
            else -> false
        }
    }
}

data class EvoTargetFamily(
    val id: String,
    val labelRu: String,
    val host: String,
    val path: String,
)

object EvoStrategyFinder {
    const val MIN_PASS_BODY_BYTES = 24576
    const val FAST_DETECT_BODY_BYTES = 4096
    const val THROTTLE_RX_MIN = 10000
    const val THROTTLE_RX_MAX = 22500

    val VALID_VERSIONS = setOf(0x0300, 0x0301, 0x0303, 0x0304)
    val VALID_SPLIT_MODES = setOf("plain", "tls_1w", "tls_mw", "tcp_mw", "tls_shred2", "tls_3w")
    val VALID_CUT_MODES = setOf("none", "sni_mid", "pos1_sni", "before_sni_mid", "ext_mid")
    val VALID_DELAYS = setOf(0, 1, 2, 5, 12)
    val VALID_EXTRAS = setOf("none", "oob", "ttl3", "ttl5")

    val TARGET_FAMILIES = listOf(
        EvoTargetFamily("youtube", "YouTube", "www.youtube.com", "/"),
        EvoTargetFamily("meta", "Instagram / Meta", "www.instagram.com", "/"),
        EvoTargetFamily("discord", "Discord", "discord.com", "/"),
        EvoTargetFamily("ech", "ECH / Cloudflare", "rutracker.org", "/forum/index.php"),
    )

    val PLAIN_GENOME = StrategyGenome(0x0301, 0x0301, "plain", "none", 0, "none")

    val SEED_GENOMES: List<StrategyGenome> = listOf(
        PLAIN_GENOME,
        StrategyGenome(0x0300, 0x0304, "tls_1w", "sni_mid", 0, "none"),
        StrategyGenome(0x0300, 0x0300, "tls_1w", "pos1_sni", 0, "none"),
        StrategyGenome(0x0300, 0x0304, "tls_shred2", "sni_mid", 0, "none"),
        StrategyGenome(0x0300, 0x0304, "tls_mw", "sni_mid", 0, "none"),
        StrategyGenome(0x0301, 0x0301, "tls_mw", "pos1_sni", 2, "none"),
        StrategyGenome(0x0301, 0x0301, "tcp_mw", "pos1_sni", 0, "none"),
        StrategyGenome(0x0301, 0x0301, "tcp_mw", "before_sni_mid", 2, "oob"),
        StrategyGenome(0x0300, 0x0304, "tls_3w", "ext_mid", 5, "none"),
        StrategyGenome(0x0303, 0x0300, "tls_1w", "before_sni_mid", 0, "none"),
    )

    fun familyTarget(familyId: String): EvoTargetFamily? {
        val norm = when (familyId.trim().lowercase(Locale.ROOT)) {
            "youtube", "google" -> "youtube"
            "meta", "instagram" -> "meta"
            "discord", "cloudflare" -> "discord"
            "ech", "rutracker" -> "ech"
            else -> return null
        }
        return TARGET_FAMILIES.firstOrNull { it.id == norm }
    }

    fun familyForHost(host: String): String? {
        val h = host.lowercase(Locale.ROOT).trim().trimEnd('.')
        return when {
            h.isEmpty() -> null
            DomainRouter.domainMatches(
                h,
                listOf(
                    "youtube.com",
                    "youtu.be",
                    "googlevideo.com",
                    "ytimg.com",
                    "ggpht.com",
                    "xn--ngstr-lra8j.com",
                    "yt3.googleusercontent.com",
                    "youtubei.googleapis.com",
                    "jnn-pa.googleapis.com",
                )
            ) -> "youtube"
            DomainRouter.domainMatches(h, DomainRouter.META_NO_OOB_SUFFIXES) -> "meta"
            DomainRouter.domainMatches(h, listOf("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")) -> "discord"
            DomainRouter.domainMatches(h, listOf("rutracker.org", "rutracker.cc", "rutracker.wiki", "rutor.info", "rutor.is", "cloudflare.com", "cloudflare-ech.com")) -> "ech"
            else -> null
        }
    }

    fun formatEvoCode(g: StrategyGenome): String = g.code()

    fun parseEvoCode(raw: String): StrategyGenome? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        if (s.equals("evo1:PLAIN", ignoreCase = true)) {
            return PLAIN_GENOME
        }
        val parts = s.split(':')
        if (parts.size != 6) return null
        if (!parts[0].equals("evo1", ignoreCase = true)) return null
        val vers = parts[1].split('/')
        fun isHex4(v: String): Boolean =
            v.length == 4 && v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
        if (vers.size != 2 || !isHex4(vers[0]) || !isHex4(vers[1])) return null
        val ver1 = vers[0].toIntOrNull(16) ?: return null
        val ver2 = vers[1].toIntOrNull(16) ?: return null
        if (ver1 !in VALID_VERSIONS || ver2 !in VALID_VERSIONS) return null

        val splitMode = parts[2].lowercase(Locale.ROOT)
        if (splitMode !in VALID_SPLIT_MODES) return null
        val cutMode = parts[3].lowercase(Locale.ROOT)
        if (cutMode !in VALID_CUT_MODES) return null

        val delayRaw = parts[4].lowercase(Locale.ROOT)
        if (!delayRaw.endsWith("ms")) return null
        val delayDigits = delayRaw.removeSuffix("ms")
        if (delayDigits.isEmpty() || !delayDigits.all { it in '0'..'9' }) return null
        val delayMs = delayDigits.toIntOrNull() ?: return null
        if (delayMs !in VALID_DELAYS) return null

        val extra = parts[5].lowercase(Locale.ROOT)
        if (extra !in VALID_EXTRAS) return null
        if (splitMode == "plain") return PLAIN_GENOME
        return StrategyGenome(ver1, ver2, splitMode, cutMode, delayMs, extra)
    }

    internal fun computePayloadCuts(payload: ByteArray, host: String, cutMode: String): List<Int> {
        val details = TlsSniParser.parseClientHelloDetails(payload, 0, payload.size)
        val hb = host.toByteArray(Charsets.US_ASCII)
        val sniStartInPayload: Int
        val sniMidInPayload: Int
        if (details != null) {
            sniStartInPayload = details.sniOffsetInCh
            val cutsRec = TlsSniParser.computeSplitOffsets(details.sni, details.sniOffsetInCh + 5)
            sniMidInPayload = (cutsRec.last() - 5).coerceIn(1, payload.size - 1)
        } else {
            val found = indexOfBytes(payload, payload.size, hb)
            if (found >= 0) {
                sniStartInPayload = found
                sniMidInPayload = found + maxOf(1, hb.size / 2)
            } else {
                sniStartInPayload = maxOf(2, payload.size / 3)
                sniMidInPayload = maxOf(3, payload.size / 2)
            }
        }
        val extStartInPayload = maxOf(2, minOf(sniStartInPayload - 9, payload.size - 2))
        val rawCuts = when (cutMode) {
            "sni_mid" -> listOf(sniMidInPayload)
            "pos1_sni" -> listOf(1, sniMidInPayload)
            "before_sni_mid" -> listOf(maxOf(2, sniStartInPayload), sniMidInPayload)
            "ext_mid" -> listOf(extStartInPayload, sniMidInPayload)
            else -> listOf(sniMidInPayload)
        }
        return rawCuts.map { it.coerceIn(1, payload.size - 1) }.distinct().sorted()
    }

    /**
     * Transform a TLS ClientHello record into wire segments according to [g].
     * For single-write modes (`tls_1w`, `tls_shred2`, `plain`), returns a 1-element list.
     * For multi-write modes (`tls_mw`, `tls_3w`, `tcp_mw`), returns each chunk to be sent sequentially.
     */
    fun transformClientHello(rawCh: ByteArray, host: String, g: StrategyGenome): List<ByteArray> {
        if (g.splitMode == "plain" || rawCh.size < 40 || (rawCh[0].toInt() and 0xFF) != 0x16) {
            return listOf(rawCh)
        }
        val recLen = ((rawCh[3].toInt() and 0xFF) shl 8) or (rawCh[4].toInt() and 0xFF)
        if (recLen < 12 || 5 + recLen > rawCh.size) {
            return listOf(rawCh)
        }
        val payload = rawCh.copyOfRange(5, 5 + recLen)
        val trailing = if (5 + recLen < rawCh.size) rawCh.copyOfRange(5 + recLen, rawCh.size) else ByteArray(0)
        val cuts = computePayloadCuts(payload, host, g.cutMode)
        if (cuts.isEmpty()) return listOf(rawCh)

        if (g.splitMode == "tcp_mw") {
            val pts = (listOf(0) + cuts.map { it + 5 } + listOf(rawCh.size)).distinct().sorted()
            val out = ArrayList<ByteArray>(pts.size)
            for (i in 0 until pts.size - 1) {
                if (pts[i] < pts[i + 1]) {
                    out.add(rawCh.copyOfRange(pts[i], pts[i + 1]))
                }
            }
            return if (out.isNotEmpty()) out else listOf(rawCh)
        }

        if (g.splitMode == "tls_shred2") {
            val hb = host.toByteArray(Charsets.US_ASCII)
            val sniStart = (TlsSniParser.parseClientHelloDetails(payload, 0, payload.size)?.sniOffsetInCh
                ?: indexOfBytes(payload, payload.size, hb).takeIf { it >= 0 }
                ?: maxOf(2, payload.size / 3)).coerceIn(0, payload.size)
            val endSni = minOf(payload.size, sniStart + hb.size)
            val recs = ByteArrayOutputStream(rawCh.size + 64)
            if (sniStart > 0) {
                writeTlsRecord(recs, g.ver1, payload, 0, sniStart)
            }
            var cur = sniStart
            var toggle = 0
            while (cur < endSni) {
                val segEnd = minOf(endSni, cur + 2)
                val v = if (toggle % 2 == 0) g.ver2 else g.ver1
                writeTlsRecord(recs, v, payload, cur, segEnd - cur)
                cur = segEnd
                toggle++
            }
            if (endSni < payload.size) {
                writeTlsRecord(recs, g.ver2, payload, endSni, payload.size - endSni)
            }
            if (trailing.isNotEmpty()) {
                recs.write(trailing)
            }
            return listOf(recs.toByteArray())
        }

        val pts = (listOf(0) + cuts + listOf(payload.size)).distinct().sorted()
        val recs = ArrayList<ByteArray>(pts.size)
        for (i in 0 until pts.size - 1) {
            val start = pts[i]
            val end = pts[i + 1]
            if (end <= start) continue
            val v = if (i == 0) g.ver1 else g.ver2
            val isLast = (i == pts.size - 2)
            val tailLen = if (isLast) trailing.size else 0
            val segLen = end - start
            val r = ByteArray(5 + segLen + tailLen)
            r[0] = 0x16
            r[1] = ((v ushr 8) and 0xFF).toByte()
            r[2] = (v and 0xFF).toByte()
            r[3] = ((segLen ushr 8) and 0xFF).toByte()
            r[4] = (segLen and 0xFF).toByte()
            System.arraycopy(payload, start, r, 5, segLen)
            if (tailLen > 0) {
                System.arraycopy(trailing, 0, r, 5 + segLen, tailLen)
            }
            recs.add(r)
        }
        if (recs.isEmpty()) return listOf(rawCh)
        if (g.splitMode == "tls_1w") {
            val combined = ByteArrayOutputStream(rawCh.size + recs.size * 5)
            for (r in recs) combined.write(r)
            return listOf(combined.toByteArray())
        }
        return recs
    }

    fun sendWithGenome(remote: Socket, out: OutputStream, rawCh: ByteArray, host: String, g: StrategyGenome) {
        val parts = transformClientHello(rawCh, host, g)
        for ((i, chunk) in parts.withIndex()) {
            if (g.extra == "oob" && i == 1) {
                try {
                    remote.sendUrgentData(0x00)
                } catch (_: Exception) {}
            }
            out.write(chunk)
            out.flush()
            if (g.delayMs > 0 && i < parts.size - 1) {
                try {
                    Thread.sleep(g.delayMs.toLong())
                } catch (_: InterruptedException) {}
            }
        }
    }

    internal fun classifyHttpResponse(
        rawBytes: ByteArray,
        ms: Int,
        g: StrategyGenome,
        minBodyBytes: Int = MIN_PASS_BODY_BYTES,
    ): ProbeResult {
        val sepIdx = indexOfBytes(rawBytes, rawBytes.size, byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte()))
        if (sepIdx < 0) {
            return ProbeResult(g, 45.0, "TLS_OK", "", 0, ms, "no http head")
        }
        val headStr = String(rawBytes, 0, sepIdx, Charsets.ISO_8859_1)
        val statusLine = headStr.lineSequence().firstOrNull()?.trim() ?: ""
        val statusCode = if (statusLine.startsWith("HTTP/")) {
            statusLine.split(' ').getOrNull(1)?.toIntOrNull()
        } else {
            null
        }
        val bodyLen = (rawBytes.size - (sepIdx + 4)).coerceAtLeast(0)
        if (statusCode == null || statusCode !in 100..399) {
            return ProbeResult(g, 45.0, "TLS_OK", statusLine, bodyLen, ms, "http status=${statusCode ?: "malformed"}")
        }
        val totalRx = rawBytes.size
        if (totalRx in THROTTLE_RX_MIN..THROTTLE_RX_MAX && bodyLen < minBodyBytes) {
            return ProbeResult(g, 65.0, "THROTTLE_16KB", statusLine, bodyLen, ms)
        }
        if (bodyLen < minBodyBytes) {
            return ProbeResult(g, 45.0, "TLS_OK", statusLine, bodyLen, ms, "short body ${bodyLen}B < ${minBodyBytes}B")
        }
        val latBonus = maxOf(0.0, 10.0 - ms / 250.0)
        val score = minOf(100.0, 75.0 + g.cleanlinessBonus() + latBonus)
        val rounded = Math.round(score * 10.0) / 10.0
        return ProbeResult(g, rounded, "PASS", statusLine, bodyLen, ms)
    }

    fun resolveDirectIpv4(
        host: String,
        protectDatagram: (DatagramSocket) -> Boolean = { true },
    ): String? {
        val h = host.lowercase(Locale.ROOT).trim().trimEnd('.')
        if (h.isEmpty()) return null
        val q = DnsParser.buildAQuery(h, txId = Random().nextInt(0xFFFF) and 0xFFFF)
        if (q != null) {
            for (resolver in listOf("8.8.8.8", "1.1.1.1", "77.88.8.8")) {
                var ds: DatagramSocket? = null
                try {
                    ds = DatagramSocket()
                    protectDatagram(ds)
                    ds.soTimeout = 1200
                    ds.send(DatagramPacket(q, q.size, InetAddress.getByName(resolver), 53))
                    val buf = ByteArray(1500)
                    val rp = DatagramPacket(buf, buf.size)
                    ds.receive(rp)
                    val ips = DnsParser.parseAAnswers(buf, rp.length).filter { isPublicIpv4(it) }
                    if (ips.isNotEmpty()) return ips[0]
                } catch (_: Exception) {
                } finally {
                    try { ds?.close() } catch (_: Exception) {}
                }
            }
        }
        return try {
            InetAddress.getAllByName(h)
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .firstOrNull { isPublicIpv4(it) }
        } catch (_: Exception) {
            null
        }
    }

    fun evaluateGenomeSync(
        ip: String,
        host: String,
        path: String,
        g: StrategyGenome,
        timeoutMs: Int = 2600,
        minBodyBytes: Int = MIN_PASS_BODY_BYTES,
        protectSocket: (Socket) -> Boolean = { true },
    ): ProbeResult {
        val t0 = System.nanoTime()
        fun elapsedMs(): Int = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)

        val remote = Socket()
        try {
            protectSocket(remote)
            remote.tcpNoDelay = true
            remote.connect(InetSocketAddress(ip, 443), 1600)
        } catch (e: Exception) {
            try { remote.close() } catch (_: Exception) {}
            return ProbeResult(g, 0.0, "IP_BLOCK", "", 0, elapsedMs(), (e.message ?: e.javaClass.simpleName).take(50))
        }

        var localSrv: ServerSocket? = null
        var localCli: Socket? = null
        var localAccepted: Socket? = null
        var sslSock: SSLSocket? = null
        var hsOk = false
        var totalRx = 0
        try {
            remote.soTimeout = timeoutMs
            val srv = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
            localSrv = srv
            val cli = Socket()
            cli.connect(InetSocketAddress("127.0.0.1", srv.localPort), 1000)
            localCli = cli
            val accepted = srv.accept()
            localAccepted = accepted
            cli.soTimeout = timeoutMs
            accepted.soTimeout = timeoutMs

            val c2sThread = Thread({
                try {
                    val accIn = accepted.getInputStream()
                    val remOut = remote.getOutputStream()
                    val first = readTlsClientHelloOnce(accIn)
                    if (first != null) {
                        if ((first[0].toInt() and 0xFF) == 0x16) {
                            sendWithGenome(remote, remOut, first, host, g)
                        } else {
                            remOut.write(first)
                            remOut.flush()
                        }
                        val buf = ByteArray(16384)
                        while (true) {
                            val n = accIn.read(buf)
                            if (n <= 0) break
                            remOut.write(buf, 0, n)
                            remOut.flush()
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    try { remote.shutdownOutput() } catch (_: Exception) {}
                }
            }, "evo-c2s").apply { isDaemon = true }

            val s2cThread = Thread({
                try {
                    val remIn = remote.getInputStream()
                    val accOut = accepted.getOutputStream()
                    val buf = ByteArray(16384)
                    while (true) {
                        val n = remIn.read(buf)
                        if (n <= 0) break
                        accOut.write(buf, 0, n)
                        accOut.flush()
                    }
                } catch (_: Exception) {
                } finally {
                    try { accepted.shutdownOutput() } catch (_: Exception) {}
                }
            }, "evo-s2c").apply { isDaemon = true }

            c2sThread.start()
            s2cThread.start()

            val sf = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = sf.createSocket(cli, host, 443, true) as SSLSocket
            sslSock = ssl
            ssl.soTimeout = timeoutMs
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            ssl.sslParameters = params
            ssl.startHandshake()
            val hv = HttpsURLConnection.getDefaultHostnameVerifier()
            if (!hv.verify(host, ssl.session)) {
                throw javax.net.ssl.SSLPeerUnverifiedException("Hostname mismatch for $host")
            }
            hsOk = true

            val req = (
                "GET $path HTTP/1.1\r\n" +
                    "Host: $host\r\n" +
                    "User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36\r\n" +
                    "Accept-Encoding: identity\r\n" +
                    "Connection: close\r\n\r\n"
                ).toByteArray(Charsets.US_ASCII)
            val sslOut = ssl.outputStream
            sslOut.write(req)
            sslOut.flush()

            val sslIn = ssl.inputStream
            val collected = ByteArrayOutputStream(minBodyBytes + 4096)
            val buf = ByteArray(8192)
            val maxRead = maxOf(minBodyBytes + 4096, 48000)
            val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
            while (System.nanoTime() < deadlineNs && totalRx < maxRead) {
                val n = try {
                    sslIn.read(buf)
                } catch (_: SocketTimeoutException) {
                    break
                }
                if (n <= 0) break
                collected.write(buf, 0, n)
                totalRx += n
            }
            return classifyHttpResponse(collected.toByteArray(), elapsedMs(), g, minBodyBytes)
        } catch (e: Exception) {
            val ms = elapsedMs()
            val msg = "${e.javaClass.simpleName}:${e.message ?: ""}".take(45)
            val low = msg.lowercase(Locale.ROOT)
            val stage = if (hsOk) "TLS_OK" else if ("reset" in low || "epipe" in low || "broken pipe" in low) "RST" else "DROP"
            val score = if (hsOk) 45.0 else if (stage == "RST") 10.0 else 5.0
            return ProbeResult(g, score, stage, "", totalRx, ms, msg)
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { localCli?.close() } catch (_: Exception) {}
            try { localAccepted?.close() } catch (_: Exception) {}
            try { localSrv?.close() } catch (_: Exception) {}
            try { remote.close() } catch (_: Exception) {}
        }
    }

    fun mutateAndCrossover(
        parents: List<StrategyGenome>,
        seen: MutableSet<StrategyGenome>,
        count: Int = 8,
        rng: Random = Random(),
    ): List<StrategyGenome> {
        if (parents.isEmpty()) return emptyList()
        val vers = listOf(0x0300, 0x0301, 0x0303, 0x0304)
        val modes = listOf("tls_1w", "tls_mw", "tcp_mw", "tls_shred2", "tls_3w")
        val cuts = listOf("sni_mid", "pos1_sni", "before_sni_mid", "ext_mid")
        val delays = listOf(0, 1, 2, 5, 12)
        val extras = listOf("none", "oob")
        val out = ArrayList<StrategyGenome>(count)
        var attempts = 0
        while (out.size < count && attempts < 100) {
            attempts++
            val p1 = parents[rng.nextInt(parents.size)]
            val p2 = parents[rng.nextInt(parents.size)]
            val v1Pick = when (rng.nextInt(3)) {
                0 -> p1.ver1
                1 -> p2.ver1
                else -> vers[rng.nextInt(vers.size)]
            }
            val v2Pick = when (rng.nextInt(3)) {
                0 -> p1.ver2
                1 -> p2.ver2
                else -> vers[rng.nextInt(vers.size)]
            }
            val modePick = if (rng.nextInt(2) == 0 && p1.splitMode != "plain") {
                p1.splitMode
            } else {
                modes[rng.nextInt(modes.size)]
            }
            val cutPick = when (rng.nextInt(3)) {
                0 -> if (p1.cutMode != "none") p1.cutMode else "sni_mid"
                1 -> if (p2.cutMode != "none") p2.cutMode else "pos1_sni"
                else -> cuts[rng.nextInt(cuts.size)]
            }
            val delayPick = when (rng.nextInt(3)) {
                0 -> p1.delayMs
                1 -> p2.delayMs
                else -> delays[rng.nextInt(delays.size)]
            }
            val extraPick = if (rng.nextInt(2) == 0) p1.extra else extras[rng.nextInt(extras.size)]
            val g = StrategyGenome(v1Pick, v2Pick, modePick, cutPick, delayPick, extraPick)
            if (seen.add(g)) {
                out.add(g)
            }
        }
        return out
    }

    fun discover(
        familyId: String,
        protectSocket: (Socket) -> Boolean = { true },
        protectDatagram: (DatagramSocket) -> Boolean = { true },
        cancelFlag: AtomicBoolean? = null,
        onProgress: ((String) -> Unit)? = null,
    ): EvoResult {
        val fam = familyTarget(familyId)
            ?: return EvoResult(
                familyId.trim().lowercase(Locale.ROOT),
                "",
                "",
                "FAIL",
                "",
                0.0,
                false,
                1,
                0,
                0,
                0,
                "Неизвестное семейство: $familyId",
            )
        val t0 = System.nanoTime()
        fun elapsedMs(): Int = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)

        onProgress?.invoke("Определяю реальный IP для ${fam.host}...")
        val ip = resolveDirectIpv4(fam.host, protectDatagram)
        if (ip == null) {
            return EvoResult(fam.id, fam.host, "", "FAIL", "", 0.0, false, elapsedMs(), 0, 0, 0, "Не удалось определить публичный IPv4")
        }
        if (cancelFlag?.get() == true) {
            return EvoResult(fam.id, fam.host, ip, "CANCELLED", "", 0.0, false, elapsedMs(), 0, 0, 0, "Отменено")
        }

        onProgress?.invoke("Проверка PLAIN (${fam.host} -> $ip)...")
        val plainRes = evaluateGenomeSync(ip, fam.host, fam.path, PLAIN_GENOME, timeoutMs = 2200, protectSocket = protectSocket)
        if (plainRes.stage == "IP_BLOCK") {
            return EvoResult(fam.id, fam.host, ip, "IP_BLOCKED", PLAIN_GENOME.code(), 0.0, false, elapsedMs(), 0, 1, 0, "IP заблокирован, используй режим Онлайн")
        }
        if (plainRes.stage == "PASS" && cancelFlag?.get() != true) {
            onProgress?.invoke("Контрольная проверка PLAIN 2/2 (${fam.host})...")
            val plain2 = evaluateGenomeSync(ip, fam.host, fam.path, PLAIN_GENOME, timeoutMs = 2200, protectSocket = protectSocket)
            if (plain2.stage == "PASS") {
                return EvoResult(
                    fam.id, fam.host, ip, "NOT_BLOCKED", PLAIN_GENOME.code(),
                    plainRes.score, true, elapsedMs(), plainRes.bodyBytes, 2, 2,
                    "Прямой доступ открыт без обхода"
                )
            }
        }

        val pool = Executors.newFixedThreadPool(9)
        try {
            if (cancelFlag?.get() == true) {
                return EvoResult(fam.id, fam.host, ip, "CANCELLED", "", 0.0, false, elapsedMs(), 0, 1, 0, "Отменено")
            }
            onProgress?.invoke("Поколение 0: параллельный тест 9 стратегий...")
            val seen = HashSet<StrategyGenome>(SEED_GENOMES)
            val gen0Seeds = SEED_GENOMES.drop(1)
            val gen0Futures = pool.invokeAll(gen0Seeds.map { g ->
                Callable { evaluateGenomeSync(ip, fam.host, fam.path, g, timeoutMs = 2500, protectSocket = protectSocket) }
            })
            val allResults = ArrayList<ProbeResult>(32)
            allResults.add(plainRes)
            for (f in gen0Futures) {
                allResults.add(f.get())
            }
            allResults.sortByDescending { it.score }
            var best = allResults[0]

            for (genIdx in 1..2) {
                if (cancelFlag?.get() == true) break
                if (best.stage == "PASS" && best.score >= 80.0) break
                onProgress?.invoke("Поколение $genIdx: эволюционный подбор...")
                val parents = allResults.take(3).map { it.genome }
                val children = mutateAndCrossover(parents, seen, count = 8)
                if (children.isEmpty()) break
                val childFutures = pool.invokeAll(children.map { g ->
                    Callable { evaluateGenomeSync(ip, fam.host, fam.path, g, timeoutMs = 2500, protectSocket = protectSocket) }
                })
                for (f in childFutures) allResults.add(f.get())
                allResults.sortByDescending { it.score }
                best = allResults[0]
            }

            var verified = false
            if (best.stage == "PASS" && cancelFlag?.get() != true) {
                onProgress?.invoke("Контрольная проверка 2/2 (${best.genome.code()})...")
                val v2 = evaluateGenomeSync(ip, fam.host, fam.path, best.genome, timeoutMs = 2500, protectSocket = protectSocket)
                verified = v2.stage == "PASS"
            }

            val passCount = allResults.count { it.stage == "PASS" }
            val status = when {
                cancelFlag?.get() == true -> "CANCELLED"
                best.stage == "PASS" && verified -> if (best.genome.splitMode == "plain") "NOT_BLOCKED" else "PASS"
                best.stage == "PASS" -> "UNVERIFIED"
                best.stage == "THROTTLE_16KB" -> "THROTTLE_16KB"
                else -> "FAIL"
            }
            return EvoResult(
                family = fam.id,
                host = fam.host,
                resolvedIp = ip,
                status = status,
                bestCode = best.genome.code(),
                score = best.score,
                verified2Of2 = verified,
                ms = elapsedMs(),
                bodyBytes = best.bodyBytes,
                candidatesCount = allResults.size,
                passCount = passCount,
                details = "${best.stage} ${best.httpStatus}".trim(),
            )
        } finally {
            pool.shutdownNow()
        }
    }

    private fun readTlsClientHelloOnce(inp: InputStream): ByteArray? {
        val buf = ByteArray(16384)
        var got = inp.read(buf)
        if (got <= 0) return null
        if ((buf[0].toInt() and 0xFF) == 0x16) {
            while (got < 5) {
                val r = inp.read(buf, got, 5 - got)
                if (r <= 0) break
                got += r
            }
            if (got >= 5) {
                val recLen = ((buf[3].toInt() and 0xFF) shl 8) or (buf[4].toInt() and 0xFF)
                val need = 5 + recLen
                if (need in 42..16384 && got < need) {
                    val out = ByteArrayOutputStream(need)
                    out.write(buf, 0, got)
                    while (got < need) {
                        val r = inp.read(buf, 0, minOf(buf.size, need - got))
                        if (r <= 0) break
                        out.write(buf, 0, r)
                        got += r
                    }
                    return out.toByteArray()
                }
            }
        }
        return buf.copyOf(got)
    }

    private fun writeTlsRecord(out: ByteArrayOutputStream, ver: Int, src: ByteArray, off: Int, len: Int) {
        out.write(0x16)
        out.write((ver ushr 8) and 0xFF)
        out.write(ver and 0xFF)
        out.write((len ushr 8) and 0xFF)
        out.write(len and 0xFF)
        out.write(src, off, len)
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

    private fun isPublicIpv4(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        val d = parts[3].toIntOrNull() ?: return false
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        if (a == 0 || a == 10 || a == 127 || a >= 224) return false
        if (a == 100 && b in 64..127) return false
        if (a == 169 && b == 254) return false
        if (a == 172 && b in 16..31) return false
        if (a == 192 && b == 168) return false
        return true
    }
}
