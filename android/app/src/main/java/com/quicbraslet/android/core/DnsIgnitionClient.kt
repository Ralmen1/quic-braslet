package com.quicbraslet.android.core

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.TreeMap
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Emergency RFC 1035 TXT + EDNS0 (1232B) + DNS 0x20 transport for QUIC-Ignition when
 * direct TCP/TLS connection to the EU helper is blocked or unavailable.
 *
 * All UDP sockets are protected via [protectDatagram] (VpnService.protect) to prevent TUN loops.
 */
class DnsIgnitionClient(
    private val protectDatagram: (DatagramSocket) -> Boolean = { true },
    private val zone: String = DomainRouter.DNS_IGNITION_ZONE,
    private val systemResolvers: List<String> = emptyList(),
    private val dnsPort: Int = 53,
    private val useDns0x20: Boolean = true,
) {
    @Volatile
    var activeResolver: String? = null
        private set

    @Volatile
    private var activeResolverCheckedAtMs: Long = 0L

    private val probeLock = Any()

    fun candidateResolvers(): List<String> {
        val out = ArrayList<String>(6)
        val seen = HashSet<String>()
        fun addIfPublicV4(ip: String?) {
            val clean = ip?.trim() ?: return
            if (isValidResolverIpv4(clean) && seen.add(clean)) out.add(clean)
        }
        activeResolver?.let { addIfPublicV4(it) }
        for (r in DEFAULT_RESOLVERS) addIfPublicV4(r)
        for (r in systemResolvers) addIfPublicV4(r)
        return out
    }

    fun pickWorkingResolver(forceReprobe: Boolean = false): String? {
        val now = System.currentTimeMillis()
        val cached = activeResolver
        if (!forceReprobe && cached != null && now - activeResolverCheckedAtMs < 120_000L) {
            return cached
        }
        synchronized(probeLock) {
            val recheck = activeResolver
            if (!forceReprobe && recheck != null && System.currentTimeMillis() - activeResolverCheckedAtMs < 120_000L) {
                return recheck
            }
            for (res in candidateResolvers()) {
                val rtt = probeSingleResolver(res, timeoutMs = 1300)
                if (rtt != null) {
                    activeResolver = res
                    activeResolverCheckedAtMs = System.currentTimeMillis()
                    return res
                }
            }
            return null
        }
    }

    fun probeResolvers(): List<Pair<String, Long?>> {
        val list = candidateResolvers()
        val out = ArrayList<Pair<String, Long?>>(list.size)
        for (r in list) {
            out.add(r to probeSingleResolver(r, timeoutMs = 1500))
        }
        return out
    }

    fun probeSingleResolver(resolverIp: String, timeoutMs: Int = 1500): Long? {
        val nonce = randomHex(2)
        val qname = "ping.$nonce.${zone.lowercase(Locale.ROOT).trimEnd('.')}"
        val wireQname = if (useDns0x20) applyDns0x20(qname) else qname
        val t0 = System.nanoTime()
        return try {
            val txt = dnsTxtRpc(resolverIp, dnsPort, wireQname, timeoutMs)
            val respStr = txt?.toString(Charsets.US_ASCII)?.trim() ?: ""
            if (respStr == PONG_EXPECTED) {
                ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Resolve target [sni] IPv4 when HelperRelayClient is unreachable:
     * check ANYCAST_REHOME_MAP first, else execute standard RFC 1035 A query via working resolver.
     */
    fun resolveTargetIpv4(sni: String): String? {
        val rehomed = DomainRouter.anycastRehomeIps(sni).firstOrNull { isPublicUnicastIpv4(it) }
        if (rehomed != null) return rehomed
        val qBytes = DnsParser.buildAQuery(sni, txId = rng.nextInt(0xFFFF) and 0xFFFF) ?: return null
        val resolvers = candidateResolvers()
        for (res in resolvers) {
            var ds: DatagramSocket? = null
            try {
                ds = DatagramSocket()
                protectDatagram(ds)
                ds.soTimeout = 1500
                ds.send(DatagramPacket(qBytes, qBytes.size, InetAddress.getByName(res), dnsPort))
                val rx = ByteArray(1500)
                val rp = DatagramPacket(rx, rx.size)
                ds.receive(rp)
                val ips = DnsParser.parseAAnswers(rx, rp.length).filter { isPublicUnicastIpv4(it) }
                if (ips.isNotEmpty()) return ips[0]
            } catch (_: Exception) {
            } finally {
                try { ds?.close() } catch (_: Exception) {}
            }
        }
        return null
    }

    fun openFlow(dstIp: String, resolverIpOverride: String? = null): FlowSession? {
        if (!isPublicUnicastIpv4(dstIp)) return null
        val resolver = resolverIpOverride ?: pickWorkingResolver() ?: return null
        return FlowSession(
            resolverIp = resolver,
            resolverPort = dnsPort,
            dstIp = dstIp,
            zone = zone.lowercase(Locale.ROOT).trimEnd('.'),
            protectDatagram = protectDatagram,
            useDns0x20 = useDns0x20,
        )
    }

    private fun dnsTxtRpc(resolverIp: String, port: Int, qname: String, timeoutMs: Int): ByteArray? {
        val txId = rng.nextInt(0x10000) and 0xFFFF
        val pkt = DnsParser.buildTxtQuery(txId, qname, DnsParser.EDNS_UDP_SIZE) ?: return null
        var ds: DatagramSocket? = null
        return try {
            ds = DatagramSocket()
            protectDatagram(ds)
            ds.soTimeout = timeoutMs
            ds.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(resolverIp), port))
            val rx = ByteArray(2048)
            val rp = DatagramPacket(rx, rx.size)
            ds.receive(rp)
            val parsed = DnsParser.parseTxtResponse(rx, rp.length) ?: return null
            if (parsed.first != txId) return null
            parsed.second
        } finally {
            try { ds?.close() } catch (_: Exception) {}
        }
    }

    class FlowSession(
        val resolverIp: String,
        val resolverPort: Int,
        val dstIp: String,
        val zone: String,
        private val protectDatagram: (DatagramSocket) -> Boolean,
        private val useDns0x20: Boolean = true,
        val fid: String = randomHex(3),
    ) {
        private val dstIpHex: String = ipv4ToHex(dstIp)
            ?: throw IllegalArgumentException("Invalid IPv4 for DNS-Ignition: $dstIp")
        private val seqGen = AtomicInteger(0)
        private val receivedChunks = TreeMap<Int, ByteArray>()
        private var nextChunkToParse = 0
        private var knownTotalChunks = 0
        private val rxStream = ByteArrayOutputStream(8192)
        private var rxReadOffset = 0
        private val stateLock = Any()
        @Volatile var closed = false
            private set

        val dnsQueriesSent = AtomicInteger(0)

        private val burstPool: ExecutorService = Executors.newFixedThreadPool(MAX_IN_FLIGHT)

        fun sendQuicDatagram(dgram: ByteArray): List<ByteArray> {
            if (closed || dgram.isEmpty()) return emptyList()
            val seq = seqGen.getAndIncrement()
            val frags = splitIntoUplinkFragments(dgram)
            val tot = frags.size
            if (tot == 0 || tot > MAX_FRAGMENTS_PER_DGRAM) return emptyList()

            // Send fragments 0..tot-2 in parallel (up to MAX_IN_FLIGHT concurrent queries)
            if (tot > 1) {
                val tasks = (0 until tot - 1).map { idx ->
                    Callable {
                        val qname = buildUplinkQname(fid, dstIpHex, seq, idx, tot, frags[idx], randomHex(2), zone)
                        dnsRpc(qname, timeoutMs = 2200)
                    }
                }
                val futures = burstPool.invokeAll(tasks)
                for (f in futures) {
                    try {
                        f.get()?.let { ingestTxtReply(it) }
                    } catch (_: Exception) {}
                }
            }

            // Send final trigger fragment (tot - 1) which waits on EU server for Initial+Handshake replies
            val lastQname = buildUplinkQname(fid, dstIpHex, seq, tot - 1, tot, frags[tot - 1], randomHex(2), zone)
            dnsRpc(lastQname, timeoutMs = 2500)?.let { ingestTxtReply(it) }

            // Fetch any remaining downlink chunks in parallel rounds
            pollMissingChunksLocked(rounds = 4)
            return extractCompleteDatagrams()
        }

        fun pollDownlink(): List<ByteArray> {
            if (closed) return emptyList()
            pollMissingChunksLocked(rounds = 2)
            return extractCompleteDatagrams()
        }

        private fun pollMissingChunksLocked(rounds: Int) {
            for (r in 0 until rounds) {
                if (closed) break
                val missing: List<Int>
                val needInitialPoll: Boolean
                synchronized(stateLock) {
                    val m = ArrayList<Int>()
                    for (i in nextChunkToParse until knownTotalChunks) {
                        if (!receivedChunks.containsKey(i)) m.add(i)
                    }
                    missing = m
                    needInitialPoll = m.isEmpty() && knownTotalChunks == 0
                }
                if (needInitialPoll) {
                    val qname = "p.$fid.$nextChunkToParse.${randomHex(2)}.$zone"
                    dnsRpc(qname, timeoutMs = 2000)?.let { ingestTxtReply(it) }
                    val afterMissing = synchronized(stateLock) {
                        (nextChunkToParse until knownTotalChunks).filter { !receivedChunks.containsKey(it) }
                    }
                    if (afterMissing.isEmpty()) break
                    fetchChunkIndices(afterMissing)
                } else if (missing.isEmpty()) {
                    break
                } else {
                    fetchChunkIndices(missing)
                }
            }
        }

        private fun fetchChunkIndices(indices: List<Int>) {
            val tasks = indices.take(MAX_IN_FLIGHT).map { idx ->
                Callable {
                    val qname = "p.$fid.$idx.${randomHex(2)}.$zone"
                    dnsRpc(qname, timeoutMs = 2000)
                }
            }
            val futures = burstPool.invokeAll(tasks)
            for (f in futures) {
                try {
                    f.get()?.let { ingestTxtReply(it) }
                } catch (_: Exception) {}
            }
        }

        internal fun ingestTxtReply(txtBytes: ByteArray) {
            if (txtBytes.isEmpty()) return
            val s = String(txtBytes, Charsets.US_ASCII).trim()
            if (s == "ACK" || s == "BYE" || s == "DENY" || s.isEmpty()) return
            val c1 = s.indexOf(':')
            if (c1 <= 0) return
            val c2 = s.indexOf(':', c1 + 1)
            if (c2 <= c1) return
            val tot = s.substring(0, c1).toIntOrNull() ?: return
            val idx = s.substring(c1 + 1, c2).toIntOrNull() ?: return
            val b64 = s.substring(c2 + 1)
            synchronized(stateLock) {
                if (tot > knownTotalChunks) knownTotalChunks = tot
                if (b64.isNotEmpty() && !receivedChunks.containsKey(idx)) {
                    try {
                        receivedChunks[idx] = Base64.getDecoder().decode(b64)
                    } catch (_: Exception) {}
                }
            }
        }

        internal fun extractCompleteDatagrams(): List<ByteArray> {
            synchronized(stateLock) {
                while (receivedChunks.containsKey(nextChunkToParse)) {
                    val chunk = receivedChunks.remove(nextChunkToParse) ?: break
                    rxStream.write(chunk)
                    nextChunkToParse++
                }
                val buf = rxStream.toByteArray()
                val out = ArrayList<ByteArray>(4)
                var off = rxReadOffset
                while (off + 2 <= buf.size) {
                    val dLen = ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
                    if (dLen <= 0 || off + 2 + dLen > buf.size) break
                    out.add(buf.copyOfRange(off + 2, off + 2 + dLen))
                    off += 2 + dLen
                }
                if (off > 0) {
                    val rem = buf.size - off
                    rxStream.reset()
                    if (rem > 0) rxStream.write(buf, off, rem)
                    rxReadOffset = 0
                }
                return out
            }
        }

        fun close() {
            if (closed) return
            closed = true
            try {
                val qname = "c.$fid.${randomHex(2)}.$zone"
                dnsRpc(qname, timeoutMs = 800)
            } catch (_: Exception) {
            } finally {
                burstPool.shutdownNow()
            }
        }

        private fun dnsRpc(qname: String, timeoutMs: Int): ByteArray? {
            val wireQname = if (useDns0x20) applyDns0x20(qname) else qname
            val txId = rng.nextInt(0x10000) and 0xFFFF
            val pkt = DnsParser.buildTxtQuery(txId, wireQname, DnsParser.EDNS_UDP_SIZE) ?: return null
            dnsQueriesSent.incrementAndGet()
            var ds: DatagramSocket? = null
            return try {
                ds = DatagramSocket()
                protectDatagram(ds)
                ds.soTimeout = timeoutMs
                ds.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName(resolverIp), resolverPort))
                val rx = ByteArray(2048)
                val rp = DatagramPacket(rx, rx.size)
                ds.receive(rp)
                val parsed = DnsParser.parseTxtResponse(rx, rp.length) ?: return null
                if (parsed.first != txId) return null
                parsed.second
            } catch (_: Exception) {
                null
            } finally {
                try { ds?.close() } catch (_: Exception) {}
            }
        }
    }

    companion object {
        const val PONG_EXPECTED = "PONG_QB_DNS_IGN"
        const val UPLINK_CHUNK_RAW_BYTES = 110
        const val MAX_B32_LABEL_LEN = 60
        const val MAX_FRAGMENTS_PER_DGRAM = 32
        const val MAX_IN_FLIGHT = 11
        val DEFAULT_RESOLVERS = listOf("8.8.8.8", "77.88.8.8", "1.1.1.1")

        private val rng = SecureRandom()
        private const val B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

        fun encodeBase32UnpaddedLower(data: ByteArray): String {
            if (data.isEmpty()) return ""
            val sb = StringBuilder(((data.size * 8) + 4) / 5)
            var buffer = 0
            var bitsLeft = 0
            for (b in data) {
                buffer = (buffer shl 8) or (b.toInt() and 0xFF)
                bitsLeft += 8
                while (bitsLeft >= 5) {
                    bitsLeft -= 5
                    sb.append(B32_ALPHABET[(buffer ushr bitsLeft) and 0x1F])
                }
            }
            if (bitsLeft > 0) {
                sb.append(B32_ALPHABET[(buffer shl (5 - bitsLeft)) and 0x1F])
            }
            return sb.toString()
        }

        fun splitBase32Labels(raw: ByteArray, maxLabelLen: Int = MAX_B32_LABEL_LEN): List<String> {
            val b32 = encodeBase32UnpaddedLower(raw)
            if (b32.isEmpty()) return emptyList()
            val out = ArrayList<String>((b32.length + maxLabelLen - 1) / maxLabelLen)
            var i = 0
            while (i < b32.length) {
                val end = minOf(b32.length, i + maxLabelLen)
                out.add(b32.substring(i, end))
                i = end
            }
            return out
        }

        fun splitIntoUplinkFragments(dgram: ByteArray, chunkSize: Int = UPLINK_CHUNK_RAW_BYTES): List<ByteArray> {
            if (dgram.isEmpty()) return emptyList()
            val out = ArrayList<ByteArray>((dgram.size + chunkSize - 1) / chunkSize)
            var off = 0
            while (off < dgram.size) {
                val end = minOf(dgram.size, off + chunkSize)
                out.add(dgram.copyOfRange(off, end))
                off = end
            }
            return out
        }

        fun buildUplinkQname(
            fid: String,
            dstIpHex: String,
            seq: Int,
            idx: Int,
            tot: Int,
            fragBytes: ByteArray,
            nonce: String,
            zone: String = DomainRouter.DNS_IGNITION_ZONE,
        ): String {
            val lbls = splitBase32Labels(fragBytes).joinToString(".")
            return "u.$fid.$dstIpHex.$seq.$idx.$tot.$lbls.$nonce.${zone.lowercase(Locale.ROOT).trimEnd('.')}"
        }

        fun applyDns0x20(qname: String, random: java.util.Random = rng): String {
            val sb = StringBuilder(qname.length)
            for (c in qname) {
                if (c in 'a'..'z' && random.nextBoolean()) {
                    sb.append(c.uppercaseChar())
                } else {
                    sb.append(c)
                }
            }
            return sb.toString()
        }

        fun ipv4ToHex(ip: String): String? {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return null
            val sb = StringBuilder(8)
            for (p in parts) {
                val v = p.toIntOrNull() ?: return null
                if (v !in 0..255) return null
                sb.append(String.format(Locale.US, "%02x", v))
            }
            return sb.toString()
        }

        fun isPublicUnicastIpv4(host: String): Boolean {
            val parts = host.trim().split('.')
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

        private fun isValidResolverIpv4(host: String): Boolean {
            val parts = host.trim().split('.')
            if (parts.size != 4) return false
            val nums = parts.map { it.toIntOrNull() ?: return false }
            if (nums.any { it !in 0..255 }) return false
            if (nums[0] == 0 || nums[0] == 127 || nums[0] >= 224) return false
            return true
        }

        fun randomHex(byteCount: Int): String {
            val b = ByteArray(byteCount)
            rng.nextBytes(b)
            val sb = StringBuilder(byteCount * 2)
            for (v in b) {
                sb.append(String.format(Locale.US, "%02x", v.toInt() and 0xFF))
            }
            return sb.toString()
        }
    }
}
