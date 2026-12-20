package com.quicbraslet.android.vpn

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DiscordVoiceHelper
import com.quicbraslet.android.core.DnsIgnitionClient
import com.quicbraslet.android.core.DnsParser
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.EvoStrategyFinder
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.QuicInitialParser
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.StrategyGenome
import com.quicbraslet.android.core.StunVoiceTracker
import com.quicbraslet.android.core.TelegramWsBridge
import com.quicbraslet.android.core.TlsSniParser
import com.quicbraslet.android.core.VoiceEchoAction
import com.quicbraslet.android.core.VoiceSocketGuard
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * In-process RFC 1928 SOCKS5 server (TCP CONNECT + UDP ASSOCIATE) fed by hev-socks5-tunnel.
 *
 * - Local mode: pure non-root TLS mid-SNI split + native Discord Voice + QUIC-to-TCP fallback (0 server bytes)
 * - Online mode: full RFC 9000 QUIC-Braslet (95-98% direct via protect(DatagramSocket)) + Stork protections
 *   + Zero-MITM TCP_BRIDGE over TLS to helper_server.py + native Discord Voice
 */
class LocalSocks5Router(
    private val config: BrasletConfig,
    private val listenPort: Int = 10808,
    private val protectSocket: (Socket) -> Boolean,
    private val protectDatagram: (DatagramSocket) -> Boolean,
) {
    private val activeTcpDomains: Set<String> = config.activeTcpBridgeDomains()
    private val activePublicAiDomains: Set<String> = config.activePublicAiDomains()
    private val activePublicFallbackDomains: Set<String> = config.activePublicFallbackDomains()
    private val isPublicHelper: Boolean = config.isUsingPublicHelper()
    private val routeAllApps: Boolean = (config.mode == BrasletConfig.MODE_ONLINE && !isPublicHelper && config.routeAllApps)
    private val spkiPins: List<String> = config.effectiveSpkiPins()
    private val effectiveUseTls: Boolean = if (spkiPins.isNotEmpty()) true else config.useTls
    private val helperHosts: Set<String> = buildSet {
        DomainRouter.parseEndpoint(config.euEndpoint)?.first?.lowercase()?.trimEnd('.')?.let { if (it.isNotEmpty()) add(it) }
        DomainRouter.parseEndpoint(config.mskEndpoint)?.first?.lowercase()?.trimEnd('.')?.let { if (it.isNotEmpty()) add(it) }
    }
    private val pool = Executors.newCachedThreadPool()
    private val activeSockets = ConcurrentHashMap.newKeySet<Socket>()
    private val activeDatagrams = ConcurrentHashMap.newKeySet<DatagramSocket>()
    private val seenLogs = ConcurrentHashMap.newKeySet<String>()
    private val dnsCache = ConcurrentHashMap<String, Pair<String, Long>>()
    private val localIpv4Cache = ConcurrentHashMap<String, Pair<String, Long>>()
    private val secureDnsCache = ConcurrentHashMap<String, Pair<List<String>, Long>>()
    private val secureDnsInFlight = ConcurrentHashMap<String, SecureDnsWaiter>()
    private val secureDnsNegCache = ConcurrentHashMap<String, Pair<Boolean, Long>>()
    private val dnsSemaphore = Semaphore(64)
    private val dnsFailureLock = Any()
    private var dnsFailureWindowStartMs = 0L
    private var dnsFailureCount = 0
    private val preferredEncryptedDnsIdx = AtomicInteger(0)
    @Volatile private var udpDnsPoisonedUntilMs: Long = 0L
    private val stunVoiceTracker = StunVoiceTracker()
    private val voiceSocketGuard = VoiceSocketGuard()
    private val nextUdpAssocId = AtomicLong(1L)
    private val activeVoiceAssocs = ConcurrentHashMap<Long, AtomicBoolean>()
    private val quicIncompatibleUntilMs = ConcurrentHashMap<String, Long>()
    private val nextFid = AtomicInteger(1)
    private val nextCid = AtomicInteger(1)
    private val seenDebugUdp = ConcurrentHashMap.newKeySet<String>()
    private val strategyCache = ConcurrentHashMap<String, BypassStrategy>()
    private val evoRecipeBypassedFamilies = ConcurrentHashMap.newKeySet<String>()
    private val stallEscalatedDomains = ConcurrentHashMap<String, Long>()
    private val tlsRecOobWins = AtomicInteger(0)
    private val ggcQuicDirectValidated = AtomicInteger(0)
    private val ggcQuicFailCount = AtomicInteger(0)
    private val bridgeBypassUntilMs = ConcurrentHashMap<String, Long>()
    private val fallbackWinDomains = ConcurrentHashMap<BypassStrategy, MutableSet<String>>()
    private val deadIpv4UntilMs = ConcurrentHashMap<String, Long>()
    private val deadIpv6UntilMs = ConcurrentHashMap<String, Long>()
    private val healthyGoogleIpv4s = CopyOnWriteArrayList<String>()
    private val healthyInstagramIpv4s = CopyOnWriteArrayList<String>()
    @Volatile private var lastFallbackWinner: BypassStrategy? = null

    internal sealed class SecureDnsResult {
        data class Addresses(val ips: List<String>) : SecureDnsResult()
        object NoData : SecureDnsResult()
        object NxDomain : SecureDnsResult()
    }

    private class SecureDnsWaiter {
        val latch = java.util.concurrent.CountDownLatch(1)
        @Volatile var result: SecureDnsResult? = null
    }

    private fun isPublicIpv4(host: String): Boolean = Companion.isPublicIpv4(host)

    private fun isUdpDnsPoisoned(nowMs: Long = System.currentTimeMillis()): Boolean {
        val until = udpDnsPoisonedUntilMs
        return until > 0L && nowMs < until
    }

    internal fun recordPlainDnsSuccess() {
        synchronized(dnsFailureLock) {
            dnsFailureWindowStartMs = 0L
            dnsFailureCount = 0
        }
    }

    internal fun recordPlainDnsFailure(nowMs: Long = System.currentTimeMillis()): Boolean {
        synchronized(dnsFailureLock) {
            if (dnsFailureWindowStartMs == 0L || nowMs - dnsFailureWindowStartMs > DNS_FAILURE_WINDOW_MS) {
                dnsFailureWindowStartMs = nowMs
                dnsFailureCount = 0
            }
            dnsFailureCount++
            if (dnsFailureCount < DNS_FAILURE_THRESHOLD) {
                return false
            }
            dnsFailureWindowStartMs = 0L
            dnsFailureCount = 0
            return true
        }
    }

    private fun markUdpDnsPoisoned(sampleHost: String, nowMs: Long = System.currentTimeMillis()) {
        udpDnsPoisonedUntilMs = nowMs + UDP_DNS_POISONED_TTL_MS
        recordPlainDnsSuccess()
        if (addSeenLog("dns:encrypted-fallback")) {
            RuntimeStats.log("[DNS-ЗАЩИТА] Провайдер блокирует/подменяет обычный DNS ($sampleHost) -> перехожу на шифрованный DoT/DoH")
        }
    }

    private fun shouldProtectDns(qname: String): Boolean {
        val h = qname.lowercase().trimEnd('.')
        if (h.isEmpty() || !h.contains('.')) return false
        if (isLocalInfraOrDirect(h) || DomainRouter.isStunOrTurnHost(h) || DomainRouter.isDnsIgnitionDomain(h)) {
            return false
        }
        return DomainRouter.isLocalTcpBypass(h) ||
            DomainRouter.isManagedDomain(h, activeTcpDomains) ||
            DomainRouter.domainMatches(h, activePublicAiDomains) ||
            DomainRouter.domainMatches(h, activePublicFallbackDomains) ||
            DomainRouter.isBrasletDomain(h)
    }

    private fun getCachedSecureDns(host: String, nowMs: Long = System.currentTimeMillis()): List<String>? {
        val h = host.lowercase().trimEnd('.')
        val entry = secureDnsCache[h] ?: return null
        if (nowMs < entry.second) return entry.first
        secureDnsCache.remove(h, entry)
        return null
    }

    private fun putCachedSecureDns(host: String, ips: List<String>, nowMs: Long = System.currentTimeMillis()) {
        if (ips.isEmpty()) return
        val h = host.lowercase().trimEnd('.')
        if (secureDnsCache.size > 512) secureDnsCache.clear()
        secureDnsCache[h] = ips.take(4) to (nowMs + SECURE_DNS_CACHE_TTL_MS)
    }

    private fun isHelperHost(host: String): Boolean = host.lowercase().trimEnd('.') in helperHosts

    private fun isLocalInfraOrDirect(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty() || !h.contains('.')) return true
        return DomainRouter.isRuExcluded(h) ||
            DomainRouter.isStunOrTurnHost(h) ||
            DomainRouter.isDnsIgnitionDomain(h) ||
            DomainRouter.domainMatches(h, DomainRouter.DIRECT_PASSTHROUGH_SUFFIXES) ||
            DomainRouter.domainMatches(h, DomainRouter.LOCAL_INFRA_SKIP) ||
            DomainRouter.domainMatches(h, DomainRouter.GAME_CDN_SKIP) ||
            isHelperHost(h)
    }

    internal fun isBridgeBypassed(host: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val h = host.lowercase().trimEnd('.')
        val until = bridgeBypassUntilMs[h]
        if (until != null) {
            if (nowMs < until) return true
            bridgeBypassUntilMs.remove(h, until)
        }
        val ck = ggcClusterKey(h)
        if (ck != null) {
            val cUntil = bridgeBypassUntilMs[ck]
            if (cUntil != null) {
                if (nowMs < cUntil) return true
                bridgeBypassUntilMs.remove(ck, cUntil)
            }
        }
        return false
    }

    internal fun markBridgeBypassed(host: String, ttlMs: Long = 900_000L, nowMs: Long = System.currentTimeMillis()) {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty()) return
        if (bridgeBypassUntilMs.size > 512) bridgeBypassUntilMs.clear()
        val exp = nowMs + ttlMs
        bridgeBypassUntilMs[h] = exp
        ggcClusterKey(h)?.let { ck -> bridgeBypassUntilMs[ck] = exp }
    }

    private fun isQuicIncompatible(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        val now = System.currentTimeMillis()
        val until = quicIncompatibleUntilMs[h]
        if (until != null) {
            if (now < until) return true
            quicIncompatibleUntilMs.remove(h, until)
        }
        val ck = ggcClusterKey(h)
        if (ck != null) {
            val cUntil = quicIncompatibleUntilMs[ck]
            if (cUntil != null) {
                if (now < cUntil) return true
                quicIncompatibleUntilMs.remove(ck, cUntil)
            }
        }
        if (h.endsWith(".googlevideo.com") || h.endsWith(".xn--ngstr-lra8j.com")) {
            val wildUntil = quicIncompatibleUntilMs["*.googlevideo.com"]
            if (wildUntil != null) {
                if (now < wildUntil) return true
                quicIncompatibleUntilMs.remove("*.googlevideo.com", wildUntil)
            }
        }
        return false
    }

    private fun markQuicIncompatible(host: String, ttlMs: Long = 600_000L, markCluster: Boolean = false) {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty()) return
        if (quicIncompatibleUntilMs.size > 512) quicIncompatibleUntilMs.clear()
        val exp = System.currentTimeMillis() + ttlMs
        quicIncompatibleUntilMs[h] = exp
        if (markCluster) {
            ggcClusterKey(h)?.let { ck -> quicIncompatibleUntilMs[ck] = exp }
        }
    }

    fun onNetworkChanged() {
        strategyCache.clear()
        evoRecipeBypassedFamilies.clear()
        stallEscalatedDomains.clear()
        bridgeBypassUntilMs.clear()
        tlsRecOobWins.set(0)
        ggcQuicDirectValidated.set(0)
        ggcQuicFailCount.set(0)
        fallbackWinDomains.clear()
        deadIpv4UntilMs.clear()
        deadIpv6UntilMs.clear()
        healthyGoogleIpv4s.clear()
        healthyInstagramIpv4s.clear()
        quicIncompatibleUntilMs.clear()
        lastFallbackWinner = null
        dnsCache.clear()
        localIpv4Cache.clear()
        secureDnsCache.clear()
        secureDnsNegCache.clear()
        recordPlainDnsSuccess()
        udpDnsPoisonedUntilMs = 0L
        preferredEncryptedDnsIdx.set(0)
        stunVoiceTracker.clear()
        voiceSocketGuard.clear()
        seenDebugUdp.clear()
        TelegramWsBridge.clearDirectTgBlocked()
        if (isDebug()) RuntimeStats.debug("[DEV-NET] Сеть изменилась -> сброс кэша стратегий и DNS")
    }

    private fun trackSocket(s: Socket): Boolean {
        if (!running) {
            try { s.close() } catch (_: Exception) {}
            return false
        }
        activeSockets.add(s)
        if (!running) {
            activeSockets.remove(s)
            try { s.close() } catch (_: Exception) {}
            return false
        }
        return true
    }

    private fun untrackSocket(s: Socket?) {
        if (s == null) return
        activeSockets.remove(s)
        try { s.close() } catch (_: Exception) {}
    }

    private fun trackDatagram(ds: DatagramSocket): Boolean {
        if (!running) {
            try { ds.close() } catch (_: Exception) {}
            return false
        }
        activeDatagrams.add(ds)
        if (!running) {
            activeDatagrams.remove(ds)
            try { ds.close() } catch (_: Exception) {}
            return false
        }
        return true
    }

    private fun untrackDatagram(ds: DatagramSocket?) {
        if (ds == null) return
        activeDatagrams.remove(ds)
        try { ds.close() } catch (_: Exception) {}
    }

    private fun addSeenLog(key: String): Boolean {
        if (seenLogs.size > 512) seenLogs.clear()
        return seenLogs.add(key)
    }

    private fun addSeenDebugUdp(key: String): Boolean {
        if (seenDebugUdp.size > 512) seenDebugUdp.clear()
        return seenDebugUdp.add(key)
    }

    internal enum class BypassStrategy {
        SPLIT_0300_0304, // IEEE S&P 2025 single-write TLS record split (0x0300 -> 0x0304, 0 TTL=1, 0 OOB)
        SPLIT_0300_0300, // Fallback single-write TLS record split (0x0300 -> 0x0300)
        TLSREC_OOB,      // Multi-record TLS split across subdomain+SLD + TCP OOB (safe, no TTL=1)
        TLSREC_NO_OOB,   // Clean multi-record TLS split across subdomain+SLD without OOB (safe, no TTL=1)
        TCPSPLIT_HDR2,   // Plain TCP split inside 5B TLS header [0..2] + subdomain/SLD cuts (safe, no TTL=1)
        DISOOB_MID,      // Non-root TCP Disorder (TTL=1 on part1) + OOB (last resort; some carriers ban TTL=1)
        TLSREC_DISOOB,   // Multi-record TLS split + Disorder (TTL=1 on rec1) + OOB (last resort)
        DISORDER_MID,    // Non-root TCP Disorder (TTL=1 on part1) without OOB (last resort)
    }

    private fun isDisorderStrategy(strat: BypassStrategy): Boolean = Companion.isDisorderStrategy(strat)

    private fun isDeadIpv4(ip: String): Boolean {
        val until = deadIpv4UntilMs[ip] ?: return false
        if (System.currentTimeMillis() < until) return true
        deadIpv4UntilMs.remove(ip, until)
        return false
    }

    private fun markDeadIpv4(ip: String, ttlMs: Long = 90_000L) {
        if (ip.contains(':')) return
        if (deadIpv4UntilMs.size > 512) deadIpv4UntilMs.clear()
        deadIpv4UntilMs[ip] = System.currentTimeMillis() + ttlMs
        healthyGoogleIpv4s.remove(ip)
        healthyInstagramIpv4s.remove(ip)
    }

    private fun isDeadIpv6(ip: String): Boolean {
        if (!ip.contains(':')) return false
        val until = deadIpv6UntilMs[ip] ?: return false
        if (System.currentTimeMillis() < until) return true
        deadIpv6UntilMs.remove(ip, until)
        return false
    }

    private fun markDeadIpv6(ip: String, ttlMs: Long = 120_000L) {
        if (!ip.contains(':')) return
        if (deadIpv6UntilMs.size > 512) deadIpv6UntilMs.clear()
        deadIpv6UntilMs[ip] = System.currentTimeMillis() + ttlMs
    }

    private fun queryDoTEndpoint(ep: SecureDnsEndpoint, query: ByteArray): SecureDnsResult? {
        val factory = try {
            javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        } catch (_: Exception) {
            return null
        }
        var raw: Socket? = null
        var ssl: javax.net.ssl.SSLSocket? = null
        try {
            raw = Socket()
            if (!trackSocket(raw)) return null
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ep.ip, ep.port), 1500)
            // Split ClientHello with SPLIT_0300_0304 so MTS/MegaFon/Beeline/RTK SNI blocks on dns.google / cloudflare-dns.com pass!
            val splitSock = TelegramWsBridge.TlsClientHelloSplitSocket(raw, useOob = false, sleepMs = 0L, useVerSplit = true)
            ssl = factory.createSocket(splitSock, ep.sniHost, ep.port, true) as javax.net.ssl.SSLSocket
            ssl.soTimeout = 1500
            ssl.startHandshake()
            if (!javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(ep.sniHost, ssl.session)) {
                return null
            }
            val out = ssl.outputStream
            out.write((query.size ushr 8) and 0xFF)
            out.write(query.size and 0xFF)
            out.write(query)
            out.flush()
            val inp = ssl.inputStream
            val lenHdr = readExact(inp, 2) ?: return null
            val respLen = ((lenHdr[0].toInt() and 0xFF) shl 8) or (lenHdr[1].toInt() and 0xFF)
            if (respLen < 12 || respLen > 4096) return null
            val resp = readExact(inp, respLen) ?: return null
            return parseSecureDnsAnswer(resp)
        } catch (_: Exception) {
            return null
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            untrackSocket(raw)
        }
    }

    private fun queryTcpDnsEndpoint(ep: SecureDnsEndpoint, query: ByteArray): SecureDnsResult? {
        var raw: Socket? = null
        try {
            raw = Socket()
            if (!trackSocket(raw)) return null
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ep.ip, ep.port), 1400)
            raw.soTimeout = 1400
            val out = raw.getOutputStream()
            out.write((query.size ushr 8) and 0xFF)
            out.write(query.size and 0xFF)
            out.write(query)
            out.flush()
            val inp = raw.getInputStream()
            val lenHdr = readExact(inp, 2) ?: return null
            val respLen = ((lenHdr[0].toInt() and 0xFF) shl 8) or (lenHdr[1].toInt() and 0xFF)
            if (respLen < 12 || respLen > 4096) return null
            val resp = readExact(inp, respLen) ?: return null
            return parseSecureDnsAnswer(resp)
        } catch (_: Exception) {
            return null
        } finally {
            untrackSocket(raw)
        }
    }

    /** null = transport/server failure (try next endpoint), NoData/NxDomain = authoritative negative. */
    internal fun parseSecureDnsAnswer(resp: ByteArray, length: Int = resp.size): SecureDnsResult? {
        val rc = DnsParser.parseRcode(resp, length)
        if (rc == 3) return SecureDnsResult.NxDomain
        if (rc != 0) return null
        val ips = DnsParser.parseAAnswers(resp, length).filter { isPublicIpv4(it) }.distinct()
        return if (ips.isNotEmpty()) SecureDnsResult.Addresses(ips) else SecureDnsResult.NoData
    }

    private fun queryDoHEndpoint(ep: SecureDnsEndpoint, query: ByteArray): SecureDnsResult? {
        val factory = try {
            javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        } catch (_: Exception) {
            return null
        }
        var raw: Socket? = null
        var ssl: javax.net.ssl.SSLSocket? = null
        try {
            raw = Socket()
            if (!trackSocket(raw)) return null
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(ep.ip, ep.port), 1800)
            val splitSock = TelegramWsBridge.TlsClientHelloSplitSocket(raw, useOob = false, sleepMs = 0L, useVerSplit = true)
            ssl = factory.createSocket(splitSock, ep.sniHost, ep.port, true) as javax.net.ssl.SSLSocket
            ssl.soTimeout = 1800
            ssl.startHandshake()
            if (!javax.net.ssl.HttpsURLConnection.getDefaultHostnameVerifier().verify(ep.sniHost, ssl.session)) {
                return null
            }
            val reqHdr = buildString {
                append("POST /dns-query HTTP/1.1\r\n")
                append("Host: ").append(ep.sniHost).append("\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Accept-Encoding: identity\r\n")
                append("Content-Length: ").append(query.size).append("\r\n")
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)
            val out = ssl.outputStream
            out.write(reqHdr)
            out.write(query)
            out.flush()

            val inp = ssl.inputStream
            val buf = ByteArrayOutputStream(512)
            val tmp = ByteArray(1024)
            var hdrEnd = -1
            var contentLength = -1
            var isChunked = false
            while (buf.size() < 8192) {
                val n = try { inp.read(tmp) } catch (_: Exception) { -1 }
                if (n <= 0) break
                buf.write(tmp, 0, n)
                val cur = buf.toByteArray()
                if (hdrEnd < 0) {
                    val idx = findCrlfCrlf(cur)
                    if (idx >= 0) {
                        hdrEnd = idx + 4
                        val headStr = String(cur, 0, idx, Charsets.ISO_8859_1)
                        val lines = headStr.split("\r\n")
                        val statusLine = lines.firstOrNull() ?: return null
                        if (!statusLine.contains(" 200 ")) return null
                        for (i in 1 until lines.size) {
                            val line = lines[i]
                            val colon = line.indexOf(':')
                            if (colon <= 0) continue
                            val k = line.substring(0, colon).trim().lowercase(Locale.US)
                            val v = line.substring(colon + 1).trim()
                            if (k == "content-length") {
                                contentLength = v.toIntOrNull() ?: -1
                            } else if (k == "transfer-encoding" && v.lowercase(Locale.US).contains("chunked")) {
                                isChunked = true
                            }
                        }
                    }
                }
                if (hdrEnd >= 0 && contentLength >= 0 && cur.size >= hdrEnd + contentLength) {
                    break
                }
            }
            if (hdrEnd < 0) return null
            val all = buf.toByteArray()
            val rawBody = if (contentLength >= 0) {
                val end = minOf(all.size, hdrEnd + contentLength)
                all.copyOfRange(hdrEnd, end)
            } else if (isChunked) {
                decodeChunkedHttpBody(all.copyOfRange(hdrEnd, all.size)) ?: return null
            } else {
                all.copyOfRange(hdrEnd, all.size)
            }
            if (rawBody.size < 12) return null
            return parseSecureDnsAnswer(rawBody)
        } catch (_: Exception) {
            return null
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            untrackSocket(raw)
        }
    }

    /**
     * Returns public IPv4 Addresses on success, authoritative NoData/NxDomain on negative answer,
     * or null when every encrypted endpoint (and helper) failed.
     */
    private fun resolveIpv4EncryptedResult(host: String, allowRelayFallback: Boolean = true): SecureDnsResult? {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty() || !h.contains('.')) return SecureDnsResult.NoData
        getCachedSecureDns(h)?.let { return SecureDnsResult.Addresses(it) }
        val negEntry = secureDnsNegCache[h]
        if (negEntry != null) {
            if (System.currentTimeMillis() < negEntry.second) {
                return if (negEntry.first) SecureDnsResult.NxDomain else SecureDnsResult.NoData
            }
            secureDnsNegCache.remove(h, negEntry)
        }

        val newWaiter = SecureDnsWaiter()
        val existing = secureDnsInFlight.putIfAbsent(h, newWaiter)
        if (existing != null) {
            try { existing.latch.await(3500L, java.util.concurrent.TimeUnit.MILLISECONDS) } catch (_: Exception) {}
            return existing.result
        }

        var resolved: SecureDnsResult? = null
        try {
            val query = DnsParser.buildAQuery(h)
            if (query != null) {
                val n = ENCRYPTED_DNS_ENDPOINTS.size
                val startIdx = (preferredEncryptedDnsIdx.get() % n + n) % n
                for (step in 0 until n) {
                    if (!running) break
                    val idx = (startIdx + step) % n
                    val ep = ENCRYPTED_DNS_ENDPOINTS[idx]
                    val ans = when (ep.transport) {
                        DNS_TRANSPORT_DOH -> queryDoHEndpoint(ep, query)
                        DNS_TRANSPORT_TCP53 -> queryTcpDnsEndpoint(ep, query)
                        else -> queryDoTEndpoint(ep, query)
                    } ?: continue
                    preferredEncryptedDnsIdx.set(idx)
                    resolved = ans
                    if (ans is SecureDnsResult.Addresses && isDebug()) {
                        RuntimeStats.debug("[DEV-DNS] SECURE(${ep.label}) $h -> ${ans.ips.joinToString(",")}")
                    }
                    break
                }
            }
            if (resolved == null && allowRelayFallback) {
                val eu = relayEu
                if (eu != null && config.mode == BrasletConfig.MODE_ONLINE) {
                    val remoteIp = resolveRemoteIpv4(h, eu)
                    if (remoteIp != null && isPublicIpv4(remoteIp)) {
                        resolved = SecureDnsResult.Addresses(listOf(remoteIp))
                        if (isDebug()) {
                            RuntimeStats.debug("[DEV-DNS] SECURE(helper) $h -> $remoteIp")
                        }
                    }
                }
            }
            when (val r = resolved) {
                is SecureDnsResult.Addresses -> {
                    if (r.ips.isNotEmpty()) putCachedSecureDns(h, r.ips)
                }
                SecureDnsResult.NxDomain -> {
                    if (secureDnsNegCache.size > 512) secureDnsNegCache.clear()
                    secureDnsNegCache[h] = true to (System.currentTimeMillis() + 60_000L)
                }
                SecureDnsResult.NoData -> {
                    if (secureDnsNegCache.size > 512) secureDnsNegCache.clear()
                    secureDnsNegCache[h] = false to (System.currentTimeMillis() + 60_000L)
                }
                null -> {}
            }
        } finally {
            newWaiter.result = resolved
            newWaiter.latch.countDown()
            secureDnsInFlight.remove(h, newWaiter)
        }
        return resolved
    }

    private fun resolveIpv4ViaDoT(host: String): List<String> =
        (resolveIpv4EncryptedResult(host, allowRelayFallback = false) as? SecureDnsResult.Addresses)?.ips ?: emptyList()

    private fun resolveLocalIpv4ForSni(sni: String): String? {
        val h = sni.lowercase().trimEnd('.')
        if (h.isEmpty() || !h.contains('.')) return null
        val now = System.currentTimeMillis()
        localIpv4Cache[h]?.let { (ip, ts) ->
            if (now - ts < 180_000L && !isDeadIpv4(ip)) return ip
        }
        var fallbackIp: String? = null
        val addrs = try {
            InetAddress.getAllByName(h)
        } catch (_: Exception) {
            null
        }
        if (addrs != null) {
            for (a in addrs) {
                if (a is Inet4Address) {
                    val ip = a.hostAddress ?: continue
                    if (!isPublicIpv4(ip)) continue
                    if (!isDeadIpv4(ip)) {
                        if (localIpv4Cache.size > 512) localIpv4Cache.clear()
                        localIpv4Cache[h] = ip to now
                        return ip
                    }
                    if (fallbackIp == null) fallbackIp = ip
                }
            }
        }
        // Carrier ISP DNS (used by disallowed VPN app) often poisons/blocks instagram.com, x.com, etc.
        // Fall back to encrypted DoT (8.8.8.8 / 1.1.1.1 TCP:853) or EU helper DNS in Online mode!
        val dotIps = resolveIpv4ViaDoT(h)
        for (ip in dotIps) {
            if (!isDeadIpv4(ip)) {
                if (localIpv4Cache.size > 512) localIpv4Cache.clear()
                localIpv4Cache[h] = ip to now
                return ip
            }
            if (fallbackIp == null) fallbackIp = ip
        }
        val eu = relayEu
        if (eu != null && config.mode == BrasletConfig.MODE_ONLINE) {
            val remoteIp = resolveRemoteIpv4(h, eu)
            if (remoteIp != null && isPublicIpv4(remoteIp) && !isDeadIpv4(remoteIp)) {
                if (localIpv4Cache.size > 512) localIpv4Cache.clear()
                localIpv4Cache[h] = remoteIp to now
                return remoteIp
            }
        }
        return fallbackIp
    }

    private fun recordHealthyGoogleIpv4(ip: String) {
        if (ip.contains(':') || !DomainRouter.isGoogleIpv4(ip)) return
        deadIpv4UntilMs.remove(ip)
        if (ip !in healthyGoogleIpv4s) {
            if (ip.startsWith("142.251.") || ip.startsWith("142.250.")) {
                healthyGoogleIpv4s.add(0, ip)
            } else {
                healthyGoogleIpv4s.add(ip)
            }
            while (healthyGoogleIpv4s.size > 12) {
                try { healthyGoogleIpv4s.removeAt(healthyGoogleIpv4s.size - 1) } catch (_: Exception) { break }
            }
        }
    }

    private fun pickAlternateGoogleIpv4(sni: String, tried: Set<String>): String? {
        for (ip in healthyGoogleIpv4s) {
            if (ip !in tried && !isDeadIpv4(ip)) return ip
        }
        val hostsToResolve = listOf(sni, "www.youtube.com", "redirector.googlevideo.com", "i.ytimg.com")
        val fallbackPool = ArrayList<String>(8)
        for (h in hostsToResolve) {
            val addrs = try {
                InetAddress.getAllByName(h)
            } catch (_: Exception) {
                continue
            }
            for (a in addrs) {
                if (a is Inet4Address) {
                    val ip = a.hostAddress ?: continue
                    if (ip in tried || isDeadIpv4(ip) || !DomainRouter.isGoogleIpv4(ip)) continue
                    if (ip.startsWith("142.251.") || ip.startsWith("142.250.")) {
                        return ip
                    }
                    if (ip !in fallbackPool) fallbackPool.add(ip)
                }
            }
            if (fallbackPool.isNotEmpty() && h != sni) break
        }
        return fallbackPool.firstOrNull()
    }

    private fun recordHealthyInstagramIpv4(ip: String) {
        if (ip.contains(':') || !isPublicIpv4(ip)) return
        deadIpv4UntilMs.remove(ip)
        if (ip !in healthyInstagramIpv4s) {
            healthyInstagramIpv4s.add(0, ip)
            while (healthyInstagramIpv4s.size > 8) {
                try { healthyInstagramIpv4s.removeAt(healthyInstagramIpv4s.size - 1) } catch (_: Exception) { break }
            }
        }
    }

    private fun pickAlternateInstagramIpv4(sni: String, tried: Set<String>): String? {
        for (ip in healthyInstagramIpv4s) {
            if (ip !in tried && !isDeadIpv4(ip)) return ip
        }
        val hostsToResolve = listOf(sni, "i.instagram.com", "graph.instagram.com", "edge-chat.instagram.com")
        for (h in hostsToResolve) {
            val cached = resolveLocalIpv4ForSni(h)
            if (cached != null && cached !in tried && !isDeadIpv4(cached)) return cached
        }
        return null
    }

    private fun strategyKey(sni: String): String = Companion.strategyKey(sni)

    private fun setSocketTtl(sock: Socket, isIpv6: Boolean, ttl: Int, cid: Int): Boolean {
        return try {
            ParcelFileDescriptor.fromSocket(sock).use { pfd ->
                if (isIpv6) {
                    Os.setsockoptInt(pfd.fileDescriptor, OsConstants.IPPROTO_IPV6, OsConstants.IPV6_UNICAST_HOPS, ttl)
                } else {
                    Os.setsockoptInt(pfd.fileDescriptor, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl)
                }
            }
            true
        } catch (e: Exception) {
            if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] WARN setTtl($ttl v6=$isIpv6): ${errStr(e)}")
            false
        }
    }

    private fun isDebug(): Boolean = config.debugMode || RuntimeStats.debugMode

    private fun errStr(e: Throwable): String = "${e.javaClass.simpleName}:${e.message ?: ""}"

    private fun hexPreview(buf: ByteArray, len: Int, maxBytes: Int = 7): String {
        val n = minOf(len, maxBytes, buf.size)
        if (n <= 0) return "-"
        val sb = StringBuilder(n * 2)
        for (i in 0 until n) {
            sb.append(String.format(Locale.US, "%02x", buf[i].toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun fmtSize(bytes: Long): String = when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1048576L -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.2fMB", bytes / 1048576.0)
    }

    private class PipeStats {
        var videoStartMs: Long? = null
        @Volatile var txBytes: Long = 0L
        @Volatile var rxBytes: Long = 0L
        @Volatile var firstRxAtMs: Long = 0L
        @Volatile var firstRxHex: String = "-"
        @Volatile var c2uEnd: String = "EOF"
        @Volatile var u2cEnd: String = "EOF"
    }

    @Volatile private var running = false
    @Volatile private var tcpBridgeDisabled = false
    private var serverSocket: ServerSocket? = null
    private var relayEu: HelperRelayClient? = null
    private var relayMsk: HelperRelayClient? = null
    private var dnsIgnition: DnsIgnitionClient? = null
    private var euHost: String = ""
    private var euPort: Int = 8443

    fun start() {
        TelegramWsBridge.clearDirectTgBlocked()
        dnsIgnition = if (config.dnsIgnitionEnabled) {
            DnsIgnitionClient(protectDatagram = protectDatagram)
        } else {
            null
        }
        if (config.mode == BrasletConfig.MODE_ONLINE) {
            val eu = DomainRouter.parseEndpoint(config.euEndpoint)
                ?: throw IllegalStateException("Укажи адрес сервера-помощника в «Сайты и сервер».")
            if (config.token.trim().length < 8) {
                throw IllegalStateException("Токен доступа должен быть не короче 8 символов.")
            }
            euHost = eu.first
            euPort = eu.second
            val helperLabel = if (isPublicHelper) "встроенный публичный помощник (QUIC + ИИ)" else "основной помощник"
            RuntimeStats.log("[1/3] Подключаю $helperLabel ($euHost:$euPort)...")
            try {
                val euClient = HelperRelayClient("EU", euHost, euPort, config.token.trim(), effectiveUseTls, protectSocket, spkiPins)
                relayEu = euClient
                RuntimeStats.lastLatencyMs.set(euClient.connectRttMs)
                if (isPublicHelper) {
                    RuntimeStats.log("      Публичный помощник готов (QUIC-Браслет + ChatGPT/Claude/Gemini/Grok + локальный TCP).")
                } else {
                    RuntimeStats.log("      Основной помощник готов.")
                }
            } catch (e: Exception) {
                if (config.dnsIgnitionEnabled) {
                    relayEu = null
                    RuntimeStats.log("[DNS-IGNITION] Прямой помощник недоступен (${e.message ?: e.javaClass.simpleName}) -> перехожу на зажигание через DNS TXT (${DomainRouter.DNS_IGNITION_ZONE})")
                    pool.execute { dnsIgnition?.pickWorkingResolver() }
                } else {
                    throw e
                }
            }

            val msk = DomainRouter.parseEndpoint(config.mskEndpoint)
            if (msk != null) {
                RuntimeStats.log("[2/3] Подключаю доп. помощник Anycast (${msk.first}:${msk.second})...")
                try {
                    relayMsk = HelperRelayClient("MSK", msk.first, msk.second, config.token.trim(), config.useTls, protectSocket)
                    RuntimeStats.log("      Доп. помощник готов.")
                } catch (e: Exception) {
                    RuntimeStats.log("      Доп. помощник недоступен (${e.message}), работаю через основной.")
                    relayMsk = null
                }
            }
        } else {
            RuntimeStats.log("[1/2] Локальный движок (TLS-разрез + OOB + Discord голос, 0 серверов)...")
        }

        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress("127.0.0.1", listenPort), 128)
        serverSocket = ss
        running = true

        pool.execute { acceptLoop(ss) }
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        for (s in activeSockets.toList()) {
            try { s.close() } catch (_: Exception) {}
        }
        activeSockets.clear()
        for (ds in activeDatagrams.toList()) {
            try { ds.close() } catch (_: Exception) {}
        }
        activeDatagrams.clear()
        activeVoiceAssocs.clear()
        stunVoiceTracker.clear()
        voiceSocketGuard.clear()
        try { relayEu?.close() } catch (_: Exception) {}
        relayEu = null
        try { relayMsk?.close() } catch (_: Exception) {}
        relayMsk = null
        pool.shutdownNow()
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running && !ss.isClosed) {
            try {
                val cli = ss.accept()
                if (!trackSocket(cli)) continue
                pool.execute { handleSocksClient(cli) }
            } catch (_: Exception) {
                if (!running) break
            }
        }
    }

    private fun handleSocksClient(cli: Socket) {
        var handedOff = false
        try {
            cli.tcpNoDelay = true
            cli.soTimeout = 10000
            val inp = cli.getInputStream()
            val out = cli.getOutputStream()

            // 1) Greeting: VER(1) NMETHODS(1) METHODS(N)
            val ver = inp.read()
            val nMethods = inp.read()
            if (ver != 0x05 || nMethods <= 0) {
                return
            }
            val methods = readExact(inp, nMethods) ?: return
            if (methods.none { (it.toInt() and 0xFF) == 0x00 }) {
                out.write(byteArrayOf(0x05, 0xFF.toByte()))
                out.flush()
                return
            }
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            // 2) Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
            val hdr = readExact(inp, 4) ?: return
            if (hdr[0].toInt() != 0x05) {
                return
            }
            val cmd = hdr[1].toInt() and 0xFF
            val atyp = hdr[3].toInt() and 0xFF
            val dstHost = when (atyp) {
                0x01 -> {
                    val b = readExact(inp, 4) ?: return
                    InetAddress.getByAddress(b).hostAddress ?: ""
                }
                0x03 -> {
                    val l = inp.read()
                    if (l <= 0) return
                    val b = readExact(inp, l) ?: return
                    String(b, Charsets.US_ASCII)
                }
                0x04 -> {
                    val b = readExact(inp, 16) ?: return
                    InetAddress.getByAddress(b).hostAddress ?: ""
                }
                else -> return
            }
            val portBytes = readExact(inp, 2) ?: return
            val dstPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            when (cmd) {
                0x01 -> {
                    val isIpv6 = (atyp == 0x04)
                    // Keep IPv6 working for unmanaged sites; only force IPv4 fallback for Telegram DC IPv6 on IPv4-only private TCP_BRIDGE
                    if (isIpv6 && config.mode == BrasletConfig.MODE_ONLINE && !isPublicHelper && !tcpBridgeDisabled &&
                        config.enableTelegram && DomainRouter.isTelegramDcIpv6(dstHost)
                    ) {
                        out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        return
                    }
                    handedOff = true
                    handleTcpConnect(cli, inp, out, dstHost, dstPort, isIpv6)
                }
                0x03 -> {
                    handedOff = true
                    handleUdpAssociate(cli, inp, out)
                }
                else -> {
                    out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                }
            }
        } catch (e: Exception) {
            if (isDebug() && running) RuntimeStats.debug("[DEV-SOCKS] ERR client: ${errStr(e)}")
        } finally {
            if (!handedOff) untrackSocket(cli)
        }
    }

    // --- SOCKS5 TCP CONNECT ---

    private fun handleTcpConnect(
        cli: Socket,
        inp: InputStream,
        out: OutputStream,
        dstHost: String,
        dstPort: Int,
        isIpv6: Boolean = false,
    ) {
        val dbg = isDebug()
        val cid = if (dbg) nextCid.getAndIncrement() else 0
        val t0 = if (dbg) System.currentTimeMillis() else 0L
        val ipVer = if (isIpv6) "v6" else "v4"
        var label = "$dstHost:$dstPort"
        var action = "INIT"
        var up: Socket? = null
        try {
            // 1) LOCAL MODE (or server explicitly returned TCP_BRIDGE_DISABLED, or Telegram on public helper):
            //    Always connect upstream FIRST before replying SOCKS5 OK (0x00), preserving honest TCP failover.
            //    For Telegram DC IPs when carrier blocks AS62041 at TCP SYN -> transparently switch to Zero-VPS
            //    Cloudflare WebSocket (/apiws) bridge!
            val isTg = DomainRouter.isTelegramDcIp(dstHost) || (isIpv6 && DomainRouter.isTelegramDcIpv6(dstHost))
            if (config.mode == BrasletConfig.MODE_LOCAL || tcpBridgeDisabled || (isPublicHelper && isTg)) {
                if (isTg && config.enableTelegram && TelegramWsBridge.isDirectTgKnownBlocked()) {
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    if (addSeenLog("tgws:active")) {
                        RuntimeStats.log("[TELEGRAM-WS] Прямой IP Telegram заблокирован -> прозрачный Cloudflare WebSocket (0 байт на сервере)")
                    }
                    TelegramWsBridge.bridgeDirectClient(cli, inp, out, dstHost, dstPort, protectSocket, cid, dbg)
                    return
                }
                val isGoogleV4 = !isIpv6 && !isTg && dstPort == 443 && DomainRouter.isGoogleIpv4(dstHost)
                val isMetaV4 = !isIpv6 && !isTg && dstPort == 443 && DomainRouter.isMetaIpv4(dstHost)
                val canDefer443Failover = !isTg && dstPort == 443 && (isIpv6 || isGoogleV4 || isMetaV4)
                val deadKnown = !isTg && dstPort == 443 && (if (isIpv6) isDeadIpv6(dstHost) else isDeadIpv4(dstHost))
                var skipInitialConnect = false
                if (deadKnown) {
                    if (canDefer443Failover) {
                        skipInitialConnect = true
                    } else {
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] FAST-FAIL dead-ip $dstHost:443 ($ipVer)")
                        try {
                            out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            out.flush()
                        } catch (_: Exception) {}
                        return
                    }
                }
                val connectTimeoutMs = if (isTg) 1500 else if (dstPort == 443) 2000 else 5000
                var initialConnectMs: Long? = null
                if (!skipInitialConnect) {
                    up = Socket()
                    if (!trackSocket(up)) return
                    protectSocket(up)
                    up.tcpNoDelay = true
                    try {
                        val connectStart = System.nanoTime()
                        up.connect(InetSocketAddress(dstHost, dstPort), connectTimeoutMs)
                        initialConnectMs = (System.nanoTime() - connectStart) / 1_000_000L
                    } catch (e: Exception) {
                        if (dbg) {
                            val ms = System.currentTimeMillis() - t0
                            RuntimeStats.debug("[DEV-TCP#$cid] ERR connect $dstHost:$dstPort ($ipVer tg=$isTg ${ms}ms): ${errStr(e)}")
                        }
                        if (isTg && config.enableTelegram) {
                            untrackSocket(up)
                            up = null
                            TelegramWsBridge.markDirectTgBlocked()
                            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                            out.flush()
                            if (addSeenLog("tgws:active")) {
                                RuntimeStats.log("[TELEGRAM-WS] Прямой IP Telegram заблокирован -> прозрачный Cloudflare WebSocket (0 байт на сервере)")
                            }
                            TelegramWsBridge.bridgeDirectClient(cli, inp, out, dstHost, dstPort, protectSocket, cid, dbg)
                            return
                        }
                        untrackSocket(up)
                        up = null
                        if (dstPort == 443) {
                            if (isIpv6) markDeadIpv6(dstHost) else markDeadIpv4(dstHost)
                        }
                        if (canDefer443Failover) {
                            skipInitialConnect = true
                        } else {
                            try {
                                out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                                out.flush()
                            } catch (_: Exception) {}
                            return
                        }
                    }
                }
                val connMs = if (dbg) System.currentTimeMillis() - t0 else 0L
                out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()

                // Non-TLS ports (including 80, 5222) and Telegram DC IPs (raw MTProto / Fake-TLS)
                val isTlsPort = (dstPort == 443 || dstPort in ALT_TLS_PORTS)
                if (isTg && config.enableTelegram) {
                    // Probe direct Telegram DC with first client packet so Beeline/MTS/MegaFon/TSPU post-SYN drops
                    // (TCP SYN+ACK succeeds, then MTProto packets are dropped/RST) switch seamlessly to Cloudflare WSS!
                    cli.soTimeout = 6000
                    val firstChunk = ByteArray(4096)
                    var got = 0
                    try {
                        while (got < 64) {
                            val r = inp.read(firstChunk, got, firstChunk.size - got)
                            if (r <= 0) break
                            got += r
                            if (got >= 4) {
                                val b0 = firstChunk[0].toInt() and 0xFF
                                val b1 = firstChunk[1].toInt() and 0xFF
                                val isTlsOrHttp = (b0 == 0x16 && b1 == 0x03) ||
                                    (b0 == 'G'.code && b1 == 'E'.code) ||
                                    (b0 == 'P'.code && b1 == 'O'.code) ||
                                    (b0 == 'H'.code && b1 == 'E'.code)
                                if (isTlsOrHttp) break
                            }
                        }
                    } catch (_: Exception) {}
                    cli.soTimeout = 0
                    if (got <= 0) return
                    var preBytes = firstChunk.copyOf(got)
                    if (got == 64) {
                        // Only the Obfuscated2 header arrived: DC will not answer until the first MTProto request
                        val follow = TelegramWsBridge.readFollowUpChunk(cli, inp, 1500)
                        if (follow != null) preBytes += follow
                    }
                    val upSock = up!!
                    val firstRxBuf = ByteArray(16384)
                    var firstRx = -1
                    try {
                        val upOut = upSock.getOutputStream()
                        upOut.write(preBytes)
                        upOut.flush()
                        upSock.soTimeout = 1800
                        firstRx = upSock.getInputStream().read(firstRxBuf)
                    } catch (_: Exception) {
                        firstRx = -1
                    }
                    if (firstRx > 0) {
                        TelegramWsBridge.clearDirectTgBlocked()
                        upSock.soTimeout = 0
                        out.write(firstRxBuf, 0, firstRx)
                        out.flush()
                        action = "TG-DIRECT"
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] OPEN $dstHost:$dstPort ($ipVer) act=$action conn=${connMs}ms")
                        val ps = if (dbg) PipeStats().apply { txBytes += preBytes.size; rxBytes += firstRx } else null
                        pipeBidirectional(cli, upSock, null, ps, captureRxHex = false)
                        if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                        return
                    }
                    untrackSocket(upSock)
                    up = null
                    TelegramWsBridge.markDirectTgBlocked()
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] TG post-SYN drop $dstHost:$dstPort ($ipVer) -> Cloudflare WSS")
                    if (addSeenLog("tgws:active")) {
                        RuntimeStats.log("[TELEGRAM-WS] Прямой Telegram глушится после подключения -> прозрачный Cloudflare WebSocket (0 байт на сервере)")
                    }
                    TelegramWsBridge.bridgeDirectClient(cli, inp, out, dstHost, dstPort, protectSocket, cid, dbg, preRead = preBytes)
                    return
                }
                if (!isTlsPort || isTg) {
                    action = if (isTg) "TG-DIRECT" else "DIRECT-$dstPort"
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] OPEN $dstHost:$dstPort ($ipVer) act=$action conn=${connMs}ms")
                    cli.soTimeout = 0
                    val ps = if (dbg) PipeStats() else null
                    pipeBidirectional(cli, up!!, null, ps, captureRxHex = false)
                    if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                    return
                }

                // Port 443 in Local mode: inspect first client packet safely without killing idle/server-first sockets
                cli.soTimeout = 8000
                val firstBuf = readInitialClientChunk(inp)
                cli.soTimeout = 0
                if (firstBuf == null) {
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] EOF-INIT $dstHost:443 ($ipVer) conn=${connMs}ms")
                    return
                }
                if (firstBuf.isEmpty()) {
                    if (up == null) return
                    action = "PASS-TIMEOUT-INIT"
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] INIT-TIMEOUT $dstHost:443 ($ipVer) -> pass")
                    val ps = if (dbg) PipeStats() else null
                    pipeBidirectional(cli, up, null, ps, captureRxHex = true)
                    if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                    return
                }

                val tls = TlsSniParser.parseTlsRecord(firstBuf)
                val ps = if (dbg) PipeStats().apply { txBytes += firstBuf.size } else null
                var initialServerRx = 0L
                var activeStratForStall: BypassStrategy? = null
                if (tls != null && DomainRouter.isLocalTcpBypass(tls.sni)) {
                    label = tls.sni
                    val res = handshakeWithAutoAdapt(
                        initialUp = up,
                        initialConnectMs = initialConnectMs,
                        cliOut = out,
                        dstHost = dstHost,
                        dstPort = dstPort,
                        isIpv6 = isIpv6,
                        firstBuf = firstBuf,
                        sni = tls.sni,
                        splitOffsets = tls.splitOffsets,
                        hasEch = tls.hasEchExtension,
                        cid = cid,
                        ps = ps,
                    )
                    if (res == null) {
                        action = "ALL-STRAT-FAIL"
                        up = null
                        if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                        return
                    }
                    up = res.first
                    activeStratForStall = res.second
                    initialServerRx = res.third
                    action = res.second.name
                    RuntimeStats.localTcpSplits.incrementAndGet()
                    if (addSeenLog("loc:${tls.sni}:${res.second.name}")) {
                        RuntimeStats.log("[ЛОКАЛ-TCP] ${tls.sni} -> ${res.second.name} (0 серверов)")
                    }
                } else {
                    if (up == null) {
                        if (tls != null && !isIpv6 && DomainRouter.isGoogleAnycast(tls.sni)) {
                            val alt = pickAlternateGoogleIpv4(tls.sni, setOf(dstHost))
                            if (alt != null) {
                                val ns = Socket()
                                if (trackSocket(ns)) {
                                    protectSocket(ns)
                                    ns.tcpNoDelay = true
                                    try {
                                        ns.connect(InetSocketAddress(alt, dstPort), 2000)
                                        up = ns
                                        recordHealthyGoogleIpv4(alt)
                                    } catch (_: Exception) {
                                        markDeadIpv4(alt)
                                        untrackSocket(ns)
                                    }
                                }
                            }
                        }
                        if (up == null) return
                    }
                    val upOut = up.getOutputStream()
                    if (tls != null) {
                        label = tls.sni
                        action = "PASS-EXCL"
                    } else {
                        action = "PASS-RAW443"
                        if (dbg) {
                            RuntimeStats.debug(
                                "[DEV-TCP#$cid] RAW443 dst=$dstHost ($ipVer) conn=${connMs}ms len=${firstBuf.size}B hex=${hexPreview(firstBuf, firstBuf.size, 8)}"
                            )
                        }
                    }
                    upOut.write(firstBuf)
                    upOut.flush()
                }
                pipeBidirectional(
                    cli, up!!, null, ps, captureRxHex = true,
                    stallSni = tls?.sni,
                    stallStrat = activeStratForStall,
                    initialServerRx = initialServerRx,
                    isIpv6 = isIpv6,
                    cid = cid,
                )
                if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                return
            }

            // 2) ONLINE MODE: Supercell games (Brawl Stars / Clash Royale / Clash of Clans) TCP:9339 on personal server
            if (dstPort == SUPERCELL_GAME_PORT && !isPublicHelper && !tcpBridgeDisabled && !isIpv6 &&
                (relayEu != null && relayEu?.isClosed != true) &&
                (routeAllApps || config.enableSupercell) && !isHelperHost(dstHost) &&
                (isPublicIpv4(dstHost) || (!isLocalInfraOrDirect(dstHost) && dstHost.contains('.')))
            ) {
                try {
                    action = "BRIDGE-SUPERCELL"
                    val (bridgeSock, resolvedIp) = HelperRelayClient.openTcpBridge(
                        euHost, euPort, config.token.trim(), effectiveUseTls, dstHost, dstPort, protectSocket, spkiPins
                    )
                    if (!trackSocket(bridgeSock)) return
                    up = bridgeSock
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    cli.soTimeout = 0
                    RuntimeStats.tcpBridgeConns.incrementAndGet()
                    if (addSeenLog("tcp:sc:$dstHost")) {
                        RuntimeStats.log("[TCP-МОСТ] $dstHost:$dstPort -> Supercell EU ($resolvedIp)")
                    }
                    val ps = if (dbg) PipeStats() else null
                    pipeBidirectional(cli, up, { n -> RuntimeStats.tcpBridgeBytes.addAndGet(n.toLong()) }, ps, captureRxHex = false)
                    if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                    return
                } catch (e: Exception) {
                    val msg = e.message ?: ""
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ERR supercell bridge $dstHost:$dstPort: ${errStr(e)}")
                    if (msg.contains("PORT_FORBIDDEN") && addSeenLog("warn:port9339")) {
                        RuntimeStats.log("[ИНФО] Сервер не разрешил порт 9339 (обновите helper_server.py: --tcp-ports 80,443,9339)")
                    } else if (msg.contains("TCP_BRIDGE_DISABLED")) {
                        tcpBridgeDisabled = true
                    }
                    // Fall through cleanly to direct socket below
                }
            }

            // 2b) ONLINE MODE: for HTTP/HTTPS/ALT-TLS/Telegram ports, accept immediately so we can route Telegram DC or inspect TLS SNI
            val isAltTlsPort = dstPort in ALT_TLS_PORTS
            if (dstPort == 443 || dstPort == 80 || isAltTlsPort || (dstPort == 5222 && config.enableTelegram && DomainRouter.isTelegramDcIp(dstHost))) {
                val isTgIp = config.enableTelegram && DomainRouter.isTelegramDcIp(dstHost)
                if (isTgIp) {
                    if (relayEu == null || relayEu?.isClosed == true) {
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        TelegramWsBridge.bridgeDirectClient(cli, inp, out, dstHost, dstPort, protectSocket, cid, dbg)
                        return
                    }
                    action = "BRIDGE-TG"
                    val bridgePort = if (dstPort == 80) 80 else 443
                    val (bridgeSock, resolvedIp) = HelperRelayClient.openTcpBridge(
                        euHost, euPort, config.token.trim(), effectiveUseTls, dstHost, bridgePort, protectSocket, spkiPins
                    )
                    if (!trackSocket(bridgeSock)) return
                    try {
                        bridgeSock.sendBufferSize = 512 * 1024
                        bridgeSock.receiveBufferSize = 512 * 1024
                        cli.sendBufferSize = 512 * 1024
                        cli.receiveBufferSize = 512 * 1024
                    } catch (_: Exception) {}
                    up = bridgeSock
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    cli.soTimeout = 0
                    RuntimeStats.tcpBridgeConns.incrementAndGet()
                    if (addSeenLog("tcp:$dstHost")) {
                        RuntimeStats.log("[TCP-МОСТ] $dstHost:$dstPort -> Telegram DC ($resolvedIp)")
                    }
                    val ps = if (dbg) PipeStats() else null
                    pipeBidirectional(cli, up, { n -> RuntimeStats.tcpBridgeBytes.addAndGet(n.toLong()) }, ps, captureRxHex = false)
                    if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                    return
                }

                out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                cli.soTimeout = 6000
                val firstBuf = readInitialClientChunk(inp)
                if (firstBuf == null) {
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ONLINE-INIT-EOF $dstHost:$dstPort ($ipVer)")
                    return
                }
                cli.soTimeout = 0
                if (firstBuf.isEmpty()) {
                    if (!isAltTlsPort) {
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ONLINE-INIT-TIMEOUT $dstHost:$dstPort ($ipVer)")
                        return
                    }
                    // Allow server-first non-TLS protocols on alt ports (e.g. 8443) to pass through directly
                    up = Socket()
                    if (!trackSocket(up)) return
                    protectSocket(up)
                    up.tcpNoDelay = true
                    try {
                        up.connect(InetSocketAddress(dstHost, dstPort), 5000)
                    } catch (_: Exception) {
                        return
                    }
                    action = "PASS-TIMEOUT-$dstPort"
                    val ps = if (dbg) PipeStats() else null
                    pipeBidirectional(cli, up, null, ps, captureRxHex = false)
                    if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                    return
                }

                val tls = if (dstPort == 443 || isAltTlsPort) TlsSniParser.parseTlsRecord(firstBuf) else null
                val httpHost = if (dstPort == 80) parseHttpHost(firstBuf) else null
                val sni = tls?.sni ?: httpHost ?: ""
                if (sni.isNotEmpty()) label = sni

                // Keep youtubei.googleapis.com local ONLY on public helper (where googlevideo.com runs locally
                // at 0 server bytes) so YouTube assigns Russian ISP GGC nodes. On a personal EU server where
                // googlevideo.com is bridged via EU, keep youtubei.googleapis.com on EU too so YouTube assigns
                // reachable EU GGC nodes instead of Russian ISP GGCs that drop EU traffic.
                val preferLocalForGeo = (isPublicHelper && (
                    sni.equals("youtubei.googleapis.com", ignoreCase = true) ||
                        isAltTlsPort ||
                        DomainRouter.domainMatches(sni, listOf("discord.media"))
                    )) ||
                    DomainRouter.isStunOrTurnHost(sni) ||
                    DomainRouter.isDnsIgnitionDomain(sni)
                val isStallEscalated = sni.isNotEmpty() &&
                    (stallEscalatedDomains[sni]?.let { System.currentTimeMillis() < it } == true)
                val euOnlineReachable = (relayEu != null && relayEu?.isClosed != true)
                val shouldUseBridge = sni.isNotEmpty() && !tcpBridgeDisabled && euOnlineReachable && !isLocalInfraOrDirect(sni) && !preferLocalForGeo && !isBridgeBypassed(sni) && (
                    if (isPublicHelper) DomainRouter.domainMatches(sni, activePublicAiDomains) ||
                        (isStallEscalated && DomainRouter.domainMatches(sni, activePublicFallbackDomains))
                    else if (routeAllApps || isStallEscalated) true
                    else DomainRouter.isManagedDomain(sni, activeTcpDomains)
                )
                if (shouldUseBridge) {
                    try {
                        action = "BRIDGE"
                        val (bridgeSock, resolvedIp) = HelperRelayClient.openTcpBridge(
                            euHost, euPort, config.token.trim(), effectiveUseTls, sni, dstPort, protectSocket, spkiPins
                        )
                        if (!trackSocket(bridgeSock)) return
                        up = bridgeSock
                        RuntimeStats.tcpBridgeConns.incrementAndGet()
                        if (addSeenLog("tcp:$sni")) {
                            RuntimeStats.log("[TCP-МОСТ] $sni:$dstPort -> Zero-MITM EU IPv4 ($resolvedIp)")
                        }
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] BRIDGE-OK $sni:$dstPort ($ipVer) -> $resolvedIp ch=${firstBuf.size}B")
                        val upOut = up.getOutputStream()
                        upOut.write(firstBuf)
                        upOut.flush()
                        RuntimeStats.tcpBridgeBytes.addAndGet(firstBuf.size.toLong())
                        val ps = if (dbg) PipeStats().apply { txBytes += firstBuf.size } else null
                        // Russian ISP-hosted GGC caches accept TCP SYN from EU helper but silently drop EU TLS ClientHello.
                        // Probe first ServerHello chunk (1.5s) for *.googlevideo.com so stale ISP GGCs fall back cleanly to local bypass!
                        if (dstPort == 443 && tls != null && sni.endsWith(".googlevideo.com")) {
                            val probeBuf = ByteArray(16384)
                            up.soTimeout = 1500
                            val pr = try {
                                up.getInputStream().read(probeBuf)
                            } catch (_: SocketTimeoutException) {
                                -1
                            }
                            if (pr <= 0) {
                                markBridgeBypassed(sni)
                                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] BRIDGE-GGC-SILENT $sni ($resolvedIp) -> cache bypass & fallback local")
                                untrackSocket(up)
                                up = null
                                throw IllegalStateException("GGC_BRIDGE_SILENT")
                            }
                            up.soTimeout = 0
                            out.write(probeBuf, 0, pr)
                            out.flush()
                            RuntimeStats.tcpBridgeBytes.addAndGet(pr.toLong())
                            RuntimeStats.totalRxBytes.addAndGet(pr.toLong())
                            if (ps != null) {
                                ps.firstRxAtMs = System.currentTimeMillis()
                                ps.firstRxHex = hexPreview(probeBuf, pr, 7)
                                ps.rxBytes += pr
                            }
                        }
                        if (ps != null && !isPublicHelper && dstPort == 443 && DomainRouter.isPostHeaderVideo(sni)) {
                            ps.videoStartMs = t0
                        }
                        pipeBidirectional(cli, up, { n -> RuntimeStats.tcpBridgeBytes.addAndGet(n.toLong()) }, ps, captureRxHex = (dstPort == 443), cid = cid)
                        if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                        return
                    } catch (e: Exception) {
                        val msg = e.message ?: ""
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ERR bridge $sni:$dstPort: ${errStr(e)}")
                        if (msg.contains("TCP_BRIDGE_DISABLED")) {
                            tcpBridgeDisabled = true
                            RuntimeStats.log("[ИНФО] Сервер без TCP-моста -> перехожу на локальный TCP-обход.")
                        } else if (!msg.contains("DOMAIN_FORBIDDEN") && !msg.contains("PORT_FORBIDDEN") && !msg.contains("DNS_FAILED") && !msg.contains("CONNECT_FAILED") && !msg.contains("GGC_BRIDGE_SILENT")) {
                            throw e
                        } else if (sni.endsWith(".googlevideo.com") || sni.endsWith(".xn--ngstr-lra8j.com")) {
                            // Cache unreachable Russian ISP GGC cluster so audio/video/seek streams skip EU bridge immediately
                            markBridgeBypassed(sni)
                        }
                        // On DOMAIN_FORBIDDEN / TCP_BRIDGE_DISABLED / DNS_FAILED / CONNECT_FAILED / GGC_BRIDGE_SILENT
                        // (e.g. cached Russian ISP GGC unreachable from EU), fall through cleanly to direct local bypass!
                    }
                }

                val ps = if (dbg) PipeStats().apply { txBytes += firstBuf.size } else null
                var initialServerRx = 0L
                var activeStratForStall: BypassStrategy? = null
                if (tls != null && DomainRouter.isLocalTcpBypass(tls.sni)) {
                    val res = handshakeWithAutoAdapt(
                        initialUp = null,
                        cliOut = out,
                        dstHost = dstHost,
                        dstPort = dstPort,
                        isIpv6 = isIpv6,
                        firstBuf = firstBuf,
                        sni = tls.sni,
                        splitOffsets = tls.splitOffsets,
                        hasEch = tls.hasEchExtension,
                        cid = cid,
                        ps = ps,
                    )
                    if (res == null) {
                        if (!tcpBridgeDisabled && euOnlineReachable && !shouldUseBridge && (!isAltTlsPort || !isPublicHelper) && (!isPublicHelper || DomainRouter.domainMatches(tls.sni, activePublicFallbackDomains))) {
                            try {
                                val (bridgeSock, resolvedIp) = HelperRelayClient.openTcpBridge(
                                    euHost, euPort, config.token.trim(), effectiveUseTls, tls.sni, dstPort, protectSocket, spkiPins
                                )
                                if (!trackSocket(bridgeSock)) return
                                up = bridgeSock
                                action = "BRIDGE-FALLBACK"
                                RuntimeStats.tcpBridgeConns.incrementAndGet()
                                if (addSeenLog("tcp-fb:${tls.sni}")) {
                                    RuntimeStats.log("[АВТО-МОСТ] ${tls.sni} -> EU-сервер ($resolvedIp)")
                                }
                                val upOut = up.getOutputStream()
                                upOut.write(firstBuf)
                                upOut.flush()
                                RuntimeStats.tcpBridgeBytes.addAndGet(firstBuf.size.toLong())
                                pipeBidirectional(cli, up, { n -> RuntimeStats.tcpBridgeBytes.addAndGet(n.toLong()) }, ps, captureRxHex = true)
                                if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                                return
                            } catch (e: Exception) {
                                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ERR fallback-bridge ${tls.sni}: ${errStr(e)}")
                            }
                        }
                        action = "ALL-STRAT-FAIL"
                        if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                        return
                    }
                    up = res.first
                    activeStratForStall = res.second
                    initialServerRx = res.third
                    action = res.second.name
                    RuntimeStats.localTcpSplits.incrementAndGet()
                    if (addSeenLog("loc:${tls.sni}:${res.second.name}")) {
                        RuntimeStats.log("[ЛОКАЛ-TCP] ${tls.sni} -> ${res.second.name} (0 серверов)")
                    }
                } else {
                    up = Socket()
                    if (!trackSocket(up)) return
                    protectSocket(up)
                    up.tcpNoDelay = true
                    try {
                        up.connect(InetSocketAddress(dstHost, dstPort), 5000)
                    } catch (e: Exception) {
                        if (dbg) {
                            val ms = System.currentTimeMillis() - t0
                            RuntimeStats.debug("[DEV-TCP#$cid] ERR connect-online $label ($dstHost:$dstPort $ipVer ${ms}ms): ${errStr(e)}")
                        }
                        return
                    }
                    val connMs = if (dbg) System.currentTimeMillis() - t0 else 0L
                    action = if (sni.isNotEmpty()) "PASS-EXCL" else "PASS-RAW$dstPort"
                    if (dbg && sni.isEmpty()) {
                        RuntimeStats.debug(
                            "[DEV-TCP#$cid] RAW$dstPort dst=$dstHost ($ipVer) conn=${connMs}ms len=${firstBuf.size}B hex=${hexPreview(firstBuf, firstBuf.size, 8)}"
                        )
                    }
                    val upOut = up.getOutputStream()
                    upOut.write(firstBuf)
                    upOut.flush()
                }
                pipeBidirectional(
                    cli, up!!, null, ps, captureRxHex = (dstPort == 443),
                    stallSni = if (dstPort == 443) tls?.sni else null,
                    stallStrat = activeStratForStall,
                    initialServerRx = initialServerRx,
                    isIpv6 = isIpv6,
                    cid = cid,
                )
                if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                return
            }

            // Non-HTTP/HTTPS TCP port -> direct protected socket
            action = "DIRECT-$dstPort"
            up = Socket()
            if (!trackSocket(up)) return
            protectSocket(up)
            up.tcpNoDelay = true
            try {
                up.connect(InetSocketAddress(dstHost, dstPort), 6000)
            } catch (e: Exception) {
                if (dbg) {
                    val ms = System.currentTimeMillis() - t0
                    RuntimeStats.debug("[DEV-TCP#$cid] ERR connect $dstHost:$dstPort ($ipVer ${ms}ms): ${errStr(e)}")
                }
                try {
                    out.write(byteArrayOf(0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                } catch (_: Exception) {}
                return
            }
            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            cli.soTimeout = 0
            if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] OPEN $dstHost:$dstPort ($ipVer) act=$action")
            val ps = if (dbg) PipeStats() else null
            pipeBidirectional(cli, up, null, ps, captureRxHex = false)
            if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
        } catch (e: Exception) {
            if (dbg && running) {
                val ms = System.currentTimeMillis() - t0
                RuntimeStats.debug("[DEV-TCP#$cid] ERR $label ($dstHost:$dstPort $ipVer) act=$action ${ms}ms: ${errStr(e)}")
            }
        } finally {
            untrackSocket(cli)
            untrackSocket(up)
        }
    }

    private fun logTcpEnd(
        cid: Int,
        label: String,
        dstHost: String,
        dstPort: Int,
        ipVer: String,
        action: String,
        t0: Long,
        ps: PipeStats,
    ) {
        val dur = System.currentTimeMillis() - t0
        val ttfb = if (ps.firstRxAtMs > 0L) "${ps.firstRxAtMs - t0}ms" else "-"
        RuntimeStats.debug(
            "[DEV-TCP#$cid] END $label ($dstHost:$dstPort $ipVer) act=$action tx=${fmtSize(ps.txBytes)} rx=${fmtSize(ps.rxBytes)} ttfb=$ttfb dur=${dur}ms rx0=${ps.firstRxHex} c2u=${ps.c2uEnd} u2c=${ps.u2cEnd}"
        )
    }

    private fun handshakeWithAutoAdapt(
        initialUp: Socket?,
        cliOut: OutputStream,
        dstHost: String,
        dstPort: Int,
        isIpv6: Boolean,
        firstBuf: ByteArray,
        sni: String,
        splitOffsets: List<Int>,
        hasEch: Boolean = false,
        cid: Int,
        ps: PipeStats?,
        initialConnectMs: Long? = null,
    ): Triple<Socket, BypassStrategy, Long>? {
        val dbg = isDebug()
        val family = strategyKey(sni)
        val local = config.mode == BrasletConfig.MODE_LOCAL
        val key = strategyCacheKey(sni, family, local)
        val noOob = DomainRouter.isNoOobTlsSplit(sni)
        val isGgcMedia = (family == "*.googlevideo.com")
        val cachedStrat = strategyCache[key]
        val candidates = buildStrategyCandidates(
            noOob = noOob,
            cachedStrategy = cachedStrat,
            globalWinner = lastFallbackWinner,
            tlsRecOobWinCount = tlsRecOobWins.get(),
            isGgcMedia = isGgcMedia,
            hasEch = hasEch,
        )
        val evoFam = EvoStrategyFinder.familyForHost(sni)
        val savedEvoGenome: StrategyGenome? = if (evoFam != null && evoFam !in evoRecipeBypassedFamilies) {
            config.resolveEvoRecipe(evoFam)?.let { EvoStrategyFinder.parseEvoCode(it) }
                ?.takeIf { it.splitMode != "plain" }
        } else {
            null
        }

        var activeIsIpv6 = isIpv6
        var activeDstHost = dstHost
        var currentUp = initialUp
        // Mobile carriers (e.g. MegaFon LTE) frequently blackhole IPv6 TCP/TLS to YouTube GGC caches (2a03:d000 / 2a00:1450)
        // and Meta edges/CDNs (2a03:2880) while IPv4 DISOOB_MID / DISORDER_MID works in ~250-400ms.
        // Proactively switch GGC, Meta, or known-dead IPv6 to IPv4 so Cronet/TigonMNS never stall for 6s!
        if (activeIsIpv6 && (sni.endsWith(".googlevideo.com") || sni.endsWith(".xn--ngstr-lra8j.com") || noOob || isDeadIpv6(dstHost))) {
            val v4 = resolveLocalIpv4ForSni(sni)
                ?: if (DomainRouter.isInstagramEdgeHost(sni)) pickAlternateInstagramIpv4(sni, emptySet())
                else if (DomainRouter.isGoogleAnycast(sni)) pickAlternateGoogleIpv4(sni, emptySet())
                else null
            if (v4 != null) {
                untrackSocket(currentUp)
                currentUp = null
                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] V6->V4 $sni ($dstHost -> $v4)")
                activeDstHost = v4
                activeIsIpv6 = false
            }
        }
        var isGoogleAnycastV4 = !activeIsIpv6 && DomainRouter.isGoogleAnycast(sni)
        var isInstagramEdgeV4 = !activeIsIpv6 && DomainRouter.isInstagramEdgeHost(sni)
        val triedIps = LinkedHashSet<String>()
        if (currentUp == null && isDeadIpv4(activeDstHost)) {
            if (isGoogleAnycastV4) {
                triedIps.add(activeDstHost)
                val alt = pickAlternateGoogleIpv4(sni, triedIps)
                if (alt != null) {
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] GOOGLE-FAILOVER $sni dead=$activeDstHost -> $alt")
                    activeDstHost = alt
                }
            } else if (isInstagramEdgeV4) {
                triedIps.add(activeDstHost)
                val alt = pickAlternateInstagramIpv4(sni, triedIps)
                if (alt != null) {
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] IG-FAILOVER $sni dead=$activeDstHost -> $alt")
                    activeDstHost = alt
                }
            }
        }
        triedIps.add(activeDstHost)

        val respBuf = ByteArray(16384)
        var edgeFailovers = 0
        if (savedEvoGenome != null && running) {
            var evoSock = currentUp?.also { currentUp = null }
            if (evoSock == null) {
                val ns = Socket()
                if (trackSocket(ns)) {
                    protectSocket(ns)
                    ns.tcpNoDelay = true
                    try {
                        ns.connect(InetSocketAddress(activeDstHost, dstPort), 3800)
                        evoSock = ns
                    } catch (_: Exception) {
                        untrackSocket(ns)
                    }
                }
            }
            if (evoSock != null) {
                try {
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] TRY-EVO $sni ($activeDstHost) recipe=${savedEvoGenome.code()}")
                    EvoStrategyFinder.sendWithGenome(evoSock, evoSock.getOutputStream(), firstBuf, sni, savedEvoGenome)
                    evoSock.soTimeout = 1500
                    val r = evoSock.getInputStream().read(respBuf)
                    val isTlsServerHello = r >= 5 && (respBuf[0].toInt() and 0xFF) == 0x16 && (respBuf[1].toInt() and 0xFF) == 0x03
                    if (isTlsServerHello) {
                        evoSock.soTimeout = 0
                        if (ps != null) {
                            ps.firstRxAtMs = System.currentTimeMillis()
                            ps.firstRxHex = hexPreview(respBuf, r, 7)
                            ps.rxBytes += r
                        }
                        cliOut.write(respBuf, 0, r)
                        cliOut.flush()
                        if (addSeenLog("evo-win:$evoFam")) {
                            RuntimeStats.log("[ЛОКАЛ-EVO] $sni -> ${savedEvoGenome.code()}")
                        }
                        return Triple(evoSock, BypassStrategy.SPLIT_0300_0304, r.toLong())
                    }
                    untrackSocket(evoSock)
                } catch (_: Exception) {
                    untrackSocket(evoSock)
                }
                if (evoFam != null) evoRecipeBypassedFamilies.add(evoFam)
            }
        }
        for ((idx, strat) in candidates.withIndex()) {
            if (!running) break
            var sock: Socket? = if (idx == 0 && currentUp != null) {
                currentUp.also { currentUp = null }
            } else {
                null
            }
            var connectMs = initialConnectMs
            while (sock == null && running) {
                val ns = Socket()
                if (!trackSocket(ns)) break
                protectSocket(ns)
                ns.tcpNoDelay = true
                try {
                    // 3800ms covers Linux's 3rd TCP SYN retransmit (0s, 1s, 3s) on congested mobile LTE cells
                    val connectStart = System.nanoTime()
                    ns.connect(InetSocketAddress(activeDstHost, dstPort), 3800)
                    connectMs = (System.nanoTime() - connectStart) / 1_000_000L
                    sock = ns
                } catch (e: Exception) {
                    untrackSocket(ns)
                    val curVer = if (activeIsIpv6) "v6" else "v4"
                    if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ERR retry-connect $sni ($activeDstHost $curVer) strat=$strat: ${errStr(e)}")
                    if (activeIsIpv6) {
                        markDeadIpv6(activeDstHost)
                        val v4 = resolveLocalIpv4ForSni(sni)
                            ?: if (DomainRouter.isGoogleAnycast(sni)) pickAlternateGoogleIpv4(sni, triedIps)
                            else if (DomainRouter.isInstagramEdgeHost(sni)) pickAlternateInstagramIpv4(sni, triedIps)
                            else null
                        if (v4 != null && v4 !in triedIps) {
                            triedIps.add(v4)
                            if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] V6-FAILOVER->V4 $sni ($activeDstHost -> $v4)")
                            activeDstHost = v4
                            activeIsIpv6 = false
                            isGoogleAnycastV4 = DomainRouter.isGoogleAnycast(sni)
                            isInstagramEdgeV4 = DomainRouter.isInstagramEdgeHost(sni)
                            continue
                        }
                    } else {
                        markDeadIpv4(activeDstHost)
                        if (isGoogleAnycastV4 && edgeFailovers < 3) {
                            val alt = pickAlternateGoogleIpv4(sni, triedIps)
                            if (alt != null) {
                                edgeFailovers++
                                triedIps.add(alt)
                                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] GOOGLE-FAILOVER $sni ($activeDstHost -> $alt, try#$edgeFailovers)")
                                activeDstHost = alt
                                continue
                            }
                        } else if (isInstagramEdgeV4 && edgeFailovers < 2) {
                            val alt = pickAlternateInstagramIpv4(sni, triedIps)
                            if (alt != null) {
                                edgeFailovers++
                                triedIps.add(alt)
                                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] IG-FAILOVER $sni ($activeDstHost -> $alt, try#$edgeFailovers)")
                                activeDstHost = alt
                                continue
                            }
                        }
                    }
                    return null
                }
            }
            val activeSock = sock ?: break
            val curVer = if (activeIsIpv6) "v6" else "v4"

            try {
                if (dbg) {
                    RuntimeStats.debug(
                        "[DEV-TCP#$cid] TRY $sni ($activeDstHost $curVer) strat=$strat ch=${firstBuf.size}B cuts=$splitOffsets"
                    )
                }
                sendWithStrategy(activeSock, activeSock.getOutputStream(), firstBuf, splitOffsets, activeIsIpv6, strat, cid)
                val isDisorder = isDisorderStrategy(strat)
                val isCachedFirst = (idx == 0 && strat == cachedStrat)
                activeSock.soTimeout = helloTimeoutMs(
                    local && isGgcMedia, connectMs, idx, isCachedFirst, isDisorder
                )
                val r = activeSock.getInputStream().read(respBuf)
                // Require genuine TLS Handshake record (0x16 0x03 ..) so DPI HTTP 302 block pages or TLS Alerts are NEVER cached as winners!
                val isTlsServerHello = r >= 5 &&
                    (respBuf[0].toInt() and 0xFF) == 0x16 &&
                    (respBuf[1].toInt() and 0xFF) == 0x03
                if (isTlsServerHello) {
                    activeSock.soTimeout = 0
                    if (!activeIsIpv6 && isPublicIpv4(activeDstHost)) {
                        if (localIpv4Cache.size > 512) localIpv4Cache.clear()
                        localIpv4Cache[sni.lowercase().trimEnd('.')] = activeDstHost to System.currentTimeMillis()
                    }
                    if (isGoogleAnycastV4) recordHealthyGoogleIpv4(activeDstHost)
                    if (isInstagramEdgeV4) recordHealthyInstagramIpv4(activeDstHost)
                    if (strategyCache.size > 512) strategyCache.clear()
                    val prev = strategyCache[key]
                    // Never let an easier node (e.g. sn-apaapm4g on TLSREC_OOB or a lenient Meta edge on TLSREC_NO_OOB)
                    // downgrade a proven disorder winner on strict mobile DPI networks!
                    val keepStrongerDisorder = (isGgcMedia || noOob) && prev != null && isDisorderStrategy(prev) && !isDisorderStrategy(strat)
                    if (!keepStrongerDisorder) {
                        strategyCache[key] = strat
                    }
                    // A single video edge must not change the first attempt for the API or thumbnails.
                    val shareWinner = !(local && isGgcMedia)
                    if (shareWinner && strat == BypassStrategy.TLSREC_OOB) {
                        tlsRecOobWins.incrementAndGet()
                        // If a TTL=1 disorder strategy was promoted earlier, clear it once TLSREC_OOB is proven alive
                        lastFallbackWinner?.let { w -> if (isDisorderStrategy(w)) lastFallbackWinner = null }
                    } else if (shareWinner && !noOob) {
                        if (!isDisorder) {
                            lastFallbackWinner = strat
                        } else if (tlsRecOobWins.get() == 0) {
                            val doms = fallbackWinDomains.getOrPut(strat) { ConcurrentHashMap.newKeySet() }
                            doms.add(key)
                            if (doms.size >= 2) {
                                lastFallbackWinner = strat
                            }
                        }
                    }
                    if (dbg && prev != strat) {
                        RuntimeStats.debug("[DEV-TCP#$cid] WIN $sni ($activeDstHost $curVer) strat=$strat rx0=${hexPreview(respBuf, r, 7)} (${r}B)")
                    }
                    if (ps != null) {
                        ps.firstRxAtMs = System.currentTimeMillis()
                        ps.firstRxHex = hexPreview(respBuf, r, 7)
                        ps.rxBytes += r
                    }
                    cliOut.write(respBuf, 0, r)
                    cliOut.flush()
                    return Triple(activeSock, strat, r.toLong())
                }
                val failReason = when {
                    r <= 0 -> "EOF($r)"
                    (respBuf[0].toInt() and 0xFF) == 0x15 -> "TLS-ALERT(${hexPreview(respBuf, r, 7)})"
                    else -> "NON-TLS(${hexPreview(respBuf, r, 7)})"
                }
                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] FAIL $sni ($activeDstHost $curVer) strat=$strat reason=$failReason -> next")
                untrackSocket(activeSock)
            } catch (e: Exception) {
                if (dbg && running) RuntimeStats.debug("[DEV-TCP#$cid] FAIL $sni ($activeDstHost $curVer) strat=$strat reason=${errStr(e)} -> next")
                untrackSocket(activeSock)
            }
        }
        untrackSocket(currentUp)
        // If every DPI strategy failed over IPv6 (e.g. carrier IPv6 DPI drop), transparently retry over IPv4 once!
        if (activeIsIpv6 && running) {
            markDeadIpv6(activeDstHost)
            val v4 = resolveLocalIpv4ForSni(sni)
                ?: if (DomainRouter.isGoogleAnycast(sni)) pickAlternateGoogleIpv4(sni, triedIps) else null
            if (v4 != null) {
                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] V6-ALL-STRAT-FAIL->V4 $sni ($activeDstHost -> $v4)")
                return handshakeWithAutoAdapt(
                    initialUp = null,
                    cliOut = cliOut,
                    dstHost = v4,
                    dstPort = dstPort,
                    isIpv6 = false,
                    firstBuf = firstBuf,
                    sni = sni,
                    splitOffsets = splitOffsets,
                    hasEch = hasEch,
                    cid = cid,
                    ps = ps,
                )
            }
        }
        return null
    }

    private fun writeTcpSegments(
        up: Socket,
        upOut: OutputStream,
        buf: ByteArray,
        cuts: List<Int>,
        disorderFirst: Boolean,
        useOob: Boolean,
        isIpv6: Boolean,
        cid: Int,
        delayMs: Long = 8L,
    ) {
        val pts = cuts.map { it.coerceIn(1, buf.size - 1) }.distinct().sorted()
        val segs = ArrayList<Pair<Int, Int>>(pts.size + 1)
        var prev = 0
        for (c in pts) {
            if (c > prev) {
                segs.add(prev to (c - prev))
                prev = c
            }
        }
        if (prev < buf.size) segs.add(prev to (buf.size - prev))

        for ((i, seg) in segs.withIndex()) {
            if (i == 0 && disorderFirst) {
                setSocketTtl(up, isIpv6, 1, cid)
            }
            upOut.write(buf, seg.first, seg.second)
            upOut.flush()
            if (i == 0 && disorderFirst) {
                Thread.sleep(30)
                setSocketTtl(up, isIpv6, 64, cid)
                if (useOob) {
                    try {
                        up.sendUrgentData(0x61)
                    } catch (e: Exception) {
                        if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] WARN sendUrgentData: ${errStr(e)}")
                    }
                    Thread.sleep(5)
                }
            } else if (i < segs.size - 1) {
                if (i == 0 && useOob) {
                    try {
                        up.sendUrgentData(0x61)
                    } catch (e: Exception) {
                        if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] WARN sendUrgentData: ${errStr(e)}")
                    }
                }
                Thread.sleep(delayMs)
            }
        }
    }

    private fun sendWithStrategy(
        up: Socket,
        upOut: OutputStream,
        firstBuf: ByteArray,
        splitOffsets: List<Int>,
        isIpv6: Boolean,
        strat: BypassStrategy,
        cid: Int,
    ) {
        when (strat) {
            BypassStrategy.SPLIT_0300_0304 -> {
                val combined = TlsSniParser.buildSingleWriteTlsRecords(firstBuf, splitOffsets, ver1 = 0x0300, ver2 = 0x0304)
                if (combined != null) {
                    upOut.write(combined)
                    upOut.flush()
                } else {
                    sendTlsRecordSplit(up, upOut, firstBuf, splitOffsets, useOob = false, disorderFirst = false, isIpv6 = isIpv6, cid = cid)
                }
            }
            BypassStrategy.SPLIT_0300_0300 -> {
                val combined = TlsSniParser.buildSingleWriteTlsRecords(firstBuf, splitOffsets, ver1 = 0x0300, ver2 = 0x0300)
                if (combined != null) {
                    upOut.write(combined)
                    upOut.flush()
                } else {
                    sendTlsRecordSplit(up, upOut, firstBuf, splitOffsets, useOob = false, disorderFirst = false, isIpv6 = isIpv6, cid = cid)
                }
            }
            BypassStrategy.TLSREC_OOB -> sendTlsRecordSplit(up, upOut, firstBuf, splitOffsets, useOob = true, disorderFirst = false, isIpv6 = isIpv6, cid = cid)
            BypassStrategy.TLSREC_NO_OOB -> sendTlsRecordSplit(up, upOut, firstBuf, splitOffsets, useOob = false, disorderFirst = false, isIpv6 = isIpv6, cid = cid)
            BypassStrategy.TLSREC_DISOOB -> sendTlsRecordSplit(up, upOut, firstBuf, splitOffsets, useOob = true, disorderFirst = true, isIpv6 = isIpv6, cid = cid)
            BypassStrategy.TCPSPLIT_HDR2 -> {
                // Split inside 5-byte TLS record header (2B) + all subdomain/SLD cuts
                val cuts = ArrayList<Int>(splitOffsets.size + 1)
                cuts.add(2)
                cuts.addAll(splitOffsets)
                writeTcpSegments(up, upOut, firstBuf, cuts, disorderFirst = false, useOob = false, isIpv6 = isIpv6, cid = cid, delayMs = 12L)
            }
            BypassStrategy.DISORDER_MID -> {
                writeTcpSegments(up, upOut, firstBuf, splitOffsets, disorderFirst = true, useOob = false, isIpv6 = isIpv6, cid = cid, delayMs = 8L)
            }
            BypassStrategy.DISOOB_MID -> {
                writeTcpSegments(up, upOut, firstBuf, splitOffsets, disorderFirst = true, useOob = true, isIpv6 = isIpv6, cid = cid, delayMs = 8L)
            }
        }
    }

    private fun sendTlsRecordSplit(
        up: Socket,
        upOut: OutputStream,
        firstBuf: ByteArray,
        splitOffsets: List<Int>,
        useOob: Boolean,
        disorderFirst: Boolean = false,
        isIpv6: Boolean = false,
        cid: Int = 0,
    ) {
        val recs = TlsSniParser.splitTlsRecordMulti(firstBuf, splitOffsets)
        if (recs != null && recs.size >= 2) {
            for ((i, rec) in recs.withIndex()) {
                if (i == 0 && disorderFirst) {
                    setSocketTtl(up, isIpv6, 1, cid)
                }
                upOut.write(rec)
                upOut.flush()
                if (i == 0 && disorderFirst) {
                    Thread.sleep(30)
                    setSocketTtl(up, isIpv6, 64, cid)
                    if (useOob) {
                        try {
                            up.sendUrgentData(0x61)
                        } catch (e: Exception) {
                            if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] WARN sendUrgentData: ${errStr(e)}")
                        }
                    }
                    Thread.sleep(5)
                } else if (i < recs.size - 1) {
                    if (i == 0 && useOob) {
                        try {
                            up.sendUrgentData(0x61)
                        } catch (e: Exception) {
                            if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] WARN sendUrgentData: ${errStr(e)}")
                        }
                    }
                    Thread.sleep(5)
                }
            }
        } else {
            writeTcpSegments(up, upOut, firstBuf, splitOffsets, disorderFirst = disorderFirst, useOob = useOob, isIpv6 = isIpv6, cid = cid, delayMs = 5L)
        }
    }

    /**
     * Read initial client bytes for SNI inspection.
     * Returns null on clean EOF, empty ByteArray on SocketTimeoutException (do not drop idle socket!),
     * or full TLS ClientHello record when genuine TLS 1.x ClientHello header is detected.
     */
    private fun readInitialClientChunk(inp: InputStream): ByteArray? {
        val buf = ByteArray(16384)
        var got = try {
            inp.read(buf)
        } catch (_: SocketTimeoutException) {
            return ByteArray(0)
        } catch (_: Exception) {
            return null
        }
        if (got <= 0) return null
        // Handle fragmented 1..4 byte initial TCP writes before TLS record header completes
        if (got < 5 && (buf[0].toInt() and 0xFF) == 0x16) {
            while (got < 5) {
                val r = try { inp.read(buf, got, 5 - got) } catch (_: Exception) { -1 }
                if (r <= 0) break
                got += r
            }
        }
        // BoringSSL / Conscrypt / curl often writes the 5-byte TLS record header in a separate TCP write
        // before the ClientHello body (e.g. 5 bytes then 512 bytes)! Detect both got == 5 and got >= 6.
        val headerOnlyAtStart = (got == 5)
        val isTlsRecordHeader = got >= 5 &&
            (buf[0].toInt() and 0xFF) == 0x16 &&
            (buf[1].toInt() and 0xFF) == 0x03 &&
            (buf[2].toInt() and 0xFF) in 0x00..0x04 &&
            (headerOnlyAtStart || (buf[5].toInt() and 0xFF) == 0x01)
        if (isTlsRecordHeader) {
            val recLen = ((buf[3].toInt() and 0xFF) shl 8) or (buf[4].toInt() and 0xFF)
            val need = 5 + recLen
            if (need in 48..16384 && got < need) {
                val out = ByteArrayOutputStream(need)
                out.write(buf, 0, got)
                while (got < need) {
                    val r = try { inp.read(buf, 0, minOf(buf.size, need - got)) } catch (_: Exception) { -1 }
                    if (r <= 0) break
                    out.write(buf, 0, r)
                    got += r
                    // After reading byte 5, verify it really is Handshake ClientHello (0x01)
                    if (got >= 6 && headerOnlyAtStart) {
                        val soFar = out.toByteArray()
                        if ((soFar[5].toInt() and 0xFF) != 0x01) return soFar
                    }
                }
                return out.toByteArray()
            }
        }
        return buf.copyOf(got)
    }

    private fun parseHttpHost(data: ByteArray): String? {
        val txt = String(data, 0, minOf(data.size, 1024), Charsets.US_ASCII)
        for (line in txt.lineSequence()) {
            if (line.startsWith("Host:", ignoreCase = true)) {
                return line.substring(5).trim().substringBefore(":").lowercase()
            }
        }
        return null
    }

    private fun pipeBidirectional(
        a: Socket,
        b: Socket,
        counter: ((Int) -> Unit)?,
        stats: PipeStats? = null,
        captureRxHex: Boolean = false,
        stallSni: String? = null,
        stallStrat: BypassStrategy? = null,
        initialServerRx: Long = 0L,
        isIpv6: Boolean = false,
        cid: Int = 0,
    ) {
        try {
            a.sendBufferSize = 512 * 1024
            a.receiveBufferSize = 512 * 1024
            b.sendBufferSize = 512 * 1024
            b.receiveBufferSize = 512 * 1024
        } catch (_: Exception) {}
        val t = Thread {
            val reason = pipeOneWay(
                b, a, counter,
                isUpstreamToClient = true,
                stats = stats,
                captureRxHex = captureRxHex,
                stallSni = stallSni,
                stallStrat = stallStrat,
                initialServerRx = initialServerRx,
                isIpv6 = isIpv6,
                cid = cid,
            )
            if (stats != null) stats.u2cEnd = reason
        }
        t.isDaemon = true
        t.start()
        val c2uReason = pipeOneWay(a, b, counter, isUpstreamToClient = false, stats = stats, captureRxHex = false)
        if (stats != null) stats.c2uEnd = c2uReason
        try { t.join() } catch (_: Exception) {}
    }

    private fun handleStallBreak(sni: String, failedStrat: BypassStrategy?, clientSock: Socket, upstreamSock: Socket, rxAtStall: Long, cid: Int) {
        val family = strategyKey(sni)
        val key = strategyCacheKey(sni, family, config.mode == BrasletConfig.MODE_LOCAL)
        val noOob = DomainRouter.isNoOobTlsSplit(sni)
        val isGgcMedia = (family == "*.googlevideo.com")
        val order = buildStrategyCandidates(
            noOob = noOob,
            cachedStrategy = null,
            globalWinner = null,
            tlsRecOobWinCount = tlsRecOobWins.get(),
            isGgcMedia = isGgcMedia,
        )
        val curIdx = if (failedStrat != null) order.indexOf(failedStrat) else -1
        val nextStrat = order[(curIdx + 1) % order.size]
        strategyCache[key] = nextStrat
        EvoStrategyFinder.familyForHost(sni)?.let { evoRecipeBypassedFamilies.add(it) }
        if (config.mode == BrasletConfig.MODE_ONLINE) {
            if (stallEscalatedDomains.size > 512) stallEscalatedDomains.clear()
            stallEscalatedDomains[sni.lowercase().trimEnd('.')] = System.currentTimeMillis() + 600_000L
        }
        RuntimeStats.log("[STALL-BREAK] $sni завис на ${rxAtStall}Б -> RST + переключение на $nextStrat")
        if (isDebug()) RuntimeStats.debug("[DEV-TCP#$cid] STALL-BREAK $sni rx=$rxAtStall -> $nextStrat")
        try { clientSock.setSoLinger(true, 0) } catch (_: Exception) {}
        try { clientSock.close() } catch (_: Exception) {}
        try { upstreamSock.close() } catch (_: Exception) {}
    }

    private fun pipeOneWay(
        src: Socket,
        dst: Socket,
        counter: ((Int) -> Unit)?,
        isUpstreamToClient: Boolean = false,
        stats: PipeStats? = null,
        captureRxHex: Boolean = false,
        stallSni: String? = null,
        stallStrat: BypassStrategy? = null,
        initialServerRx: Long = 0L,
        isIpv6: Boolean = false,
        cid: Int = 0,
    ): String {
        val buf = ByteArray(131072)
        var reason = "EOF"
        var totalServerRx = initialServerRx
        val monitorStall = isUpstreamToClient && stallSni != null && stallStrat != null && totalServerRx in 1L..STALL_BREAK_MAX_BYTES
        val startMs = System.currentTimeMillis()
        var timeoutCleared = false
        try {
            if (monitorStall) {
                try { src.soTimeout = STALL_BREAK_TIMEOUT_MS } catch (_: Exception) {}
            }
            val inp = src.getInputStream()
            val out = dst.getOutputStream()
            while (true) {
                if (monitorStall && !timeoutCleared && (totalServerRx > STALL_BREAK_MAX_BYTES || System.currentTimeMillis() - startMs > STALL_BREAK_WINDOW_MS)) {
                    timeoutCleared = true
                    try { src.soTimeout = 0 } catch (_: Exception) {}
                }
                val n = try {
                    inp.read(buf)
                } catch (ste: SocketTimeoutException) {
                    if (monitorStall && !timeoutCleared) {
                        if (totalServerRx in STALL_BREAK_MIN_BYTES..STALL_BREAK_MAX_BYTES && totalServerRx > initialServerRx && running) {
                            handleStallBreak(stallSni!!, stallStrat, dst, src, totalServerRx, cid)
                            return "STALL-BREAK(${totalServerRx}B)"
                        }
                        // Normal idle keep-alive or short HTTP/2 response (< 14 KB): stop watching and keep socket alive
                        timeoutCleared = true
                        try { src.soTimeout = 0 } catch (_: Exception) {}
                        continue
                    }
                    throw ste
                }
                if (n <= 0) break
                if (isUpstreamToClient) {
                    totalServerRx += n
                    RuntimeStats.totalRxBytes.addAndGet(n.toLong())
                } else {
                    RuntimeStats.totalTxBytes.addAndGet(n.toLong())
                }
                if (stats != null) {
                    if (isUpstreamToClient) {
                        if (stats.firstRxAtMs == 0L) {
                            stats.firstRxAtMs = System.currentTimeMillis()
                            if (captureRxHex) stats.firstRxHex = hexPreview(buf, n, 7)
                        }
                        stats.rxBytes += n
                        stats.videoStartMs?.let { started ->
                            if (stats.rxBytes >= 65536L) {
                                stats.videoStartMs = null
                                RuntimeStats.debug("[DEV-VIDEO#$cid] bridge64KiB=${System.currentTimeMillis() - started}ms")
                            }
                        }
                    } else {
                        stats.txBytes += n
                    }
                }
                out.write(buf, 0, n)
                out.flush()
                counter?.invoke(n)
            }
        } catch (e: Exception) {
            reason = "ERR:${errStr(e)}"
        } finally {
            try { dst.shutdownOutput() } catch (_: Exception) {}
        }
        return reason
    }

    // --- SOCKS5 UDP ASSOCIATE (DNS + Discord Voice + Full QUIC-Braslet + Stork!) ---

    private class DirectUdpSession(
        val dstIp: String,
        val dstPort: Int,
        val sock: DatagramSocket,
        @Volatile var lastActivity: Long = System.currentTimeMillis()
    )

    private class QuicBrasletFlow(
        val fid: String,
        val sni: String,
        val origDstIp: String,
        val targetIp: String,
        val relay: HelperRelayClient?,
        val dnsSession: DnsIgnitionClient.FlowSession? = null,
        val clientScid: ByteArray,
        val postHeaderMode: Boolean,
        @Volatile var pingPongEnabled: Boolean,
        @Volatile var stage: String, // IGNITION | DIRECT | RELAY_ONLY
        @Volatile var directSock: DatagramSocket? = null,
        val createdAt: Long = System.currentTimeMillis(),
        @Volatile var lastActivity: Long = System.currentTimeMillis(),
        @Volatile var lastClientLongAt: Long = System.currentTimeMillis(),
        @Volatile var serverShortSeen: Int = 0,
        @Volatile var serverShortBytesPhase: Int = 0,
        @Volatile var clientShortSeen: Int = 0,
        @Volatile var switchedAt: Long = 0L,
        @Volatile var directRxAtSwitch: Long = 0L,
        @Volatile var directTxSinceRxAt: Long = 0L,
        @Volatile var directTxSinceRxCount: Int = 0,
        @Volatile var directRxTotal: Long = 0L,
        @Volatile var relayRxBytes: Long = 0L,
        @Volatile var relayBytesTotal: Long = 0L,
        @Volatile var directValidated: Boolean = false,
        @Volatile var pingPongCount: Int = 0,
        @Volatile var relayClosed: Boolean = false,
    ) {
        val dnsExec: java.util.concurrent.ExecutorService? =
            if (dnsSession != null) Executors.newSingleThreadExecutor() else null
    }

    private fun handleUdpAssociate(ctrlSock: Socket, ctrlIn: InputStream, ctrlOut: OutputStream) {
        val udpRelay = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        if (!trackDatagram(udpRelay)) {
            untrackSocket(ctrlSock)
            return
        }
        udpRelay.soTimeout = 500
        val uPort = udpRelay.localPort
        // Reply BND.ADDR = 127.0.0.1, BND.PORT = uPort
        ctrlOut.write(
            byteArrayOf(
                0x05, 0x00, 0x00, 0x01,
                127, 0, 0, 1,
                ((uPort ushr 8) and 0xFF).toByte(), (uPort and 0xFF).toByte()
            )
        )
        ctrlOut.flush()
        ctrlSock.soTimeout = 0

        val assocId = nextUdpAssocId.getAndIncrement()
        val assocAlive = AtomicBoolean(true)
        activeVoiceAssocs[assocId] = assocAlive
        val directMap = ConcurrentHashMap<String, DirectUdpSession>()
        val quicFlows = ConcurrentHashMap<String, QuicBrasletFlow>()
        val quicPending = ConcurrentHashMap<String, Triple<MutableList<ByteArray>, QuicInitialParser.StreamReassembler, Long>>()
        val localDropKeys = ConcurrentHashMap<String, Long>()
        var tunPeer: InetSocketAddress? = null

        fun sendBackToTun(srcIp: String, srcPort: Int, payload: ByteArray, len: Int = payload.size) {
            val peer = tunPeer ?: return
            val ipBytes = try { InetAddress.getByName(srcIp).address } catch (_: Exception) { return }
            val atypByte: Byte = when (ipBytes.size) {
                4 -> 0x01
                16 -> 0x04
                else -> return
            }
            val hdrLen = 4 + ipBytes.size + 2
            val pkt = ByteArray(hdrLen + len)
            pkt[0] = 0; pkt[1] = 0; pkt[2] = 0; pkt[3] = atypByte
            System.arraycopy(ipBytes, 0, pkt, 4, ipBytes.size)
            pkt[4 + ipBytes.size] = ((srcPort ushr 8) and 0xFF).toByte()
            pkt[5 + ipBytes.size] = (srcPort and 0xFF).toByte()
            System.arraycopy(payload, 0, pkt, hdrLen, len)
            try {
                udpRelay.send(DatagramPacket(pkt, pkt.size, peer))
            } catch (_: Exception) {
            }
        }

        fun getOrOpenDirect(dstIp: String, dstPort: Int): DirectUdpSession {
            val key = "$dstIp:$dstPort"
            directMap[key]?.let {
                it.lastActivity = System.currentTimeMillis()
                return it
            }
            val ds = DatagramSocket()
            if (!trackDatagram(ds)) {
                return DirectUdpSession(dstIp, dstPort, ds)
            }
            protectDatagram(ds)
            ds.soTimeout = 1000
            val sess = DirectUdpSession(dstIp, dstPort, ds)
            val prev = directMap.putIfAbsent(key, sess)
            if (prev != null) {
                untrackDatagram(ds)
                return prev
            }
            pool.execute {
                val rb = ByteArray(65535)
                val rp = DatagramPacket(rb, rb.size)
                try {
                    while (running && assocAlive.get() && !ds.isClosed) {
                        try {
                            ds.receive(rp)
                            val rxNow = System.currentTimeMillis()
                            sess.lastActivity = rxNow
                            if (rp.length == 8 && DiscordVoiceHelper.isDiscordVoicePort(dstPort)) {
                                voiceSocketGuard.onInboundPong(dstIp, dstPort, assocId, rb, rp.length, rxNow)
                            }
                            sendBackToTun(dstIp, dstPort, rb, rp.length)
                        } catch (_: SocketTimeoutException) {
                            if (System.currentTimeMillis() - sess.lastActivity > 45_000L) break
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    directMap.remove(key)
                    untrackDatagram(ds)
                }
            }
            return sess
        }

        fun closeIgnitionChannel(fl: QuicBrasletFlow) {
            if (fl.relayClosed) return
            fl.relayClosed = true
            fl.relay?.closeFlow(fl.fid)
            val dnsSess = fl.dnsSession
            val dnsExec = fl.dnsExec
            if (dnsSess != null) {
                pool.execute {
                    try { dnsSess.close() } catch (_: Exception) {}
                    try { dnsExec?.shutdownNow() } catch (_: Exception) {}
                }
            }
        }

        fun ingestRelayDatagram(fl: QuicBrasletFlow, rx: ByteArray) {
            fl.lastActivity = System.currentTimeMillis()
            if (rx.isNotEmpty() && (rx[0].toInt() and 0x80) == 0) {
                fl.serverShortSeen++
                fl.serverShortBytesPhase += rx.size
            }
            fl.relayRxBytes += rx.size
            fl.relayBytesTotal += rx.size
            RuntimeStats.relayBytes.addAndGet(rx.size.toLong())
            RuntimeStats.totalRxBytes.addAndGet(rx.size.toLong())
            sendBackToTun(fl.origDstIp, 443, rx)
        }

        fun sendViaIgnitionChannel(fl: QuicBrasletFlow, dgram: ByteArray) {
            if (fl.relayClosed) return
            val relay = fl.relay
            if (relay != null) {
                relay.send(fl.fid, dgram)
                fl.relayBytesTotal += dgram.size
                RuntimeStats.relayBytes.addAndGet(dgram.size.toLong())
                RuntimeStats.totalTxBytes.addAndGet(dgram.size.toLong())
                return
            }
            val dnsSess = fl.dnsSession ?: return
            val dnsExec = fl.dnsExec ?: return
            fl.relayBytesTotal += dgram.size
            RuntimeStats.relayBytes.addAndGet(dgram.size.toLong())
            RuntimeStats.totalTxBytes.addAndGet(dgram.size.toLong())
            try {
                dnsExec.execute {
                    if (!running || !assocAlive.get() || fl.relayClosed || dnsSess.closed) return@execute
                    val replies = dnsSess.sendQuicDatagram(dgram)
                    for (r in replies) {
                        ingestRelayDatagram(fl, r)
                    }
                }
            } catch (_: Exception) {
            }
        }

        fun fallbackFlow(fl: QuicBrasletFlow, reason: String, fKey: String, markCluster: Boolean = false) {
            if (fl.stage == "RELAY_ONLY") return
            fl.stage = "RELAY_ONLY"
            fl.pingPongEnabled = false
            RuntimeStats.quicFallbacks.incrementAndGet()
            val ds = fl.directSock
            fl.directSock = null
            untrackDatagram(ds)
            // Cache domain (and ISP GGC cluster) as QUIC-migration incompatible and drop UDP flow
            // so client switches cleanly to TCP 443 instead of stalling.
            val effectiveCluster = markCluster || fl.postHeaderMode
            markQuicIncompatible(fl.sni, markCluster = effectiveCluster)
            if (fl.postHeaderMode) {
                val fails = ggcQuicFailCount.incrementAndGet()
                val wins = ggcQuicDirectValidated.get()
                if ((wins == 0 && fails >= 2) || (fails >= 3 && fails >= wins * 2)) {
                    markQuicIncompatible("*.googlevideo.com", ttlMs = 1_800_000L, markCluster = false)
                    if (addSeenLog("quic:ggc-disabled-net")) {
                        RuntimeStats.log("[АВТООТКАТ->TCP] Сбои видео-QUIC ($fails). Новые подключения видео через TCP до 30 минут или смены сети.")
                    }
                }
            }
            quicFlows.remove(fKey, fl)
            localDropKeys[fKey] = System.currentTimeMillis()
            closeIgnitionChannel(fl)
            RuntimeStats.log("[АВТООТКАТ->TCP] ${fl.sni}: $reason")
        }

        fun switchFlowToDirect(fl: QuicBrasletFlow, fKey: String) {
            if (fl.stage == "DIRECT" || fl.stage == "RELAY_ONLY") return
            if (fl.directSock == null) {
                val ds = DatagramSocket()
                if (!trackDatagram(ds)) return
                protectDatagram(ds)
                ds.soTimeout = 500
                fl.directSock = ds
                pool.execute {
                    val rb = ByteArray(65535)
                    val rp = DatagramPacket(rb, rb.size)
                    try {
                        while (running && assocAlive.get() && fl.directSock === ds && fl.stage != "RELAY_ONLY") {
                            try {
                                ds.receive(rp)
                                // Do NOT drop short packets on CID rotation (false-positive Stateless Reset protection)
                                fl.lastActivity = System.currentTimeMillis()
                                fl.directTxSinceRxAt = 0L
                                fl.directTxSinceRxCount = 0
                                if (!fl.directValidated) {
                                    fl.directValidated = true
                                    if (fl.postHeaderMode) ggcQuicDirectValidated.incrementAndGet()
                                }
                                fl.directRxTotal += rp.length
                                RuntimeStats.directBytes.addAndGet(rp.length.toLong())
                                RuntimeStats.totalRxBytes.addAndGet(rp.length.toLong())
                                sendBackToTun(fl.origDstIp, 443, rb, rp.length)
                                // On 64KB/15s capped public helper (no ping-pong), close relay once direct path is proven!
                                if (!fl.pingPongEnabled && !fl.relayClosed && (fl.dnsSession != null || fl.directRxTotal >= 4096L)) {
                                    closeIgnitionChannel(fl)
                                }
                            } catch (_: SocketTimeoutException) {
                                val now = System.currentTimeMillis()
                                if (fl.stage == "DIRECT" && now - fl.switchedAt >= 1000L && fl.directRxTotal == fl.directRxAtSwitch) {
                                    fallbackFlow(fl, "таймаут прямого пути 1.0с", fKey)
                                    break
                                }
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        untrackDatagram(ds)
                    }
                }
            }
            fl.stage = "DIRECT"
            fl.switchedAt = System.currentTimeMillis()
            fl.directRxAtSwitch = fl.directRxTotal
            fl.directTxSinceRxAt = 0L
            fl.directTxSinceRxCount = 0
            if (fl.dnsSession != null && !fl.relayClosed) {
                closeIgnitionChannel(fl)
            }
            if (fl.pingPongCount == 0) {
                RuntimeStats.quicDirectFlows.incrementAndGet()
                val kb = fl.relayBytesTotal / 1024.0
                RuntimeStats.log(String.format("[НАПРЯМУЮ] %s -> браслет %.1f КБ, дальше прямой IP", fl.sni, kb))
            }
        }

        // Watchdog thread for TCP control socket close + idle flow cleanup
        pool.execute {
            try {
                while (running && assocAlive.get()) {
                    if (ctrlIn.read() == -1) break
                }
            } catch (_: Exception) {
            } finally {
                assocAlive.set(false)
                untrackDatagram(udpRelay)
            }
        }

        var lastMaintAt = System.currentTimeMillis()
        fun runUdpMaintenance(now: Long) {
            lastMaintAt = now
            for ((k, p) in quicPending) {
                if (now - p.third > 5_000L) quicPending.remove(k)
            }
            if (localDropKeys.size > 512) {
                for ((k, ts) in localDropKeys) {
                    if (now - ts > 60_000L) localDropKeys.remove(k)
                }
            }
            for ((k, fl) in quicFlows) {
                val ignTimeoutMs = if (fl.dnsSession != null) 3500L else if (fl.postHeaderMode) 1100L else 1500L
                val ignHangMs = if (fl.dnsSession != null) 5000L else if (fl.postHeaderMode) 1500L else 2500L
                if (fl.stage == "IGNITION" && fl.relayRxBytes == 0L && now - fl.createdAt >= ignTimeoutMs) {
                    fallbackFlow(fl, "таймаут зажигания ${ignTimeoutMs / 1000.0}с (узел недоступен)", k, markCluster = true)
                    continue
                } else if (fl.stage == "IGNITION" && now - fl.createdAt >= ignHangMs) {
                    fallbackFlow(fl, "зависание зажигания ${ignHangMs / 1000.0}с", k, markCluster = true)
                    continue
                } else if (fl.stage == "DIRECT" && now - fl.switchedAt >= 1000L && fl.directRxTotal == fl.directRxAtSwitch) {
                    fallbackFlow(fl, "таймаут прямого пути 1.0с", k, markCluster = true)
                    continue
                } else if (fl.stage == "DIRECT" && fl.directTxSinceRxAt > 0L && fl.directTxSinceRxCount >= 3 && now - fl.directTxSinceRxAt >= 2500L) {
                    fallbackFlow(fl, "зависание прямого пути 2.5с (NAT)", k)
                    continue
                }
                if (now - fl.lastActivity > 180_000L) {
                    quicFlows.remove(k, fl)
                    closeIgnitionChannel(fl)
                    val ds = fl.directSock
                    fl.directSock = null
                    untrackDatagram(ds)
                }
            }
        }

        val recvBuf = ByteArray(65535)
        val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
        try {
            while (running && assocAlive.get()) {
                try {
                    udpRelay.receive(recvPkt)
                } catch (_: SocketTimeoutException) {
                    runUdpMaintenance(System.currentTimeMillis())
                    continue
                }
                val maintNow = System.currentTimeMillis()
                if (maintNow - lastMaintAt >= 500L) {
                    runUdpMaintenance(maintNow)
                }
                tunPeer = InetSocketAddress(recvPkt.address, recvPkt.port)
                val len = recvPkt.length
                if (len < 10 || recvBuf[2].toInt() != 0) continue // Ignore fragmented SOCKS5 UDP
                val atyp = recvBuf[3].toInt() and 0xFF
                val headerEnd: Int
                val dstIp: String
                val isUdpIpv6: Boolean
                if (atyp == 0x01 && len >= 10) {
                    dstIp = InetAddress.getByAddress(recvBuf.copyOfRange(4, 8)).hostAddress ?: continue
                    headerEnd = 10
                    isUdpIpv6 = false
                } else if (atyp == 0x04 && len >= 22) {
                    dstIp = InetAddress.getByAddress(recvBuf.copyOfRange(4, 20)).hostAddress ?: continue
                    headerEnd = 22
                    isUdpIpv6 = true
                } else {
                    continue
                }
                val dstPort = ((recvBuf[headerEnd - 2].toInt() and 0xFF) shl 8) or (recvBuf[headerEnd - 1].toInt() and 0xFF)
                val payloadLen = len - headerEnd
                if (payloadLen <= 0) continue
                val payload = recvBuf.copyOfRange(headerEnd, len)

                // 1) DNS (UDP 53):
                //    - Online mode (private full server): suppress AAAA for managed domains so IPv4 QUIC-Braslet & TCP_BRIDGE run
                //    - Online mode (public QUIC-only): suppress AAAA ONLY for QUIC-Braslet domains so YouTube/RuTracker/X hit QUIC-Braslet IPv4 while Instagram/Telegram keep IPv6!
                //    - Local mode: keep AAAA, suppress HTTPS/SVCB (h3) so browsers use TCP 443 bypass
                if (dstPort == 53) {
                    val q = DnsParser.parseQuestion(payload)
                    if (q != null && q.qclass == 1) {
                        val dnsProtected = isLocalInfraOrDirect(q.qname) ||
                            DomainRouter.isStunOrTurnHost(q.qname) ||
                            DomainRouter.isDnsIgnitionDomain(q.qname) ||
                            q.qtype == DnsParser.QTYPE_TXT
                        val protectedBypass = !dnsProtected && shouldProtectDns(q.qname)
                        val poisonedNow = isUdpDnsPoisoned()
                        val geoStickyActive = !dnsProtected &&
                            DomainRouter.isGeoStickyExempt(q.qname, config.cfGeoStickyEnabled) &&
                            !isQuicIncompatible(q.qname)
                        val suppressAaaa = q.qtype == 28 && !dnsProtected && (
                            (poisonedNow && protectedBypass) ||
                            (config.mode == BrasletConfig.MODE_LOCAL && DomainRouter.isLocalTcpBypass(q.qname)) ||
                                (config.mode == BrasletConfig.MODE_ONLINE && (
                                    if (isPublicHelper || tcpBridgeDisabled) {
                                        DomainRouter.isLocalTcpBypass(q.qname) ||
                                            DomainRouter.isBrasletDomain(q.qname) ||
                                            DomainRouter.isCfGeoStickyH3Host(q.qname, config.cfGeoStickyEnabled)
                                    } else if (routeAllApps) {
                                        true
                                    } else {
                                        DomainRouter.isManagedDomain(q.qname, activeTcpDomains) ||
                                            DomainRouter.isLocalTcpBypass(q.qname) ||
                                            DomainRouter.isCfGeoStickyH3Host(q.qname, config.cfGeoStickyEnabled)
                                    }
                                ))
                        )
                        val suppressHttps = q.qtype == 65 && !dnsProtected && !geoStickyActive && (
                            (config.mode == BrasletConfig.MODE_LOCAL && DomainRouter.isLocalTcpBypass(q.qname)) ||
                                (config.mode == BrasletConfig.MODE_ONLINE && (
                                    DomainRouter.domainMatches(q.qname, activePublicAiDomains) ||
                                        DomainRouter.isForceRelayOnly(q.qname, config.cfGeoStickyEnabled) ||
                                        DomainRouter.isNoOobTlsSplit(q.qname) ||
                                        isQuicIncompatible(q.qname) ||
                                        (relayMsk == null && DomainRouter.isGoogleAnycast(q.qname))
                                ))
                        )
                        if (suppressAaaa || suppressHttps) {
                            if (isDebug()) {
                                RuntimeStats.debug("[DEV-DNS] SUPPRESS ${q.qname} t=${q.qtype} (dst=$dstIp)")
                            }
                            val empty = DnsParser.buildEmptyNoError(payload, q.qEnd, q.hasEdns)
                            sendBackToTun(dstIp, 53, empty)
                            continue
                        }
                        if (q.qtype == DnsParser.QTYPE_A && protectedBypass) {
                            val cachedIps = getCachedSecureDns(q.qname)
                            if (cachedIps != null) {
                                val synth = DnsParser.buildAResponse(payload, q.qEnd, cachedIps, ttl = 120, hasEdns = q.hasEdns)
                                if (synth != null) {
                                    sendBackToTun(dstIp, 53, synth)
                                    continue
                                }
                            }
                            if (dnsSemaphore.tryAcquire()) {
                                pool.execute {
                                    try {
                                        if (!running || !assocAlive.get()) return@execute
                                        val wasPoisoned = isUdpDnsPoisoned()
                                        fun plainProbe(): Pair<ByteArray, Int>? {
                                            var probeDs: DatagramSocket? = null
                                            try {
                                                probeDs = DatagramSocket()
                                                if (!trackDatagram(probeDs)) return null
                                                protectDatagram(probeDs)
                                                probeDs.soTimeout = PLAIN_UDP_DNS_TIMEOUT_MS
                                                probeDs.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), 53))
                                                val rb = ByteArray(2048)
                                                val rp = DatagramPacket(rb, rb.size)
                                                probeDs.receive(rp)
                                                if (rp.length >= 12) return rb to rp.length
                                            } catch (_: Exception) {
                                            } finally {
                                                untrackDatagram(probeDs)
                                            }
                                            return null
                                        }
                                        var raw: Pair<ByteArray, Int>? = null
                                        if (!wasPoisoned) {
                                            raw = plainProbe()
                                            val r0 = raw
                                            if (r0 != null && isCleanDnsAResponse(r0.first, r0.second)) {
                                                recordPlainDnsSuccess()
                                                if (assocAlive.get()) sendBackToTun(dstIp, 53, r0.first, r0.second)
                                                return@execute
                                            }
                                        }
                                        // Plain UDP:53 timed out, errored, or returned NXDOMAIN/SERVFAIL/empty/spoofed stub
                                        // (or ISP was already flagged as poisoning UDP:53) -> resolve via encrypted DoT/DoH/TCP53!
                                        val ans = resolveIpv4EncryptedResult(q.qname, allowRelayFallback = true)
                                        if (!assocAlive.get()) return@execute
                                        if (ans is SecureDnsResult.Addresses && ans.ips.isNotEmpty()) {
                                            if (!wasPoisoned) {
                                                val explicitStub = raw != null && isSpoofedDnsAResponse(raw.first, raw.second)
                                                if (explicitStub || recordPlainDnsFailure()) {
                                                    markUdpDnsPoisoned(q.qname)
                                                }
                                            }
                                            val synth = DnsParser.buildAResponse(payload, q.qEnd, ans.ips, ttl = 120, hasEdns = q.hasEdns)
                                            if (synth != null) {
                                                sendBackToTun(dstIp, 53, synth)
                                                return@execute
                                            }
                                        }
                                        val r1 = raw
                                        if (r1 != null) {
                                            // Domain really does not exist (or encrypted DNS unavailable): return the ISP answer as is
                                            sendBackToTun(dstIp, 53, r1.first, r1.second)
                                        } else if (ans is SecureDnsResult.NxDomain) {
                                            sendBackToTun(dstIp, 53, DnsParser.buildNxDomain(payload, q.qEnd, q.hasEdns))
                                        } else if (ans is SecureDnsResult.NoData) {
                                            sendBackToTun(dstIp, 53, DnsParser.buildEmptyNoError(payload, q.qEnd, q.hasEdns))
                                        } else if (wasPoisoned) {
                                            // Every encrypted endpoint failed: last resort plain answer so apps do not hang
                                            val r2 = plainProbe()
                                            if (r2 != null) sendBackToTun(dstIp, 53, r2.first, r2.second)
                                        }
                                    } finally {
                                        dnsSemaphore.release()
                                    }
                                }
                                continue
                            }
                        }
                        if (isDebug()) {
                            RuntimeStats.debug("[DEV-DNS] FWD ${q.qname} t=${q.qtype} -> $dstIp")
                        }
                    }
                    try {
                        val sess = getOrOpenDirect(dstIp, 53)
                        sess.sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), 53))
                    } catch (e: Exception) {
                        if (isDebug()) RuntimeStats.debug("[DEV-DNS] ERR send $dstIp:53: ${errStr(e)}")
                    }
                    continue
                }

                // 2) Native STUN & Discord Voice UDP desync + VoiceSocketGuard (0 bytes on server)
                if (DiscordVoiceHelper.isVoiceOrStunPort(dstPort)) {
                    val nowMs = System.currentTimeMillis()
                    if (DiscordVoiceHelper.isDiscordVoicePort(dstPort)) {
                        if (DiscordVoiceHelper.isDiscordUdpPing(payload)) {
                            voiceSocketGuard.onOutboundPing(assocId, dstIp, dstPort, payload, payload.size, nowMs)
                        } else if (DiscordVoiceHelper.isIpDiscoveryPacket(payload)) {
                            val echoAct = voiceSocketGuard.onOutboundEcho(
                                assocId, dstIp, dstPort, payload, payload.size, nowMs
                            ) { activeId -> activeVoiceAssocs[activeId]?.get() == true }
                            if (echoAct is VoiceEchoAction.DropRedundantRotate) {
                                if (echoAct.logOnce) {
                                    RuntimeStats.log("[ГОЛОС/ЗАЩИТА] Удерживаю живой сокет ($dstIp:$dstPort) - лишняя ротация пропущена")
                                }
                                continue
                            }
                        }
                    }
                    val sess = getOrOpenDirect(dstIp, dstPort)
                    val addr = InetAddress.getByName(dstIp)
                    val injectLog = stunVoiceTracker.shouldInject(assocId, dstIp, dstPort, payload, payload.size, nowMs)
                    if (injectLog != null) {
                        val decoy = DiscordVoiceHelper.buildDecoyPacket()
                        repeat(DiscordVoiceHelper.DECOY_REPEATS) {
                            sess.sock.send(DatagramPacket(decoy, decoy.size, addr, dstPort))
                        }
                        RuntimeStats.voiceBypassed.incrementAndGet()
                        if (injectLog && addSeenLog("voice:$dstIp:$dstPort")) {
                            RuntimeStats.log("[STUN/ГОЛОС] Обход голоса/звонка ($dstIp:$dstPort) -> локально")
                        }
                    }
                    sess.sock.send(DatagramPacket(payload, payload.size, addr, dstPort))
                    continue
                }

                // 3) UDP 443 (QUIC / HTTP/3)
                if (dstPort == 443) {
                    val fKey = "$dstIp:443"
                    val udpVer = if (isUdpIpv6) "v6" else "v4"
                    // Detect Meta mvfst custom QUIC (version 0xFACEB0xx) or legacy QUIC drafts (0xFF0000xx) -> drop so Instagram switches to TCP 443!
                    val isMetaOrDraftQuic = payload.size >= 5 && (payload[0].toInt() and 0x80) != 0 && (
                        ((payload[1].toInt() and 0xFF) == 0xFA && (payload[2].toInt() and 0xFF) == 0xCE && (payload[3].toInt() and 0xFF) == 0xB0) ||
                            ((payload[1].toInt() and 0xFF) == 0xFF && (payload[2].toInt() and 0xFF) == 0x00 && (payload[3].toInt() and 0xFF) == 0x00)
                    )
                    if (isMetaOrDraftQuic) {
                        val firstDrop = localDropKeys.put(fKey, System.currentTimeMillis()) == null
                        RuntimeStats.localQuicDrops.incrementAndGet()
                        if (isDebug() && firstDrop) {
                            RuntimeStats.debug("[DEV-QUIC] DROP(meta/draft) $dstIp:443 ($udpVer) hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                        }
                        continue
                    }

                    if (config.mode == BrasletConfig.MODE_LOCAL || isUdpIpv6) {
                        val dropTs = localDropKeys[fKey]
                        if (dropTs != null) {
                            if (System.currentTimeMillis() - dropTs < 60_000L) {
                                RuntimeStats.localQuicDrops.incrementAndGet()
                                continue
                            } else {
                                localDropKeys.remove(fKey)
                            }
                        }
                        if ((payload[0].toInt() and 0x80) != 0) {
                            val chunks = QuicInitialParser.extractCryptoFrames(payload)
                            if (chunks.isNotEmpty()) {
                                // Reassemble multi-packet post-quantum (MLKEM768) Chrome QUIC Initials before checking SNI
                                if (quicPending.size > 128) quicPending.clear()
                                val pend = quicPending.getOrPut(fKey) {
                                    Triple(ArrayList<ByteArray>(), QuicInitialParser.StreamReassembler(), System.currentTimeMillis())
                                }
                                pend.first.add(payload)
                                for ((off, c) in chunks) pend.second.add(off, c)
                                val sni = pend.second.extractSni()
                                if (sni == null) {
                                    if (pend.first.size <= 4) continue
                                    quicPending.remove(fKey)
                                    if (isDebug()) {
                                        RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(no-sni-after-4) $dstIp:443 ($udpVer) hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                                    }
                                    val sess = getOrOpenDirect(dstIp, 443)
                                    val addr = InetAddress.getByName(dstIp)
                                    for (bp in pend.first) sess.sock.send(DatagramPacket(bp, bp.size, addr, 443))
                                    continue
                                }
                                quicPending.remove(fKey)
                                if (DomainRouter.isLocalTcpBypass(sni)) {
                                    localDropKeys[fKey] = System.currentTimeMillis()
                                    RuntimeStats.localQuicDrops.incrementAndGet()
                                    if (isDebug()) {
                                        RuntimeStats.debug("[DEV-QUIC] DROP(local) sni=$sni $dstIp:443 ($udpVer)")
                                    }
                                    continue
                                }
                                // Russian / excluded site -> keep native fast QUIC (both IPv4 & IPv6)
                                if (isDebug()) {
                                    RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(ru-excl) sni=$sni $dstIp:443 ($udpVer)")
                                }
                                val sess = getOrOpenDirect(dstIp, 443)
                                val addr = InetAddress.getByName(dstIp)
                                for (bp in pend.first) sess.sock.send(DatagramPacket(bp, bp.size, addr, 443))
                                continue
                            } else if (isDebug() && addSeenDebugUdp("q-nocrypto:$fKey")) {
                                RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(long-no-crypto) $dstIp:443 ($udpVer) hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                            }
                        } else if (isDebug() && addSeenDebugUdp("q-short:$fKey")) {
                            RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(short-hdr) $dstIp:443 ($udpVer) hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                        }
                        try {
                            val sess = getOrOpenDirect(dstIp, 443)
                            sess.sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), 443))
                        } catch (e: Exception) {
                            if (isDebug()) RuntimeStats.debug("[DEV-QUIC] ERR send $dstIp:443 ($udpVer): ${errStr(e)}")
                        }
                        continue
                    }

                    // ONLINE MODE (IPv4): QUIC-Braslet!
                    val isLong = (payload[0].toInt() and 0x80) != 0
                    var fl = quicFlows[fKey]
                    if (fl == null) {
                        val dropTs = localDropKeys[fKey]
                        if (dropTs != null) {
                            if (System.currentTimeMillis() - dropTs < 60_000L) {
                                RuntimeStats.localQuicDrops.incrementAndGet()
                                continue
                            } else {
                                localDropKeys.remove(fKey)
                            }
                        }
                        if (!isLong) {
                            if (isDebug() && addSeenDebugUdp("oq-short:$fKey")) {
                                RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(online-short) $dstIp:443 hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                            }
                            val sess = getOrOpenDirect(dstIp, 443)
                            sess.sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), 443))
                            continue
                        }
                        val chunks = QuicInitialParser.extractCryptoFrames(payload)
                        if (chunks.isEmpty()) {
                            if (isDebug() && addSeenDebugUdp("oq-nocrypto:$fKey")) {
                                RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(online-no-crypto) $dstIp:443 hdr=${hexPreview(payload, payload.size, 5)} len=${payload.size}")
                            }
                            val sess = getOrOpenDirect(dstIp, 443)
                            sess.sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), 443))
                            continue
                        }
                        if (quicPending.size > 128) quicPending.clear()
                        val pend = quicPending.getOrPut(fKey) {
                            Triple(ArrayList<ByteArray>(), QuicInitialParser.StreamReassembler(), System.currentTimeMillis())
                        }
                        pend.first.add(payload)
                        for ((off, c) in chunks) pend.second.add(off, c)
                        val sni = pend.second.extractSni()
                        if (sni == null) {
                            if (pend.first.size > 10) quicPending.remove(fKey)
                            continue
                        }
                        quicPending.remove(fKey)

                        if (isLocalInfraOrDirect(sni) || sni in DomainRouter.GOOGLE_SEARCH_SKIP) {
                            if (isDebug()) {
                                RuntimeStats.debug("[DEV-QUIC] PASS-DIRECT(online-excl) sni=$sni $dstIp:443")
                            }
                            val sess = getOrOpenDirect(dstIp, 443)
                            val addr = InetAddress.getByName(dstIp)
                            for (bp in pend.first) sess.sock.send(DatagramPacket(bp, bp.size, addr, 443))
                            continue
                        }

                        val forceRelay = DomainRouter.isForceRelayOnly(sni, config.cfGeoStickyEnabled)
                        val geoStickyExempt = DomainRouter.isGeoStickyExempt(sni, config.cfGeoStickyEnabled)
                        val isGoogleAnycastWithoutMsk = (relayMsk == null && DomainRouter.isGoogleAnycast(sni))
                        val isCappedHelper = isPublicHelper || tcpBridgeDisabled
                        val isPublicTcpDomain = isCappedHelper && !geoStickyExempt && DomainRouter.domainMatches(sni, activePublicAiDomains)
                        // Drop QUIC for incompatible domains, Google Anycast without MSK PoP match,
                        // and geo-locked/AI domains -> clean instant switch to TCP 443 (Zero-MITM bridge or local split).
                        // Geo-Sticky exempt domains (claude.ai, api/auth/platform.openai.com) stay on QUIC-Braslet when enabled!
                        if (isQuicIncompatible(sni) || forceRelay || isGoogleAnycastWithoutMsk || isPublicTcpDomain) {
                            localDropKeys[fKey] = System.currentTimeMillis()
                            RuntimeStats.localQuicDrops.incrementAndGet()
                            if (isDebug()) {
                                RuntimeStats.debug("[DEV-QUIC] DROP(online-tcp) sni=$sni $dstIp:443")
                            }
                            continue
                        }

                        val relay = pickRelay(sni)?.takeIf { !it.isClosed }
                        val ignClient = if (relay == null && config.dnsIgnitionEnabled) dnsIgnition else null
                        if (relay == null && ignClient == null) continue
                        // Prefer the phone's own resolved public IPv4 (dstIp) so QUIC-Braslet connects to the nearest
                        // regional GGC / edge node instead of an EU IP resolved on the helper server.
                        val isPublicDstIp = if (!dstIp.contains(':')) {
                            try {
                                val ia = InetAddress.getByName(dstIp)
                                val b = ia.address
                                val isCgnat = b.size == 4 && (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xC0) == 64
                                !ia.isAnyLocalAddress && !ia.isLoopbackAddress && !ia.isLinkLocalAddress &&
                                    !ia.isSiteLocalAddress && !ia.isMulticastAddress && !isCgnat
                            } catch (_: Exception) {
                                false
                            }
                        } else {
                            false
                        }
                        val targetIp = if (isPublicDstIp) dstIp else ((if (relay != null) resolveRemoteIpv4(sni, relay) else ignClient?.resolveTargetIpv4(sni)) ?: dstIp)
                        val rehomeIps = if (config.cfGeoStickyEnabled) DomainRouter.anycastRehomeIps(sni) else emptyList()
                        val effectiveTargetIp = rehomeIps.firstOrNull { !isDeadIpv4(it) } ?: targetIp
                        var scid = ByteArray(0)
                        for (bp in pend.first) {
                            scid = QuicInitialParser.extractClientScid(bp)
                            if (scid.isNotEmpty()) break
                        }
                        val fid = "a${nextFid.getAndIncrement()}"
                        val isVideo = DomainRouter.isPostHeaderVideo(sni)

                        var activeRelay: HelperRelayClient? = relay
                        var activeDnsSess: DnsIgnitionClient.FlowSession? = null
                        val newFlow = QuicBrasletFlow(
                            fid = fid,
                            sni = sni,
                            origDstIp = dstIp,
                            targetIp = effectiveTargetIp,
                            relay = activeRelay,
                            dnsSession = null,
                            clientScid = scid,
                            postHeaderMode = isVideo,
                            pingPongEnabled = false,
                            stage = "IGNITION",
                        )

                        var openedOk = false
                        if (activeRelay != null) {
                            openedOk = activeRelay.openFlowChecked(fid, effectiveTargetIp, 443) { rx ->
                                ingestRelayDatagram(newFlow, rx)
                            }
                        }
                        if (!openedOk && config.dnsIgnitionEnabled && dnsIgnition != null) {
                            activeRelay = null
                            activeDnsSess = dnsIgnition?.openFlow(effectiveTargetIp)
                        }
                        if (!openedOk && activeDnsSess == null) {
                            continue
                        }
                        val finalFlow = if (activeDnsSess != null) {
                            QuicBrasletFlow(
                                fid = fid,
                                sni = sni,
                                origDstIp = dstIp,
                                targetIp = effectiveTargetIp,
                                relay = null,
                                dnsSession = activeDnsSess,
                                clientScid = scid,
                                postHeaderMode = isVideo,
                                pingPongEnabled = false,
                                stage = "IGNITION",
                            )
                        } else {
                            newFlow
                        }
                        quicFlows[fKey] = finalFlow
                        RuntimeStats.quicFlows.incrementAndGet()
                        if (addSeenLog("quic:$sni")) {
                            val viaLbl = finalFlow.relay?.name ?: "DNS-Ignition(${finalFlow.dnsSession?.resolverIp ?: DomainRouter.DNS_IGNITION_ZONE})"
                            val rehomeNote = if (effectiveTargetIp != dstIp) " [rehome from $dstIp]" else ""
                            RuntimeStats.log("[БРАСЛЕТ] $sni ($effectiveTargetIp$rehomeNote) через $viaLbl")
                        }
                        for (i in 0 until pend.first.size - 1) {
                            sendViaIgnitionChannel(finalFlow, pend.first[i])
                        }
                        fl = finalFlow
                    }

                    val now = System.currentTimeMillis()
                    fl.lastActivity = now
                    if (isLong) fl.lastClientLongAt = now else fl.clientShortSeen++

                    if (fl.stage == "IGNITION" && !isLong) {
                        val ready = if (fl.postHeaderMode) {
                            fl.serverShortBytesPhase >= 3200 ||
                                (fl.serverShortSeen >= 1 && fl.clientShortSeen >= 4 && now - fl.lastClientLongAt >= 3000L)
                        } else {
                            (fl.serverShortSeen >= 1 && fl.clientShortSeen >= 2) ||
                                (fl.relayBytesTotal >= 2000 && now - fl.lastClientLongAt >= 220L)
                        }
                        if (ready) switchFlowToDirect(fl, fKey)
                    } else if (fl.stage == "DIRECT" && fl.pingPongEnabled && fl.directValidated && !isLong &&
                        payload.size in 260..1050 && now - fl.switchedAt >= 150L
                    ) {
                        fl.stage = "IGNITION"
                        fl.serverShortBytesPhase = 0
                        fl.pingPongCount++
                    }

                    val ds = fl.directSock
                    if (fl.stage == "DIRECT" && ds != null) {
                        try {
                            ds.send(DatagramPacket(payload, payload.size, InetAddress.getByName(fl.targetIp), 443))
                            RuntimeStats.directBytes.addAndGet(payload.size.toLong())
                            RuntimeStats.totalTxBytes.addAndGet(payload.size.toLong())
                            if (fl.directTxSinceRxAt == 0L) fl.directTxSinceRxAt = now
                            fl.directTxSinceRxCount++
                        } catch (_: Exception) {
                        }
                    } else if (!fl.relayClosed) {
                        sendViaIgnitionChannel(fl, payload)
                    }
                    continue
                }

                // 4) Any other UDP port -> direct protected socket
                if (isDebug() && addSeenDebugUdp("udp:$dstIp:$dstPort")) {
                    RuntimeStats.debug("[DEV-UDP] $dstIp:$dstPort (${if (isUdpIpv6) "v6" else "v4"}) len=${payload.size}")
                }
                try {
                    val sess = getOrOpenDirect(dstIp, dstPort)
                    sess.sock.send(DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), dstPort))
                } catch (e: Exception) {
                    if (isDebug()) RuntimeStats.debug("[DEV-UDP] ERR send $dstIp:$dstPort: ${errStr(e)}")
                }
            }
        } catch (e: Exception) {
            if (isDebug() && running && assocAlive.get()) {
                RuntimeStats.debug("[DEV-UDP] ERR assoc loop: ${errStr(e)}")
            }
        } finally {
            assocAlive.set(false)
            activeVoiceAssocs.remove(assocId, assocAlive)
            untrackDatagram(udpRelay)
            untrackSocket(ctrlSock)
            for ((_, s) in directMap) try { s.sock.close() } catch (_: Exception) {}
            for ((_, fl) in quicFlows) {
                closeIgnitionChannel(fl)
                untrackDatagram(fl.directSock)
            }
        }
    }

    private fun pickRelay(sni: String): HelperRelayClient? {
        if (relayMsk != null && DomainRouter.isGoogleAnycast(sni)) return relayMsk
        return relayEu
    }

    private fun resolveRemoteIpv4(host: String, relay: HelperRelayClient): String? {
        val key = "${relay.name}:$host"
        val now = System.currentTimeMillis()
        dnsCache[key]?.let { (ip, ts) -> if (now - ts < 300_000L) return ip }
        val ip = relay.resolveHost(host, 2000L)
        if (ip != null) {
            if (dnsCache.size > 512) dnsCache.clear()
            dnsCache[key] = ip to now
        }
        return ip
    }

    private fun readExact(inp: InputStream, n: Int): ByteArray? {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(b, off, n - off)
            if (r <= 0) return null
            off += r
        }
        return b
    }

    companion object {
        private val ALT_TLS_PORTS = setOf(2053, 2083, 2087, 2096, 8443)
        private const val SUPERCELL_GAME_PORT = 9339
        private const val DNS_FAILURE_WINDOW_MS = 30_000L
        private const val DNS_FAILURE_THRESHOLD = 3
        private const val STALL_BREAK_TIMEOUT_MS = 3500
        private const val STALL_BREAK_MIN_BYTES = 14_336L
        private const val STALL_BREAK_MAX_BYTES = 22_528L
        private const val STALL_BREAK_WINDOW_MS = 12_000L
        private const val PLAIN_UDP_DNS_TIMEOUT_MS = 700
        private const val SECURE_DNS_CACHE_TTL_MS = 120_000L
        private const val UDP_DNS_POISONED_TTL_MS = 600_000L

        private const val DNS_TRANSPORT_DOT = 0
        private const val DNS_TRANSPORT_DOH = 1
        private const val DNS_TRANSPORT_TCP53 = 2

        internal data class SecureDnsEndpoint(
            val ip: String,
            val port: Int,
            val sniHost: String,
            val transport: Int,
            val label: String,
        )

        private val ENCRYPTED_DNS_ENDPOINTS = listOf(
            SecureDnsEndpoint("1.1.1.1", 853, "cloudflare-dns.com", DNS_TRANSPORT_DOT, "DoT 1.1.1.1"),
            SecureDnsEndpoint("8.8.8.8", 853, "dns.google", DNS_TRANSPORT_DOT, "DoT 8.8.8.8"),
            SecureDnsEndpoint("9.9.9.9", 853, "dns.quad9.net", DNS_TRANSPORT_DOT, "DoT 9.9.9.9"),
            SecureDnsEndpoint("1.1.1.1", 443, "cloudflare-dns.com", DNS_TRANSPORT_DOH, "DoH 1.1.1.1"),
            SecureDnsEndpoint("8.8.8.8", 443, "dns.google", DNS_TRANSPORT_DOH, "DoH 8.8.8.8"),
            SecureDnsEndpoint("8.8.4.4", 443, "dns.google", DNS_TRANSPORT_DOH, "DoH 8.8.4.4"),
            SecureDnsEndpoint("1.0.0.1", 443, "cloudflare-dns.com", DNS_TRANSPORT_DOH, "DoH 1.0.0.1"),
            SecureDnsEndpoint("1.1.1.1", 53, "", DNS_TRANSPORT_TCP53, "TCP53 1.1.1.1"),
            SecureDnsEndpoint("8.8.8.8", 53, "", DNS_TRANSPORT_TCP53, "TCP53 8.8.8.8"),
            SecureDnsEndpoint("9.9.9.9", 53, "", DNS_TRANSPORT_TCP53, "TCP53 9.9.9.9"),
        )

        internal fun isPublicIpv4(host: String): Boolean {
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

        internal fun isCleanDnsAResponse(resp: ByteArray, length: Int = resp.size): Boolean {
            if (DnsParser.parseRcode(resp, length) != 0) return false
            val ips = DnsParser.parseAAnswers(resp, length)
            if (ips.isEmpty()) return false
            return ips.all { isPublicIpv4(it) }
        }

        internal fun isSpoofedDnsAResponse(resp: ByteArray, length: Int = resp.size): Boolean {
            if (DnsParser.parseRcode(resp, length) != 0) return false
            val ips = DnsParser.parseAAnswers(resp, length)
            return ips.isNotEmpty() && ips.any { !isPublicIpv4(it) }
        }

        internal fun findCrlfCrlf(buf: ByteArray, length: Int = buf.size): Int {
            val limit = length - 4
            var i = 0
            while (i <= limit) {
                if (buf[i] == 13.toByte() && buf[i + 1] == 10.toByte() && buf[i + 2] == 13.toByte() && buf[i + 3] == 10.toByte()) {
                    return i
                }
                i++
            }
            return -1
        }

        internal fun decodeChunkedHttpBody(raw: ByteArray): ByteArray? {
            val out = ByteArrayOutputStream(raw.size)
            var pos = 0
            while (pos < raw.size) {
                var crlf = -1
                var i = pos
                while (i + 1 < raw.size) {
                    if (raw[i] == 13.toByte() && raw[i + 1] == 10.toByte()) {
                        crlf = i
                        break
                    }
                    i++
                }
                if (crlf < 0) return null
                val sizeStr = String(raw, pos, crlf - pos, Charsets.US_ASCII).substringBefore(';').trim()
                val chunkSize = sizeStr.toIntOrNull(16) ?: return null
                pos = crlf + 2
                if (chunkSize == 0) return out.toByteArray()
                if (chunkSize < 0 || pos + chunkSize > raw.size || out.size() + chunkSize > 8192) return null
                out.write(raw, pos, chunkSize)
                pos += chunkSize
                if (pos + 2 <= raw.size && raw[pos] == 13.toByte() && raw[pos + 1] == 10.toByte()) {
                    pos += 2
                }
            }
            return if (out.size() > 0) out.toByteArray() else null
        }

        internal fun isDisorderStrategy(strat: BypassStrategy): Boolean =
            strat == BypassStrategy.DISOOB_MID ||
                strat == BypassStrategy.TLSREC_DISOOB ||
                strat == BypassStrategy.DISORDER_MID

        internal fun strategyCacheKey(sni: String, family: String, local: Boolean): String = family

        internal fun helloTimeoutMs(
            localMedia: Boolean, connectMs: Long?, attempt: Int, cached: Boolean, disorder: Boolean
        ): Int {
            val normal = if (cached) 1500 else if (disorder) 1150 else 1100
            // Only shorten the early ServerHello waits on a fast local path. Keep full
            // waits for slow cellular connections, late retries and the data stream.
            if (!localMedia || connectMs == null || connectMs !in 0L..150L || attempt >= 4) return normal
            return (connectMs.toInt() * 6 + 200).coerceIn(700, normal)
        }

        internal fun strategyKey(sni: String): String {
            val h = sni.lowercase().trimEnd('.')
            // redirector.googlevideo.com sits on Google Frontend (142.251.x.x) and works with TLSREC_NO_OOB,
            // while GGC media caches (rr*---sn-*.googlevideo.com and xn--ngstr-lra8j.com) often need DISOOB_MID on mobile DPI.
            if (h == "redirector.googlevideo.com") return h
            if (h.endsWith(".xn--ngstr-lra8j.com")) return "*.googlevideo.com"
            for (shared in listOf(".googlevideo.com", ".instagram.com", ".cdninstagram.com", ".fbcdn.net", ".facebook.com", ".facebook.net", ".ytimg.com", ".ggpht.com", ".twimg.com")) {
                if (h.endsWith(shared)) return "*$shared"
            }
            return h
        }

        internal fun ggcClusterKey(host: String): String? {
            val h = host.lowercase().trimEnd('.')
            val suffix = when {
                h.endsWith(".googlevideo.com") -> ".googlevideo.com"
                h.endsWith(".xn--ngstr-lra8j.com") -> ".xn--ngstr-lra8j.com"
                else -> return null
            }
            val sub = h.removeSuffix(suffix)
            val sepIdx = sub.indexOf("---sn-")
            if (sepIdx < 0) return null
            val after = sub.substring(sepIdx + 3) // "sn-hxb54vo-304d" or "sn-25glene6"
            val parts = after.split('-')
            if (parts.size < 2 || parts[0] != "sn" || parts[1].length < 4) return null
            return "ggc:${parts[0]}-${parts[1]}"
        }

        internal fun buildStrategyCandidates(
            noOob: Boolean,
            cachedStrategy: BypassStrategy?,
            globalWinner: BypassStrategy?,
            tlsRecOobWinCount: Int,
            isGgcMedia: Boolean = false,
            hasEch: Boolean = false,
        ): List<BypassStrategy> {
            val baseOrder = if (noOob) {
                // On Meta/Instagram: try IEEE S&P 2025 SPLIT_0300_0304 first, then safe TLSREC_NO_OOB, then DISORDER_MID
                listOf(
                    BypassStrategy.SPLIT_0300_0304,
                    BypassStrategy.SPLIT_0300_0300,
                    BypassStrategy.TLSREC_NO_OOB,
                    BypassStrategy.DISORDER_MID,
                    BypassStrategy.TCPSPLIT_HDR2,
                    BypassStrategy.TLSREC_OOB,
                    BypassStrategy.DISOOB_MID,
                    BypassStrategy.TLSREC_DISOOB,
                )
            } else if (isGgcMedia) {
                // On YouTube GGC media caches: try SPLIT_0300_0304 -> TLSREC_OOB -> DISOOB_MID
                listOf(
                    BypassStrategy.SPLIT_0300_0304,
                    BypassStrategy.SPLIT_0300_0300,
                    BypassStrategy.TLSREC_OOB,
                    BypassStrategy.DISOOB_MID,
                    BypassStrategy.TLSREC_NO_OOB,
                    BypassStrategy.TCPSPLIT_HDR2,
                    BypassStrategy.TLSREC_DISOOB,
                    BypassStrategy.DISORDER_MID,
                )
            } else {
                BypassStrategy.values().toList()
            }
            val candidates = ArrayList<BypassStrategy>(baseOrder.size)
            // Always honor a domain's own proven cached winner (even DISOOB_MID on *.googlevideo.com
            // when unrelated domains passed with SPLIT_0300_0304 or TLSREC_OOB!).
            if (cachedStrategy != null) {
                candidates.add(cachedStrategy)
            }
            if (hasEch) {
                if (BypassStrategy.SPLIT_0300_0304 !in candidates) candidates.add(BypassStrategy.SPLIT_0300_0304)
                if (BypassStrategy.SPLIT_0300_0300 !in candidates) candidates.add(BypassStrategy.SPLIT_0300_0300)
            }
            if (globalWinner != null && !isGgcMedia && !hasEch) {
                val wIsOob = (globalWinner == BypassStrategy.TLSREC_OOB ||
                    globalWinner == BypassStrategy.DISOOB_MID ||
                    globalWinner == BypassStrategy.TLSREC_DISOOB)
                val allowGlobal = !isDisorderStrategy(globalWinner) || tlsRecOobWinCount == 0
                if (allowGlobal && (!noOob || !wIsOob) && globalWinner !in candidates) {
                    candidates.add(globalWinner)
                }
            }
            for (st in baseOrder) {
                if (st !in candidates) candidates.add(st)
            }
            return candidates
        }
    }
}
