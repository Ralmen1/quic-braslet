package com.quicbraslet.android.vpn

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DiscordVoiceHelper
import com.quicbraslet.android.core.DnsParser
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.QuicInitialParser
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.TelegramWsBridge
import com.quicbraslet.android.core.TlsSniParser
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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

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
    private val quicIncompatibleUntilMs = ConcurrentHashMap<String, Long>()
    private val nextFid = AtomicInteger(1)
    private val nextCid = AtomicInteger(1)
    private val seenDebugUdp = ConcurrentHashMap.newKeySet<String>()
    private val strategyCache = ConcurrentHashMap<String, BypassStrategy>()
    private val tlsRecOobWins = AtomicInteger(0)
    private val ggcQuicDirectValidated = AtomicInteger(0)
    private val ggcQuicFailCount = AtomicInteger(0)
    private val fallbackWinDomains = ConcurrentHashMap<BypassStrategy, MutableSet<String>>()
    private val deadIpv4UntilMs = ConcurrentHashMap<String, Long>()
    private val deadIpv6UntilMs = ConcurrentHashMap<String, Long>()
    private val healthyGoogleIpv4s = CopyOnWriteArrayList<String>()
    private val healthyInstagramIpv4s = CopyOnWriteArrayList<String>()
    @Volatile private var lastFallbackWinner: BypassStrategy? = null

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

    private fun isHelperHost(host: String): Boolean = host.lowercase().trimEnd('.') in helperHosts

    private fun isLocalInfraOrDirect(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty() || !h.contains('.')) return true
        return DomainRouter.isRuExcluded(h) ||
            DomainRouter.domainMatches(h, DomainRouter.DIRECT_PASSTHROUGH_SUFFIXES) ||
            DomainRouter.domainMatches(h, DomainRouter.LOCAL_INFRA_SKIP) ||
            DomainRouter.domainMatches(h, DomainRouter.GAME_CDN_SKIP) ||
            isHelperHost(h)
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
        TLSREC_OOB,     // Multi-record TLS split across subdomain+SLD + TCP OOB (safe, no TTL=1)
        TLSREC_NO_OOB,  // Clean multi-record TLS split across subdomain+SLD without OOB (safe, no TTL=1)
        TCPSPLIT_HDR2,  // Plain TCP split inside 5B TLS header [0..2] + subdomain/SLD cuts (safe, no TTL=1)
        DISOOB_MID,     // Non-root TCP Disorder (TTL=1 on part1) + OOB (last resort; some carriers ban TTL=1)
        TLSREC_DISOOB,  // Multi-record TLS split + Disorder (TTL=1 on rec1) + OOB (last resort)
        DISORDER_MID,   // Non-root TCP Disorder (TTL=1 on part1) without OOB (last resort)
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

    private fun resolveIpv4ViaDoT(host: String): List<String> {
        val query = DnsParser.buildAQuery(host) ?: return emptyList()
        val factory = try {
            javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
        } catch (_: Exception) {
            return emptyList()
        }
        for (srv in listOf("8.8.8.8", "1.1.1.1")) {
            var raw: Socket? = null
            var ssl: javax.net.ssl.SSLSocket? = null
            try {
                raw = Socket()
                if (!trackSocket(raw)) return emptyList()
                protectSocket(raw)
                raw.tcpNoDelay = true
                raw.connect(InetSocketAddress(srv, 853), 1500)
                ssl = factory.createSocket(raw, srv, 853, true) as javax.net.ssl.SSLSocket
                ssl.soTimeout = 1500
                ssl.startHandshake()
                val out = ssl.outputStream
                out.write((query.size ushr 8) and 0xFF)
                out.write(query.size and 0xFF)
                out.write(query)
                out.flush()
                val inp = ssl.inputStream
                val lenHdr = readExact(inp, 2) ?: continue
                val respLen = ((lenHdr[0].toInt() and 0xFF) shl 8) or (lenHdr[1].toInt() and 0xFF)
                if (respLen < 12 || respLen > 4096) continue
                val resp = readExact(inp, respLen) ?: continue
                val ips = DnsParser.parseAAnswers(resp).filter { isPublicIpv4(it) }
                if (ips.isNotEmpty()) return ips
            } catch (_: Exception) {
            } finally {
                try { ssl?.close() } catch (_: Exception) {}
                untrackSocket(raw)
            }
        }
        return emptyList()
    }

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
    private var euHost: String = ""
    private var euPort: Int = 8443

    fun start() {
        TelegramWsBridge.clearDirectTgBlocked()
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
            val euClient = HelperRelayClient("EU", euHost, euPort, config.token.trim(), effectiveUseTls, protectSocket, spkiPins)
            relayEu = euClient
            RuntimeStats.lastLatencyMs.set(euClient.connectRttMs)
            if (isPublicHelper) {
                RuntimeStats.log("      Публичный помощник готов (QUIC-Браслет + ChatGPT/Claude/Gemini/Grok + локальный TCP).")
            } else {
                RuntimeStats.log("      Основной помощник готов.")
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
                if (!skipInitialConnect) {
                    up = Socket()
                    if (!trackSocket(up)) return
                    protectSocket(up)
                    up.tcpNoDelay = true
                    try {
                        up.connect(InetSocketAddress(dstHost, dstPort), connectTimeoutMs)
                        if (isTg) TelegramWsBridge.clearDirectTgBlocked()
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

                // Non-TLS ports (including 80, 5222) and Telegram DC IPs (raw MTProto / Fake-TLS) pass untouched
                val isTlsPort = (dstPort == 443 || dstPort in ALT_TLS_PORTS)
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
                if (tls != null && DomainRouter.isLocalTcpBypass(tls.sni)) {
                    label = tls.sni
                    val res = handshakeWithAutoAdapt(
                        initialUp = up,
                        cliOut = out,
                        dstHost = dstHost,
                        dstPort = dstPort,
                        isIpv6 = isIpv6,
                        firstBuf = firstBuf,
                        sni = tls.sni,
                        splitOffsets = tls.splitOffsets,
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
                pipeBidirectional(cli, up!!, null, ps, captureRxHex = true)
                if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                return
            }

            // 2) ONLINE MODE: Supercell games (Brawl Stars / Clash Royale / Clash of Clans) TCP:9339 on personal server
            if (dstPort == SUPERCELL_GAME_PORT && !isPublicHelper && !tcpBridgeDisabled && !isIpv6 &&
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
                val preferLocalForGeo = (isPublicHelper && sni.equals("youtubei.googleapis.com", ignoreCase = true)) ||
                    isAltTlsPort ||
                    DomainRouter.domainMatches(sni, listOf("discord.media"))
                val shouldUseBridge = sni.isNotEmpty() && !tcpBridgeDisabled && !isLocalInfraOrDirect(sni) && !preferLocalForGeo && (
                    if (isPublicHelper) DomainRouter.domainMatches(sni, activePublicAiDomains)
                    else if (routeAllApps) true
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
                        // Probe first ServerHello chunk (3.0s) for *.googlevideo.com so stale ISP GGCs fall back cleanly to local bypass!
                        if (dstPort == 443 && tls != null && sni.endsWith(".googlevideo.com")) {
                            val probeBuf = ByteArray(16384)
                            up.soTimeout = 3000
                            val pr = try {
                                up.getInputStream().read(probeBuf)
                            } catch (_: SocketTimeoutException) {
                                -1
                            }
                            if (pr <= 0) {
                                if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] BRIDGE-GGC-SILENT $sni ($resolvedIp) -> fallback local")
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
                        pipeBidirectional(cli, up, { n -> RuntimeStats.tcpBridgeBytes.addAndGet(n.toLong()) }, ps, captureRxHex = (dstPort == 443))
                        if (dbg && ps != null) logTcpEnd(cid, label, dstHost, dstPort, ipVer, action, t0, ps)
                        return
                    } catch (e: Exception) {
                        val msg = e.message ?: ""
                        if (dbg) RuntimeStats.debug("[DEV-TCP#$cid] ERR bridge $sni:$dstPort: ${errStr(e)}")
                        if (msg.contains("TCP_BRIDGE_DISABLED")) {
                            tcpBridgeDisabled = true
                            RuntimeStats.log("[ИНФО] Сервер без TCP-моста -> перехожу на локальный TCP-обход.")
                        } else if (!msg.contains("DOMAIN_FORBIDDEN") && !msg.contains("DNS_FAILED") && !msg.contains("CONNECT_FAILED") && !msg.contains("GGC_BRIDGE_SILENT")) {
                            throw e
                        }
                        // On DOMAIN_FORBIDDEN / TCP_BRIDGE_DISABLED / DNS_FAILED / CONNECT_FAILED / GGC_BRIDGE_SILENT
                        // (e.g. cached Russian ISP GGC unreachable from EU), fall through cleanly to direct local bypass!
                    }
                }

                val ps = if (dbg) PipeStats().apply { txBytes += firstBuf.size } else null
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
                        cid = cid,
                        ps = ps,
                    )
                    if (res == null) {
                        if (!tcpBridgeDisabled && !shouldUseBridge && !isAltTlsPort && (!isPublicHelper || DomainRouter.domainMatches(tls.sni, activePublicFallbackDomains))) {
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
                pipeBidirectional(cli, up!!, null, ps, captureRxHex = (dstPort == 443))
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
        cid: Int,
        ps: PipeStats?,
    ): Pair<Socket, BypassStrategy>? {
        val dbg = isDebug()
        val key = strategyKey(sni)
        val noOob = DomainRouter.isNoOobTlsSplit(sni)
        val isGgcMedia = (key == "*.googlevideo.com")
        val cachedStrat = strategyCache[key]
        val candidates = buildStrategyCandidates(
            noOob = noOob,
            cachedStrategy = cachedStrat,
            globalWinner = lastFallbackWinner,
            tlsRecOobWinCount = tlsRecOobWins.get(),
            isGgcMedia = isGgcMedia,
        )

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
        for ((idx, strat) in candidates.withIndex()) {
            if (!running) break
            var sock: Socket? = if (idx == 0 && currentUp != null) {
                currentUp.also { currentUp = null }
            } else {
                null
            }
            while (sock == null && running) {
                val ns = Socket()
                if (!trackSocket(ns)) break
                protectSocket(ns)
                ns.tcpNoDelay = true
                try {
                    // 3800ms covers Linux's 3rd TCP SYN retransmit (0s, 1s, 3s) on congested mobile LTE cells
                    ns.connect(InetSocketAddress(activeDstHost, dstPort), 3800)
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
                activeSock.soTimeout = if (isCachedFirst) 1500 else if (isDisorder) 1150 else 1100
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
                    if (strat == BypassStrategy.TLSREC_OOB) {
                        tlsRecOobWins.incrementAndGet()
                        // If a TTL=1 disorder strategy was promoted earlier, clear it once TLSREC_OOB is proven alive
                        lastFallbackWinner?.let { w -> if (isDisorderStrategy(w)) lastFallbackWinner = null }
                    } else if (!noOob) {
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
                    return activeSock to strat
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
    ) {
        try {
            a.sendBufferSize = 512 * 1024
            a.receiveBufferSize = 512 * 1024
            b.sendBufferSize = 512 * 1024
            b.receiveBufferSize = 512 * 1024
        } catch (_: Exception) {}
        val t = Thread {
            val reason = pipeOneWay(b, a, counter, isUpstreamToClient = true, stats = stats, captureRxHex = captureRxHex)
            if (stats != null) stats.u2cEnd = reason
        }
        t.isDaemon = true
        t.start()
        val c2uReason = pipeOneWay(a, b, counter, isUpstreamToClient = false, stats = stats, captureRxHex = false)
        if (stats != null) stats.c2uEnd = c2uReason
        try { t.join() } catch (_: Exception) {}
    }

    private fun pipeOneWay(
        src: Socket,
        dst: Socket,
        counter: ((Int) -> Unit)?,
        isUpstreamToClient: Boolean = false,
        stats: PipeStats? = null,
        captureRxHex: Boolean = false,
    ): String {
        val buf = ByteArray(131072)
        var reason = "EOF"
        try {
            val inp = src.getInputStream()
            val out = dst.getOutputStream()
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                if (isUpstreamToClient) {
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
        val relay: HelperRelayClient,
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
    )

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

        val assocAlive = AtomicBoolean(true)
        val directMap = ConcurrentHashMap<String, DirectUdpSession>()
        val quicFlows = ConcurrentHashMap<String, QuicBrasletFlow>()
        val quicPending = ConcurrentHashMap<String, Triple<MutableList<ByteArray>, QuicInitialParser.StreamReassembler, Long>>()
        val localDropKeys = ConcurrentHashMap<String, Long>()
        val voiceFlowTriggers = HashMap<String, Pair<Int, Long>>()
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
                            sess.lastActivity = System.currentTimeMillis()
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
            if (fl.postHeaderMode && ggcQuicDirectValidated.get() == 0) {
                val fails = ggcQuicFailCount.incrementAndGet()
                if (fails >= 2) {
                    markQuicIncompatible("*.googlevideo.com", ttlMs = 1_800_000L, markCluster = false)
                    if (addSeenLog("quic:ggc-disabled-net")) {
                        RuntimeStats.log("[АВТООТКАТ->TCP] Сеть блокирует QUIC для видео -> мгновенный локальный TCP (до смены сети)")
                    }
                }
            }
            quicFlows.remove(fKey, fl)
            localDropKeys[fKey] = System.currentTimeMillis()
            if (!fl.relayClosed) {
                fl.relay.closeFlow(fl.fid)
                fl.relayClosed = true
            }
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
                                if (!fl.pingPongEnabled && !fl.relayClosed && fl.directRxTotal >= 4096L) {
                                    fl.relay.closeFlow(fl.fid)
                                    fl.relayClosed = true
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
                if (fl.stage == "IGNITION" && fl.relayRxBytes == 0L && now - fl.createdAt >= 1500L) {
                    fallbackFlow(fl, "таймаут зажигания 1.5с (узел недоступен через EU)", k, markCluster = true)
                    continue
                } else if (fl.stage == "IGNITION" && now - fl.createdAt >= 2500L) {
                    fallbackFlow(fl, "зависание зажигания 2.5с", k, markCluster = true)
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
                    if (!fl.relayClosed) {
                        fl.relay.closeFlow(fl.fid)
                        fl.relayClosed = true
                    }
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
                        val suppressAaaa = q.qtype == 28 && !isLocalInfraOrDirect(q.qname) && (
                            (config.mode == BrasletConfig.MODE_LOCAL && (DomainRouter.isPostHeaderVideo(q.qname) || DomainRouter.isNoOobTlsSplit(q.qname))) ||
                                (config.mode == BrasletConfig.MODE_ONLINE && (
                                    if (isPublicHelper || tcpBridgeDisabled) {
                                        (DomainRouter.isBrasletDomain(q.qname) && !(relayMsk == null && DomainRouter.isGoogleAnycast(q.qname))) ||
                                            DomainRouter.isNoOobTlsSplit(q.qname)
                                    } else if (routeAllApps) {
                                        true
                                    } else {
                                        DomainRouter.isManagedDomain(q.qname, activeTcpDomains)
                                    }
                                ))
                        )
                        val suppressHttps = q.qtype == 65 && !isLocalInfraOrDirect(q.qname) && (
                            (config.mode == BrasletConfig.MODE_LOCAL && DomainRouter.isLocalTcpBypass(q.qname)) ||
                                (config.mode == BrasletConfig.MODE_ONLINE && (
                                    DomainRouter.domainMatches(q.qname, activePublicAiDomains) ||
                                        DomainRouter.isForceRelayOnly(q.qname) ||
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

                // 2) Native Discord Voice bypass (0 bytes on server, per-flow n3 cutoff so STUN keepalives never stutter voice!)
                if (DiscordVoiceHelper.isVoicePort(dstPort)) {
                    val sess = getOrOpenDirect(dstIp, dstPort)
                    val addr = InetAddress.getByName(dstIp)
                    if (DiscordVoiceHelper.isDiscoveryOrStun(payload)) {
                        val vKey = "$dstIp:$dstPort"
                        val nowMs = System.currentTimeMillis()
                        val isIpDiscovery = payload.size == 74 &&
                            payload[0].toInt() == 0 && payload[1].toInt() == 1 &&
                            payload[2].toInt() == 0 && payload[3].toInt() == 0x46
                        val prev = voiceFlowTriggers[vKey]
                        val prevCount = if (isIpDiscovery || prev == null || (nowMs - prev.second) > DISCORD_VOICE_IDLE_RESET_MS) 0 else prev.first
                        if (prevCount < DISCORD_VOICE_MAX_TRIGGERS) {
                            if (voiceFlowTriggers.size >= 512) voiceFlowTriggers.clear()
                            voiceFlowTriggers[vKey] = Pair(prevCount + 1, nowMs)
                            val decoy = DiscordVoiceHelper.buildDecoyPacket()
                            repeat(DiscordVoiceHelper.DECOY_REPEATS) {
                                sess.sock.send(DatagramPacket(decoy, decoy.size, addr, dstPort))
                            }
                            RuntimeStats.voiceBypassed.incrementAndGet()
                            if (addSeenLog("voice:$dstIp")) {
                                RuntimeStats.log("[DISCORD-ГОЛОС] Обход голоса ($dstIp:$dstPort) -> локально")
                            }
                        } else {
                            voiceFlowTriggers[vKey] = Pair(prevCount, nowMs)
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

                        val forceRelay = DomainRouter.isForceRelayOnly(sni)
                        val isGoogleAnycastWithoutMsk = (relayMsk == null && DomainRouter.isGoogleAnycast(sni))
                        val isCappedHelper = isPublicHelper || tcpBridgeDisabled
                        val isPublicTcpDomain = isCappedHelper && DomainRouter.domainMatches(sni, activePublicAiDomains)
                        // Drop QUIC for incompatible domains, Google Anycast without MSK PoP match,
                        // and geo-locked/AI domains -> clean instant switch to TCP 443 (Zero-MITM bridge or local split).
                        // Any other foreign HTTP/3 domain dynamically uses RFC 9000 QUIC-Braslet (5-15KB -> direct IP)!
                        if (isQuicIncompatible(sni) || forceRelay || isGoogleAnycastWithoutMsk || isPublicTcpDomain) {
                            localDropKeys[fKey] = System.currentTimeMillis()
                            RuntimeStats.localQuicDrops.incrementAndGet()
                            if (isDebug()) {
                                RuntimeStats.debug("[DEV-QUIC] DROP(online-tcp) sni=$sni $dstIp:443")
                            }
                            continue
                        }

                        val relay = pickRelay(sni) ?: continue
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
                        val targetIp = if (isPublicDstIp) dstIp else (resolveRemoteIpv4(sni, relay) ?: dstIp)
                        var scid = ByteArray(0)
                        for (bp in pend.first) {
                            scid = QuicInitialParser.extractClientScid(bp)
                            if (scid.isNotEmpty()) break
                        }
                        val fid = "a${nextFid.getAndIncrement()}"
                        val isVideo = DomainRouter.isPostHeaderVideo(sni)
                        // Wait for first 3.2KB of 1-RTT response on googlevideo.com before switching DIRECT,
                        // but keep pingPongEnabled=false so long streams never re-enter IGNITION and hit server caps.
                        val newFlow = QuicBrasletFlow(
                            fid = fid,
                            sni = sni,
                            origDstIp = dstIp,
                            targetIp = targetIp,
                            relay = relay,
                            clientScid = scid,
                            postHeaderMode = isVideo,
                            pingPongEnabled = false,
                            stage = "IGNITION",
                        )
                        quicFlows[fKey] = newFlow
                        RuntimeStats.quicFlows.incrementAndGet()
                        relay.openFlow(fid, targetIp, 443) { rx ->
                            newFlow.lastActivity = System.currentTimeMillis()
                            if (rx.isNotEmpty() && (rx[0].toInt() and 0x80) == 0) {
                                newFlow.serverShortSeen++
                                newFlow.serverShortBytesPhase += rx.size
                            }
                            newFlow.relayRxBytes += rx.size
                            newFlow.relayBytesTotal += rx.size
                            RuntimeStats.relayBytes.addAndGet(rx.size.toLong())
                            RuntimeStats.totalRxBytes.addAndGet(rx.size.toLong())
                            sendBackToTun(dstIp, 443, rx)
                        }
                        if (addSeenLog("quic:$sni")) {
                            RuntimeStats.log("[БРАСЛЕТ] $sni ($targetIp) через ${relay.name}")
                        }
                        for (i in 0 until pend.first.size - 1) {
                            val bp = pend.first[i]
                            relay.send(fid, bp)
                            newFlow.relayBytesTotal += bp.size
                            RuntimeStats.relayBytes.addAndGet(bp.size.toLong())
                        }
                        fl = newFlow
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
                        fl.relay.send(fl.fid, payload)
                        fl.relayBytesTotal += payload.size
                        RuntimeStats.relayBytes.addAndGet(payload.size.toLong())
                        RuntimeStats.totalTxBytes.addAndGet(payload.size.toLong())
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
            untrackDatagram(udpRelay)
            untrackSocket(ctrlSock)
            for ((_, s) in directMap) try { s.sock.close() } catch (_: Exception) {}
            for ((_, fl) in quicFlows) {
                if (!fl.relayClosed) fl.relay.closeFlow(fl.fid)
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
        private const val DISCORD_VOICE_MAX_TRIGGERS = 3
        private const val DISCORD_VOICE_IDLE_RESET_MS = 30_000L

        internal fun isDisorderStrategy(strat: BypassStrategy): Boolean =
            strat == BypassStrategy.DISOOB_MID ||
                strat == BypassStrategy.TLSREC_DISOOB ||
                strat == BypassStrategy.DISORDER_MID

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
        ): List<BypassStrategy> {
            val baseOrder = if (noOob) {
                // On Meta/Instagram: try safe TLSREC_NO_OOB first (wins on Wi-Fi), then immediately DISORDER_MID
                // (wins on strict mobile DPI in ~1.4s instead of burning extra retries on TCPSPLIT_HDR2!).
                listOf(
                    BypassStrategy.TLSREC_NO_OOB,
                    BypassStrategy.DISORDER_MID,
                    BypassStrategy.TCPSPLIT_HDR2,
                    BypassStrategy.TLSREC_OOB,
                    BypassStrategy.DISOOB_MID,
                    BypassStrategy.TLSREC_DISOOB,
                )
            } else if (isGgcMedia) {
                // On YouTube GGC media caches: try safe TLSREC_OOB first (wins on Wi-Fi with 0 TTL=1 packets),
                // then immediately DISOOB_MID (1.25s discovery on mobile DPI instead of 5.5s across 3 failing splits!).
                listOf(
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
            val candidates = ArrayList<BypassStrategy>(6)
            // Always honor a domain's own proven cached winner (even DISOOB_MID on *.googlevideo.com
            // when unrelated domains passed with TLSREC_OOB!).
            if (cachedStrategy != null) {
                candidates.add(cachedStrategy)
            }
            if (globalWinner != null && !isGgcMedia) {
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
