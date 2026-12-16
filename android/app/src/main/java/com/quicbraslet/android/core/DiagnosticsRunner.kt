package com.quicbraslet.android.core

import android.content.Context
import android.os.Build
import android.provider.Settings
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class DiagCheckItem(
    val id: String,
    val label: String,
    val status: String, // "ok" | "warn" | "fail"
    val detail: String,
    val latencyMs: Long? = null,
    val rawError: String = "",
)

data class DiagAdvice(
    val level: String, // "ok" | "warn" | "fail"
    val text: String,
)

data class DiagnosticsReport(
    val items: List<DiagCheckItem>,
    val advice: List<DiagAdvice>,
    val copyText: String,
    val checkedAt: String,
)

object DiagnosticsRunner {
    @Volatile
    var lastReport: DiagnosticsReport? = null

    fun isPublicAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) {
            return false
        }
        if (addr is Inet4Address) {
            val b = addr.address
            val o0 = b[0].toInt() and 0xFF
            val o1 = b[1].toInt() and 0xFF
            // CGNAT 100.64.0.0/10
            if (o0 == 100 && (o1 and 0xC0) == 64) return false
        }
        return true
    }

    private fun sanitizeErr(e: Exception): String {
        val raw = "${e.javaClass.simpleName}: ${e.message ?: ""}".trim()
        // Strip local device IP/port ("from /192.168.x.x (port 12345)") before copying to clipboard
        return raw
            .replace(Regex("from\\s+/[^\\s]+\\s*\\(port\\s+\\d+\\)"), "")
            .replace(Regex("\\s+"), " ")
            .trim()
            .take(180)
    }

    private fun checkDns(host: String): DiagCheckItem {
        val t0 = System.currentTimeMillis()
        return try {
            val addrs = InetAddress.getAllByName(host)
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
            val pubCount = addrs.count { isPublicAddress(it) }
            if (pubCount > 0) {
                DiagCheckItem("dns", "DNS (youtube.com)", "ok", "OK (${ms} мс)", ms, "resolved $pubCount public addr(s)")
            } else {
                DiagCheckItem("dns", "DNS (youtube.com)", "fail", "Подмена адреса (заглушка)", ms, "non-public stub IP(s), total=${addrs.size}")
            }
        } catch (e: Exception) {
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
            DiagCheckItem("dns", "DNS (youtube.com)", "fail", "Нет ответа DNS", ms, sanitizeErr(e))
        }
    }

    private fun checkDot(): DiagCheckItem {
        val t0 = System.currentTimeMillis()
        val servers = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
        var lastErr = ""
        for (ip in servers) {
            val sock = Socket()
            try {
                sock.connect(InetSocketAddress(ip, 853), 2000)
                val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
                return DiagCheckItem("dot", "Шифрованный DNS (DoT)", "ok", "Доступен (${ms} мс)", ms, "TCP:853 OK ($ip)")
            } catch (e: Exception) {
                lastErr = "$ip: ${sanitizeErr(e)}"
            } finally {
                try { sock.close() } catch (_: Exception) {}
            }
        }
        val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
        return DiagCheckItem("dot", "Шифрованный DNS (DoT)", "warn", "Резерв через DoH / TCP:53", ms, "All DoT failed ($lastErr)")
    }

    private fun readExact(inp: java.io.InputStream, len: Int): ByteArray? {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = inp.read(buf, off, len - off)
            if (r <= 0) return null
            off += r
        }
        return buf
    }

    private fun openSocks5Tunnel(host: String, port: Int, timeoutMs: Int): Socket {
        val s = Socket()
        try {
            s.connect(InetSocketAddress("127.0.0.1", 10808), 1500)
            s.soTimeout = timeoutMs
            val inp = s.getInputStream()
            val out = s.getOutputStream()
            // Greeting: SOCKS5, 1 method, NO AUTH
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val g = readExact(inp, 2) ?: throw IllegalStateException("SOCKS5 EOF")
            if (g[0].toInt() != 0x05 || g[1].toInt() != 0x00) {
                throw IllegalStateException("SOCKS5 auth err")
            }
            // Prefer IPv4 address if local DNS resolves a public IPv4 (avoids IPv6 bypass issues)
            val ipv4 = try {
                InetAddress.getAllByName(host)
                    .firstOrNull { it is Inet4Address && isPublicAddress(it) } as? Inet4Address
            } catch (_: Exception) {
                null
            }
            val req = if (ipv4 != null) {
                val ip = ipv4.address
                byteArrayOf(
                    0x05, 0x01, 0x00, 0x01,
                    ip[0], ip[1], ip[2], ip[3],
                    ((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte()
                )
            } else {
                val hb = host.toByteArray(Charsets.US_ASCII)
                ByteArray(7 + hb.size).apply {
                    this[0] = 0x05; this[1] = 0x01; this[2] = 0x00; this[3] = 0x03
                    this[4] = hb.size.toByte()
                    System.arraycopy(hb, 0, this, 5, hb.size)
                    this[5 + hb.size] = ((port ushr 8) and 0xFF).toByte()
                    this[6 + hb.size] = (port and 0xFF).toByte()
                }
            }
            out.write(req)
            out.flush()
            val repHdr = readExact(inp, 4) ?: throw IllegalStateException("SOCKS5 reply EOF")
            if (repHdr[0].toInt() != 0x05 || repHdr[1].toInt() != 0x00) {
                throw IllegalStateException("SOCKS5 connect err=${repHdr[1].toInt() and 0xFF}")
            }
            when (repHdr[3].toInt() and 0xFF) {
                0x01 -> readExact(inp, 6)
                0x04 -> readExact(inp, 18)
                0x03 -> {
                    val l = inp.read()
                    if (l > 0) readExact(inp, l + 2)
                }
            }
            return s
        } catch (e: Exception) {
            try { s.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun checkHttps(
        id: String,
        label: String,
        host: String,
        path: String,
        useLocalSocks: Boolean,
        geoNeedsOnline: Boolean = false,
        isOnline: Boolean = false,
    ): DiagCheckItem {
        val t0 = System.currentTimeMillis()
        val timeoutMs = if (useLocalSocks) 7500 else 4000
        var stage = if (useLocalSocks) "SOCKS5" else "TCP"
        var rawSock: Socket? = null
        var sslSock: SSLSocket? = null
        return try {
            rawSock = if (useLocalSocks) {
                openSocks5Tunnel(host, 443, timeoutMs)
            } else {
                Socket().apply {
                    connect(InetSocketAddress(host, 443), timeoutMs)
                    soTimeout = timeoutMs
                }
            }
            stage = "TLS"
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = (factory.createSocket(rawSock, host, 443, true) as SSLSocket).apply {
                soTimeout = timeoutMs
                startHandshake()
            }
            stage = "HTTP"
            val out = sslSock.outputStream
            val req = "HEAD $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: Mozilla/5.0 (Linux; Android)\r\nConnection: close\r\n\r\n"
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()
            val reader = BufferedReader(InputStreamReader(sslSock.inputStream, Charsets.US_ASCII))
            val statusLine = reader.readLine() ?: ""
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
            val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull()
            if (code != null) {
                when {
                    code == 403 || code == 451 -> {
                        DiagCheckItem(id, label, "fail", "Геоблок / отказ (HTTP $code)", ms, "HTTP $code (региональный блок или антибот)")
                    }
                    geoNeedsOnline && !isOnline -> {
                        DiagCheckItem(id, label, "warn", "Нужен Онлайн (геоблок)", ms, "HTTP $code напрямую (без EU-моста сработает геоблок)")
                    }
                    else -> {
                        val st = if (code < 500) "ok" else "warn"
                        DiagCheckItem(id, label, st, "Открывается (${ms} мс, HTTP $code)", ms)
                    }
                }
            } else if (geoNeedsOnline && !isOnline) {
                DiagCheckItem(id, label, "warn", "Нужен Онлайн (геоблок)", ms, "TLS OK напрямую (без EU-моста сработает геоблок)")
            } else {
                DiagCheckItem(id, label, "ok", "TLS OK (${ms} мс)", ms, "empty HTTP status line")
            }
        } catch (e: Exception) {
            val ms = (System.currentTimeMillis() - t0).coerceAtLeast(1L)
            val reason = "$stage (${ms} мс): ${sanitizeErr(e)}"
            RuntimeStats.debug("[DEV-DIAG] $host fail: $reason")
            DiagCheckItem(id, label, "fail", "Нет ответа / блок", ms, reason)
        } finally {
            try { sslSock?.close() } catch (_: Exception) {}
            try { rawSock?.close() } catch (_: Exception) {}
        }
    }

    fun run(ctx: Context, cfg: BrasletConfig, appVersion: String): DiagnosticsReport {
        val state = RuntimeStats.state
        val isActive = state == RuntimeStats.STATE_ONLINE || state == RuntimeStats.STATE_LOCAL
        val isOnline = state == RuntimeStats.STATE_ONLINE
        val pool = Executors.newFixedThreadPool(10)
        val items = try {
            val fDns = pool.submit(Callable { checkDns("www.youtube.com") })
            val fDot = pool.submit(Callable { checkDot() })
            val fYt = pool.submit(Callable { checkHttps("youtube", "YouTube", "www.youtube.com", "/generate_204", isActive) })
            val fDc = pool.submit(Callable { checkHttps("discord", "Discord", "discord.com", "/api/v10/gateway", isActive) })
            val fTg = pool.submit(Callable { checkHttps("telegram", "Telegram (Cloudflare WSS)", "www.cloudflare.com", "/cdn-cgi/trace", isActive) })
            val fIg = pool.submit(Callable { checkHttps("instagram", "Instagram", "www.instagram.com", "/", isActive) })
            val fX = pool.submit(Callable { checkHttps("x", "X (Twitter)", "x.com", "/", isActive) })
            val fRt = pool.submit(Callable { checkHttps("rutracker", "RuTracker", "rutracker.org", "/forum/index.php", isActive) })
            val fPda = pool.submit(Callable { checkHttps("4pda", "4PDA", "4pda.to", "/", isActive) })
            val fSc = pool.submit(Callable { checkHttps("soundcloud", "SoundCloud", "soundcloud.com", "/", isActive) })
            val fSp = pool.submit(Callable { checkHttps("spotify", "Spotify", "open.spotify.com", "/", isActive, geoNeedsOnline = true, isOnline = isOnline) })
            val fGpt = pool.submit(Callable { checkHttps("chatgpt", "ChatGPT", "chatgpt.com", "/", isActive, geoNeedsOnline = true, isOnline = isOnline) })
            val fGem = pool.submit(Callable { checkHttps("gemini", "Gemini", "gemini.google.com", "/", isActive, geoNeedsOnline = true, isOnline = isOnline) })
            listOf(
                fDns.get(), fDot.get(), fYt.get(), fDc.get(), fTg.get(), fIg.get(),
                fX.get(), fRt.get(), fPda.get(), fSc.get(), fSp.get(), fGpt.get(), fGem.get(),
            )
        } finally {
            pool.shutdownNow()
        }

        val advice = mutableListOf<DiagAdvice>()

        if (!isActive) {
            advice.add(
                DiagAdvice(
                    "warn",
                    "Защита сейчас выключена. Включите QuicBraslet на главном экране и повторите диагностику."
                )
            )
        }

        val proxyHost = try { System.getProperty("http.proxyHost") } catch (_: Exception) { null }
        if (!proxyHost.isNullOrBlank()) {
            advice.add(
                DiagAdvice(
                    "fail",
                    "В настройках Wi-Fi включён прокси. Отключите его, иначе обход может не работать."
                )
            )
        }

        var pDnsSummary = "auto/off"
        try {
            val pDnsMode = Settings.Global.getString(ctx.contentResolver, "private_dns_mode")
            val pDnsHost = Settings.Global.getString(ctx.contentResolver, "private_dns_specifier")
            if (pDnsMode == "hostname" && !pDnsHost.isNullOrBlank()) {
                pDnsSummary = "hostname:$pDnsHost"
                advice.add(
                    DiagAdvice(
                        "warn",
                        "Включён Частный DNS Android ($pDnsHost). При ошибках DNS переведите его в «Авто», QuicBraslet сам шифрует DNS."
                    )
                )
            } else if (!pDnsMode.isNullOrBlank()) {
                pDnsSummary = pDnsMode
            }
        } catch (_: Exception) {
        }

        val dnsItem = items[0]
        if (dnsItem.status != "ok") {
            advice.add(
                DiagAdvice(
                    "warn",
                    "Провайдер блокирует или подменяет обычный DNS. При включённом QuicBraslet автоматически работает защищённый DoT/DoH."
                )
            )
        }

        val failedServices = items.drop(2).count { it.status == "fail" }
        if (isActive && failedServices > 0 && advice.isEmpty()) {
            advice.add(
                DiagAdvice(
                    "warn",
                    "Часть сервисов не ответила. Попробуйте запустить Evo-Engine в Настройках или переключить режим (Локальный / Онлайн)."
                )
            )
        }

        if (advice.isEmpty()) {
            advice.add(
                DiagAdvice(
                    "ok",
                    "Конфликтов в системе не найдено. Если приложение всё ещё не грузит, перезапустите его или проверьте, не включён ли прокси внутри него."
                )
            )
        }

        val nowStr = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val modeStr = when (state) {
            RuntimeStats.STATE_ONLINE -> "Онлайн"
            RuntimeStats.STATE_LOCAL -> "Локальный"
            else -> "Выключен"
        }
        val lines = mutableListOf(
            "QuicBraslet v$appVersion (Android ${Build.VERSION.RELEASE}) | $nowStr",
            "Режим: $modeStr | PrivateDNS: $pDnsSummary | WiFi-Proxy: ${if (proxyHost.isNullOrBlank()) "нет" else "ВКЛ"}",
            "Счётчики: Evo=${cfg.evoRecipes.size} | split=${RuntimeStats.localTcpSplits.get()} | quic_fb=${RuntimeStats.quicFallbacks.get()}",
            "--- Проверки ---",
        )
        for (it in items) {
            if (it.rawError.isNotBlank()) {
                lines.add("- ${it.label}: [${it.status.uppercase(Locale.US)}] ${it.detail} | причина: ${it.rawError}")
            } else {
                lines.add("- ${it.label}: [${it.status.uppercase(Locale.US)}] ${it.detail}")
            }
        }
        lines.add("--- Рекомендации ---")
        for (a in advice) {
            lines.add("* [${a.level.uppercase(Locale.US)}] ${a.text}")
        }

        val report = DiagnosticsReport(
            items = items,
            advice = advice,
            copyText = lines.joinToString("\n"),
            checkedAt = nowStr,
        )
        lastReport = report
        return report
    }
}
