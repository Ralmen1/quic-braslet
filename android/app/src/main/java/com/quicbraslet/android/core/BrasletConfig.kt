package com.quicbraslet.android.core

import android.content.Context

data class BrasletConfig(
    val mode: String = MODE_LOCAL,
    val euEndpoint: String = PUBLIC_EU_ENDPOINT,
    val mskEndpoint: String = "",
    val token: String = PUBLIC_QUIC_TOKEN,
    val useTls: Boolean = true,
    val enableChatGpt: Boolean = true,
    val enableClaude: Boolean = true,
    val enableInstagram: Boolean = true,
    val enableTelegram: Boolean = true,
    val enableDiscordTcp: Boolean = true,
    val enableBooksForums: Boolean = true,
    val extraDomains: List<String> = emptyList(),
    val debugMode: Boolean = false,
    val theme: String = THEME_LIGHT,
) {
    fun hasOnlineServer(): Boolean {
        val t = token.trim()
        return DomainRouter.parseEndpoint(euEndpoint) != null && t.length >= 8 && t.none { it.isWhitespace() }
    }

    fun isUsingPublicHelper(): Boolean {
        val ep = DomainRouter.parseEndpoint(euEndpoint)
        val pub = DomainRouter.parseEndpoint(PUBLIC_EU_ENDPOINT)
        return ep != null && ep == pub && token.trim() == PUBLIC_QUIC_TOKEN
    }

    fun effectiveSpkiPins(): List<String> {
        return if (isUsingPublicHelper()) PUBLIC_EU_SPKI_PINS else emptyList()
    }

    fun activeTcpBridgeDomains(): Set<String> {
        val out = LinkedHashSet<String>()
        if (enableChatGpt) out.addAll(SERVICE_CHATGPT)
        if (enableClaude) out.addAll(SERVICE_CLAUDE)
        if (enableChatGpt || enableClaude) out.addAll(SERVICE_AI_EXTRA)
        if (enableInstagram) out.addAll(SERVICE_INSTAGRAM)
        if (enableTelegram) out.addAll(SERVICE_TELEGRAM)
        if (enableDiscordTcp) out.addAll(SERVICE_DISCORD_TCP)
        if (enableBooksForums) {
            out.addAll(SERVICE_BOOKS_FORUMS)
            out.add("challenges.cloudflare.com")
        }
        out.addAll(SERVICE_GEO_UNBLOCK)
        for (raw in extraDomains) {
            val clean = raw.trim().lowercase().trimStart('.').trimEnd('.')
            if (clean.isNotEmpty()) out.add(clean)
        }
        return out
    }

    /** Domains allowed through the built-in public helper (respecting user service toggles). */
    fun activePublicAiDomains(): Set<String> {
        val out = LinkedHashSet<String>()
        if (enableChatGpt) out.addAll(SERVICE_CHATGPT)
        if (enableClaude) out.addAll(SERVICE_CLAUDE)
        if (enableChatGpt || enableClaude) out.addAll(SERVICE_AI_EXTRA)
        if (enableBooksForums) {
            out.addAll(SERVICE_BOOKS_FORUMS)
            out.add("challenges.cloudflare.com")
        }
        if (enableTelegram) out.add("telegra.ph")
        out.addAll(SERVICE_GEO_UNBLOCK)
        return out
    }

    companion object {
        const val MODE_LOCAL = "local"
        const val MODE_ONLINE = "online"
        const val THEME_LIGHT = "light"
        const val THEME_DARK = "dark"
        // Built-in community EU helper (strictly allowlisted light domains + 64KB/15s QUIC cap)
        const val PUBLIC_EU_ENDPOINT = "95.182.96.140:8443"
        const val PUBLIC_QUIC_TOKEN = "public-quic-braslet-2026"
        val PUBLIC_EU_SPKI_PINS = listOf(
            "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953"
        )
        private const val PREFS_NAME = "quic_braslet_prefs"

        val SERVICE_CHATGPT = listOf(
            "chatgpt.com", "openai.com", "oaistatic.com",
            "oaiusercontent.com", "cdn.auth0.com", "challenges.cloudflare.com"
        )
        val SERVICE_CLAUDE = listOf(
            "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "challenges.cloudflare.com"
        )
        val SERVICE_AI_EXTRA = listOf(
            "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.clients6.google.com", "proactivebackend-pa.googleapis.com",
            "grok.com", "x.ai", "perplexity.ai", "copilot.microsoft.com",
            "character.ai", "poe.com", "cursor.com"
        )
        val SERVICE_GEO_UNBLOCK = listOf(
            "deepl.com", "grammarly.com", "miro.com", "intel.com",
            "open.spotify.com", "spotify.com", "netflix.com", "canva.com",
            "notion.so", "proton.me", "protonmail.com",
            "web.whatsapp.com", "whatsapp.net",
            "7tv.app", "tuta.com", "hetzner.com", "zona.media"
        )
        val SERVICE_INSTAGRAM = listOf(
            "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "fbsbx.com"
        )
        val SERVICE_TELEGRAM = listOf(
            "telegram.org", "t.me", "tdesktop.com", "telegra.ph", "telesco.pe", "telegram.me"
        )
        val SERVICE_DISCORD_TCP = listOf(
            "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"
        )
        val SERVICE_BOOKS_FORUMS = listOf(
            "flibusta.is", "ntc.party", "rutor.info", "rutracker.org", "rutracker.cc", "rutracker.wiki", "nyaa.si"
        )

        fun load(context: Context): BrasletConfig {
            val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val mode = p.getString("mode", MODE_LOCAL) ?: MODE_LOCAL
            val extraRaw = p.getString("extra_domains", "") ?: ""
            val extra = extraRaw.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }
            val savedEu = (p.getString("eu_endpoint", "") ?: "").trim()
            val savedTok = (p.getString("token", "") ?: "").trim()
            // Auto-populate built-in public QUIC helper when no custom server is configured yet
            val eu = if (savedEu.isEmpty() && savedTok.isEmpty()) PUBLIC_EU_ENDPOINT else savedEu
            val tok = if (savedEu.isEmpty() && savedTok.isEmpty()) PUBLIC_QUIC_TOKEN else savedTok
            return BrasletConfig(
                mode = if (mode == MODE_ONLINE) MODE_ONLINE else MODE_LOCAL,
                euEndpoint = eu,
                mskEndpoint = (p.getString("msk_endpoint", "") ?: "").trim(),
                token = tok,
                useTls = p.getBoolean("use_tls", true),
                enableChatGpt = p.getBoolean("enable_chatgpt", true),
                enableClaude = p.getBoolean("enable_claude", true),
                enableInstagram = p.getBoolean("enable_instagram", true),
                enableTelegram = p.getBoolean("enable_telegram", true),
                enableDiscordTcp = p.getBoolean("enable_discord_tcp", true),
                enableBooksForums = p.getBoolean("enable_books_forums", true),
                extraDomains = extra,
                debugMode = p.getBoolean("debug_mode", false),
                theme = if (p.getString("theme", THEME_LIGHT) == THEME_DARK) THEME_DARK else THEME_LIGHT,
            )
        }

        fun save(context: Context, cfg: BrasletConfig) {
            val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            p.edit()
                .putString("mode", cfg.mode)
                .putString("eu_endpoint", cfg.euEndpoint.trim())
                .putString("msk_endpoint", cfg.mskEndpoint.trim())
                .putString("token", cfg.token.trim())
                .putBoolean("use_tls", cfg.useTls)
                .putBoolean("enable_chatgpt", cfg.enableChatGpt)
                .putBoolean("enable_claude", cfg.enableClaude)
                .putBoolean("enable_instagram", cfg.enableInstagram)
                .putBoolean("enable_telegram", cfg.enableTelegram)
                .putBoolean("enable_discord_tcp", cfg.enableDiscordTcp)
                .putBoolean("enable_books_forums", cfg.enableBooksForums)
                .putString("extra_domains", cfg.extraDomains.joinToString(", "))
                .putBoolean("debug_mode", cfg.debugMode)
                .putString("theme", cfg.theme)
                .apply()
        }
    }
}

object DomainRouter {
    val BRASLET_QUIC_SUFFIXES = listOf(
        "rutracker.org", "rutracker.cc", "rutracker.wiki",
        "youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
        "yt3.googleusercontent.com", "youtubei.googleapis.com", "jnn-pa.googleapis.com",
        "googlevideo.com",
        "cdn.discordapp.com", "media.discordapp.net",
        "images-ext-1.discordapp.net", "images-ext-2.discordapp.net",
        "x.com", "twitter.com", "twimg.com"
    )

    val GOOGLE_ANYCAST_SUFFIXES = listOf(
        "youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
        "googleusercontent.com", "gstatic.com", "googleapis.com", "google.com"
    )

    val GEO_FORCE_RELAY_ONLY_SUFFIXES = listOf(
        "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "challenges.cloudflare.com",
        "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "cdn.auth0.com",
        "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com", "proactivebackend-pa.googleapis.com",
        "grok.com", "x.ai", "instagram.com"
    )

    val RU_EXCLUDE_SUFFIXES = listOf(
        ".ru", ".su", ".xn--p1ai", ".by",
        "yandex.com", "yandex.net", "vk.com", "vk.me", "vkuservideo.net",
        "userapi.com", "ok.ru", "mail.ru", "sberbank.ru", "gosuslugi.ru",
        "ozon.ru", "wildberries.ru", "tbank.ru", "avito.ru", "kinopoisk.ru", "2gis.ru"
    )

    val GOOGLE_SEARCH_SKIP = setOf(
        "www.google.com", "google.com", "clients1.google.com", "clients2.google.com"
    )

    // Unblocked streaming/CDN domains (Twitch video/chat/CDN) that run fastest 100% natively without DPI split
    val DIRECT_PASSTHROUGH_SUFFIXES = listOf(
        "twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "live-video.net"
    )

    // Meta Proxygen/Fizz drops Android Linux MSG_OOB urgent bytes -> use clean 2-record TLS split without OOB
    val META_NO_OOB_SUFFIXES = listOf(
        "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
        "threads.net", "whatsapp.com", "meta.com"
    )

    // Russian bank, government & marketplace apps excluded from VpnService automatically
    val BYPASS_ANDROID_PACKAGES = listOf(
        "ru.sberbankmobile",
        "com.idamob.tinkoff.android",
        "ru.vtb24.mobilebanking.android",
        "ru.alfabank.mobile.android",
        "ru.rostel",
        "ru.ozon.app.android",
        "com.wildberries.ru",
        "ru.yandex.taxi",
        "ru.yandex.yandexmaps",
        "com.vkontakte.android",
        "com.avito.android"
    )

    fun domainMatches(host: String, suffixes: Collection<String>): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        for (s in suffixes) {
            if (s.startsWith(".")) {
                if (h.endsWith(s)) return true
            } else if (h == s || h.endsWith(".$s")) {
                return true
            }
        }
        return false
    }

    fun isRuExcluded(host: String): Boolean = domainMatches(host, RU_EXCLUDE_SUFFIXES)

    fun isBrasletDomain(host: String): Boolean = !isRuExcluded(host) && domainMatches(host, BRASLET_QUIC_SUFFIXES)

    fun isTcpBridgeDomain(host: String, activeTcpDomains: Set<String>): Boolean {
        if (isRuExcluded(host) || isBrasletDomain(host)) return false
        return domainMatches(host, activeTcpDomains)
    }

    fun isManagedDomain(host: String, activeTcpDomains: Set<String>): Boolean {
        return isBrasletDomain(host) || isTcpBridgeDomain(host, activeTcpDomains)
    }

    fun isLocalTcpBypass(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty() || isRuExcluded(h) || h in GOOGLE_SEARCH_SKIP || domainMatches(h, DIRECT_PASSTHROUGH_SUFFIXES)) return false
        return true
    }

    fun isNoOobTlsSplit(host: String): Boolean = domainMatches(host, META_NO_OOB_SUFFIXES)

    fun isGoogleAnycast(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return domainMatches(h, GOOGLE_ANYCAST_SUFFIXES) && !h.contains("googlevideo.com")
    }

    fun isPostHeaderVideo(host: String): Boolean = domainMatches(host, listOf("googlevideo.com"))

    fun isForceRelayOnly(host: String): Boolean = domainMatches(host, GEO_FORCE_RELAY_ONLY_SUFFIXES)

    /** Match official Telegram Messenger IPv4 datacenter CIDRs (excluding HTTPS-only web hosts telegra.ph & t.me/telegram.org). */
    fun isTelegramDcIp(ip: String): Boolean {
        if (ip == "149.154.164.13" || ip == "149.154.167.99") return false
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        if (a == 149 && b == 154 && c in 160..175) return true
        if (a == 91 && b == 108 && (c in 4..23 || c in 56..59)) return true
        if (a == 95 && b == 161 && c in 64..79) return true
        return false
    }

    /** Match official Telegram Messenger IPv6 datacenter prefixes (2001:67c:4e8::/48, 2001:b28:f23*::/48, 2a0a:f280::/32). */
    fun isTelegramDcIpv6(ip: String): Boolean {
        val clean = ip.lowercase().substringBefore("%")
        val groups = clean.split(":")
        if (groups.size < 3) return false
        val g0 = groups[0].trimStart('0').ifEmpty { "0" }
        val g1 = groups[1].trimStart('0').ifEmpty { "0" }
        val g2 = groups[2].trimStart('0').ifEmpty { "0" }
        if (g0 == "2001" && g1 == "67c" && g2 == "4e8") return true
        if (g0 == "2001" && g1 == "b28" && g2.startsWith("f23")) return true
        if (g0 == "2a0a" && g1 == "f280") return true
        return false
    }

    fun parseEndpoint(raw: String, defaultPort: Int = 8443): Pair<String, Int>? {
        var s = raw.trim()
        if (s.isEmpty() || s.any { it.isWhitespace() }) return null
        val schemeIdx = s.indexOf("://")
        if (schemeIdx >= 0) s = s.substring(schemeIdx + 3)
        s = s.substringBefore("/").trim()
        if (s.isEmpty()) return null

        // Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:8443
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end < 2) return null
            val host = s.substring(1, end).trim()
            if (!host.contains(':')) return null
            val rest = s.substring(end + 1)
            if (rest.isEmpty()) return host to defaultPort
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            return if (port in 1..65535) host to port else null
        }

        // Bare IPv6 address (contains multiple colons)
        if (s.count { it == ':' } > 1) {
            return if (s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
                s to defaultPort
            } else {
                null
            }
        }

        val colonIdx = s.lastIndexOf(':')
        if (colonIdx > 0) {
            val host = s.substring(0, colonIdx).trim()
            val port = s.substring(colonIdx + 1).toIntOrNull() ?: return null
            if (host.isEmpty() || port !in 1..65535) return null
            return host to port
        }
        return s to defaultPort
    }
}
