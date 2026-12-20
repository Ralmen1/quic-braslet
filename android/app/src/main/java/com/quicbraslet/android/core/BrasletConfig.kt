package com.quicbraslet.android.core

import android.content.Context
import java.util.Locale
import java.util.UUID

data class RingPaletteSpec(
    val key: String,
    val labelRu: String,
    val darkHex: String,
    val lightHex: String,
)

data class ServerProfile(
    val id: String,
    val name: String,
    val euEndpoint: String,
    val mskEndpoint: String = "",
    val token: String = "",
    val useTls: Boolean = true,
    val serverSpkiPin: String = "",
    val builtin: Boolean = false,
    val routeAllApps: Boolean = false,
    val enableChatGpt: Boolean = true,
    val enableClaude: Boolean = true,
    val enableInstagram: Boolean = true,
    val enableTelegram: Boolean = true,
    val enableDiscordTcp: Boolean = true,
    val enableBooksForums: Boolean = true,
    val enableSupercell: Boolean = true,
    val extraDomains: List<String> = emptyList(),
) {
    fun isValid(): Boolean {
        val eu = DomainRouter.parseEndpoint(euEndpoint) ?: return false
        if (mskEndpoint.isNotBlank()) {
            val msk = DomainRouter.parseEndpoint(mskEndpoint) ?: return false
            if (msk == eu) return false
        }
        val t = token.trim()
        return t.length >= 8 && BrasletConfig.isValidTokenChars(t)
    }

    fun effectiveSpkiPins(): List<String> {
        if (builtin || BrasletConfig.isPublicEndpointAndToken(euEndpoint, token)) {
            return BrasletConfig.PUBLIC_EU_SPKI_PINS
        }
        val clean = serverSpkiPin.trim().lowercase().replace(":", "")
        return if (BrasletConfig.isValidSpkiPin(clean)) listOf(clean) else emptyList()
    }

    fun effectiveUseTls(): Boolean {
        return if (builtin || effectiveSpkiPins().isNotEmpty()) true else useTls
    }

    fun toShareUri(): String {
        require(!builtin) { "Встроенный EU-профиль нельзя экспортировать ссылкой." }
        val eu = euEndpoint.trim()
        val tok = token.trim()
        val ep = DomainRouter.parseEndpoint(eu)
            ?: throw IllegalArgumentException("Некорректный адрес сервера.")
        require(tok.length >= 8 && BrasletConfig.isValidTokenChars(tok)) { "Токен должен быть не короче 8 символов без пробелов." }
        val enc = { v: String -> java.net.URLEncoder.encode(v, "UTF-8").replace("+", "%20") }
        val parts = ArrayList<String>(7)
        parts.add("eu=${enc("${ep.first}:${ep.second}")}")
        parts.add("token=${enc(tok)}")
        val cleanName = name.trim().take(40)
        if (cleanName.isNotEmpty()) parts.add("name=${enc(cleanName)}")
        parts.add("tls=${if (effectiveUseTls()) "1" else "0"}")
        val pin = serverSpkiPin.trim().lowercase().replace(":", "")
        if (pin.isNotEmpty()) {
            require(BrasletConfig.isValidSpkiPin(pin)) { "Некорректный SPKI-пин (64 hex-символа)." }
            parts.add("pin=$pin")
        }
        val msk = mskEndpoint.trim()
        val mep = if (msk.isNotEmpty()) DomainRouter.parseEndpoint(msk) else null
        if (mep != null && mep != ep) {
            parts.add("msk=${enc("${mep.first}:${mep.second}")}")
        }
        if (routeAllApps) parts.add("all=1")
        return "${BrasletConfig.PROFILE_URI_SCHEME}://v1?${parts.joinToString("&")}"
    }

    fun enabledServiceCount(): Int {
        if (builtin) return 6
        var c = 0
        if (enableChatGpt) c++
        if (enableClaude) c++
        if (enableInstagram) c++
        if (enableTelegram) c++
        if (enableDiscordTcp) c++
        if (enableBooksForums) c++
        if (enableSupercell) c++
        return c
    }
}

data class BrasletConfig(
    val mode: String = MODE_LOCAL,
    val euEndpoint: String = PUBLIC_EU_ENDPOINT,
    val mskEndpoint: String = "",
    val token: String = PUBLIC_QUIC_TOKEN,
    val useTls: Boolean = true,
    val serverSpkiPin: String = "",
    val enableChatGpt: Boolean = true,
    val enableClaude: Boolean = true,
    val enableInstagram: Boolean = true,
    val enableTelegram: Boolean = true,
    val enableDiscordTcp: Boolean = true,
    val enableBooksForums: Boolean = true,
    val enableSupercell: Boolean = false,
    val extraDomains: List<String> = emptyList(),
    val routeAllApps: Boolean = false,
    val debugMode: Boolean = false,
    val betaUpdates: Boolean = false,
    val theme: String = THEME_DARK,
    // v2 multi-profile & Swiss Minimal 2.0 UI settings
    val configVersion: Int = CONFIG_VERSION,
    val profiles: List<ServerProfile> = listOf(makeBuiltinEuProfile()),
    val activeProfileId: String = BUILTIN_EU_PROFILE_ID,
    val ringColor: String = "emerald",
    val ringWidth: Int = 3,
    val ringPeriodSec: Int = 50,
    val ringAnimate: Boolean = true,
    val ringGlow: Boolean = true,
    val showTimer: Boolean = true,
    val showMetrics: Boolean = true,
    val notifyConnect: Boolean = true,
    val notifyDisconnect: Boolean = true,
    val notifyModeChange: Boolean = true,
    // v2.0.0 Evo-Engine, DNS-Ignition & Cloudflare Geo-Sticky settings
    val evoRecipes: Map<String, String> = emptyMap(),
    val dnsIgnitionEnabled: Boolean = true,
    val cfGeoStickyEnabled: Boolean = true,
) {
    fun withEvoRecipe(key: String, code: String): BrasletConfig {
        val cleanKey = key.trim().lowercase(Locale.ROOT)
        if (cleanKey.isEmpty()) return this
        val next = LinkedHashMap(evoRecipes)
        val cleanCode = code.trim()
        if (cleanCode.isEmpty()) next.remove(cleanKey) else next[cleanKey] = cleanCode
        return copy(evoRecipes = next)
    }

    fun resolveEvoRecipe(family: String, networkKey: String? = null): String? {
        val fam = family.trim().lowercase(Locale.ROOT)
        if (!networkKey.isNullOrBlank()) {
            evoRecipes["${networkKey.trim().lowercase(Locale.ROOT)}:$fam"]?.let { return it }
        }
        return evoRecipes[fam]
    }
    fun activeProfile(): ServerProfile {
        return profiles.firstOrNull { it.id == activeProfileId } ?: profiles.firstOrNull() ?: makeBuiltinEuProfile()
    }

    fun getProfile(id: String): ServerProfile? = profiles.firstOrNull { it.id == id }

    fun withSelectedProfile(id: String): BrasletConfig {
        val p = getProfile(id) ?: return this
        return if (p.builtin) {
            copy(
                activeProfileId = p.id,
                euEndpoint = p.euEndpoint,
                mskEndpoint = p.mskEndpoint,
                token = p.token,
                useTls = p.effectiveUseTls(),
                serverSpkiPin = "",
                routeAllApps = false,
                enableChatGpt = true,
                enableClaude = true,
                enableInstagram = true,
                enableTelegram = true,
                enableDiscordTcp = true,
                enableBooksForums = true,
                enableSupercell = false,
                extraDomains = emptyList(),
            )
        } else {
            copy(
                activeProfileId = p.id,
                euEndpoint = p.euEndpoint,
                mskEndpoint = p.mskEndpoint,
                token = p.token,
                useTls = p.effectiveUseTls(),
                serverSpkiPin = p.serverSpkiPin,
                routeAllApps = p.routeAllApps,
                enableChatGpt = p.enableChatGpt,
                enableClaude = p.enableClaude,
                enableInstagram = p.enableInstagram,
                enableTelegram = p.enableTelegram,
                enableDiscordTcp = p.enableDiscordTcp,
                enableBooksForums = p.enableBooksForums,
                enableSupercell = p.enableSupercell,
                extraDomains = p.extraDomains,
            )
        }
    }

    fun withUpdatedActiveProfileServices(
        routeAllApps: Boolean,
        enableChatGpt: Boolean,
        enableClaude: Boolean,
        enableInstagram: Boolean,
        enableTelegram: Boolean,
        enableDiscordTcp: Boolean,
        enableBooksForums: Boolean,
        extraDomains: List<String>,
        enableSupercell: Boolean = activeProfile().enableSupercell,
    ): BrasletConfig {
        val p = activeProfile()
        if (p.builtin || isUsingPublicHelper()) return this
        val updatedProf = p.copy(
            routeAllApps = routeAllApps,
            enableChatGpt = enableChatGpt,
            enableClaude = enableClaude,
            enableInstagram = enableInstagram,
            enableTelegram = enableTelegram,
            enableDiscordTcp = enableDiscordTcp,
            enableBooksForums = enableBooksForums,
            enableSupercell = enableSupercell,
            extraDomains = extraDomains,
        )
        return withUpsertedProfile(updatedProf)
    }

    fun servicesSummaryText(): String {
        val p = activeProfile()
        if (p.builtin || isUsingPublicHelper()) {
            return "${p.name} · фиксированный список"
        }
        if (p.routeAllApps) {
            return "${p.name} · Все сайты и приложения"
        }
        return "${p.name} · Группы ${p.enabledServiceCount()} из 7 · Домены ${p.extraDomains.size}"
    }

    fun withUpsertedProfile(prof: ServerProfile): BrasletConfig {
        if (prof.builtin || prof.id == BUILTIN_EU_PROFILE_ID) return this
        val clean = prof.copy(
            id = prof.id.trim().ifEmpty { "srv_${UUID.randomUUID().toString().take(8)}" },
            name = prof.name.trim(),
            euEndpoint = prof.euEndpoint.trim(),
            mskEndpoint = prof.mskEndpoint.trim(),
            token = prof.token.trim(),
            serverSpkiPin = prof.serverSpkiPin.trim().lowercase().replace(":", ""),
            builtin = false,
        )
        val list = ensureBuiltinFirst(profiles).toMutableList()
        val idx = list.indexOfFirst { it.id == clean.id }
        if (idx >= 0) list[idx] = clean else list.add(clean)
        val updated = copy(profiles = list)
        return updated.withSelectedProfile(updated.activeProfileId)
    }

    fun withDeletedProfile(id: String, fallbackId: String = BUILTIN_EU_PROFILE_ID): BrasletConfig {
        if (id == BUILTIN_EU_PROFILE_ID) return this
        val list = ensureBuiltinFirst(profiles.filterNot { it.id == id })
        val nextActive = if (activeProfileId == id) {
            if (list.any { it.id == fallbackId }) fallbackId else BUILTIN_EU_PROFILE_ID
        } else {
            activeProfileId
        }
        return copy(profiles = list, activeProfileId = nextActive).withSelectedProfile(nextActive)
    }

    fun allCustomSecrets(): List<String> {
        val out = LinkedHashSet<String>()
        for (p in profiles) {
            val t = p.token.trim()
            if (t.isNotEmpty() && t != PUBLIC_QUIC_TOKEN) out.add(t)
        }
        val cur = token.trim()
        if (cur.isNotEmpty() && cur != PUBLIC_QUIC_TOKEN) out.add(cur)
        return out.toList()
    }

    fun enabledServiceCount(): Int {
        var c = 0
        if (enableChatGpt) c++
        if (enableClaude) c++
        if (enableInstagram) c++
        if (enableTelegram) c++
        if (enableDiscordTcp) c++
        if (enableBooksForums) c++
        if (enableSupercell) c++
        return c
    }

    fun hasOnlineServer(): Boolean {
        val t = token.trim()
        return DomainRouter.parseEndpoint(euEndpoint) != null && t.length >= 8 && isValidTokenChars(t)
    }

    fun isUsingPublicHelper(): Boolean {
        return isPublicEndpointAndToken(euEndpoint, token)
    }

    fun effectiveSpkiPins(): List<String> {
        if (isUsingPublicHelper()) return PUBLIC_EU_SPKI_PINS
        val clean = serverSpkiPin.trim().lowercase().replace(":", "")
        return if (isValidSpkiPin(clean)) listOf(clean) else emptyList()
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
        if (enableSupercell) out.addAll(SERVICE_SUPERCELL)
        out.addAll(SERVICE_GEO_UNBLOCK)
        for (raw in extraDomains) {
            val clean = raw.trim().lowercase().trimStart('.').trimEnd('.')
            if (clean.isNotEmpty()) out.add(clean)
        }
        return out
    }

    /** Fixed domain allowlist served by the built-in public helper (read-only). */
    fun activePublicAiDomains(): Set<String> {
        val out = LinkedHashSet<String>()
        out.addAll(SERVICE_CHATGPT)
        out.addAll(SERVICE_CLAUDE)
        out.addAll(SERVICE_AI_EXTRA)
        out.addAll(SERVICE_BOOKS_FORUMS)
        out.add("challenges.cloudflare.com")
        out.add("telegra.ph")
        out.addAll(SERVICE_GEO_UNBLOCK)
        return out
    }

    /** Domains allowed as last-resort BRIDGE-FALLBACK on public helper if local TCP + failover fail. */
    fun activePublicFallbackDomains(): Set<String> {
        val out = LinkedHashSet<String>(activePublicAiDomains())
        out.add("youtubei.googleapis.com")
        return out
    }

    companion object {
        const val CONFIG_VERSION = 2
        const val MODE_LOCAL = "local"
        const val MODE_ONLINE = "online"
        const val THEME_LIGHT = "light"
        const val THEME_DARK = "dark"
        const val BUILTIN_EU_PROFILE_ID = "builtin_eu"
        const val BUILTIN_EU_PROFILE_NAME = "Встроенный EU"

        // Built-in community EU helper (strictly allowlisted light domains + 64KB/15s QUIC cap)
        const val PUBLIC_EU_ENDPOINT = "95.182.96.140:8443"
        const val PUBLIC_QUIC_TOKEN = "public-quic-braslet-2026"
        val PUBLIC_EU_SPKI_PINS = listOf(
            "dcecdc44f7d1ad52b6efa16f44519d73f88e14bb08620e899e2ac3b983d08953"
        )
        private const val PREFS_NAME = "quic_braslet_prefs"
        private val DOMAIN_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
        private val AUTH_SECRET_REGEX = Regex("(AUTH\\s+)(\\S+)", RegexOption.IGNORE_CASE)
        private val KSGCM_SECRET_REGEX = Regex("ksgcm:[A-Za-z0-9+/=_-]+")
        private val URI_TOKEN_REGEX = Regex("([?&]token=)([^&\\s]+)", RegexOption.IGNORE_CASE)
        private val SPKI_PIN_REGEX = Regex("^[0-9a-f]{64}$")
        const val PROFILE_URI_SCHEME = "quicbraslet"

        fun isValidTokenChars(tok: String): Boolean =
            tok.none { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }

        fun isValidSpkiPin(raw: String): Boolean {
            val clean = raw.trim().lowercase().replace(":", "")
            return SPKI_PIN_REGEX.matches(clean)
        }

        val RING_PALETTES = listOf(
            RingPaletteSpec("emerald", "Изумруд", "#00DF9A", "#00845E"),
            RingPaletteSpec("azure", "Лазурь", "#38BDF8", "#0284C7"),
            RingPaletteSpec("lilac", "Сирень", "#A78BFA", "#7C3AED"),
            RingPaletteSpec("rose", "Роза", "#FB7185", "#E11D48"),
            RingPaletteSpec("amber", "Янтарь", "#FBBF24", "#D97706"),
        )

        fun paletteFor(key: String): RingPaletteSpec =
            RING_PALETTES.firstOrNull { it.key == key } ?: RING_PALETTES[0]

        fun makeBuiltinEuProfile(): ServerProfile = ServerProfile(
            id = BUILTIN_EU_PROFILE_ID,
            name = BUILTIN_EU_PROFILE_NAME,
            euEndpoint = PUBLIC_EU_ENDPOINT,
            mskEndpoint = "",
            token = PUBLIC_QUIC_TOKEN,
            useTls = true,
            builtin = true,
            routeAllApps = false,
            enableChatGpt = true,
            enableClaude = true,
            enableInstagram = true,
            enableTelegram = true,
            enableDiscordTcp = true,
            enableBooksForums = true,
            enableSupercell = false,
            extraDomains = emptyList(),
        )

        fun isPublicEndpointAndToken(euEndpoint: String, token: String): Boolean {
            val ep = DomainRouter.parseEndpoint(euEndpoint)
            val pub = DomainRouter.parseEndpoint(PUBLIC_EU_ENDPOINT)
            return ep != null && ep == pub && token.trim() == PUBLIC_QUIC_TOKEN
        }

        private fun ensureBuiltinFirst(list: List<ServerProfile>): List<ServerProfile> {
            val out = ArrayList<ServerProfile>(list.size + 1)
            out.add(makeBuiltinEuProfile())
            val seen = HashSet<String>()
            seen.add(BUILTIN_EU_PROFILE_ID)
            for (p in list) {
                if (p.builtin || p.id == BUILTIN_EU_PROFILE_ID) continue
                val pid = p.id.trim().ifEmpty { "srv_${UUID.randomUUID().toString().take(8)}" }
                if (seen.add(pid)) {
                    out.add(p.copy(id = pid, builtin = false))
                }
            }
            return out
        }

        fun validateProfileDraft(
            name: String,
            euRaw: String,
            mskRaw: String,
            tokenInput: String,
            existingProfiles: List<ServerProfile>,
            editingId: String? = null,
            existingToken: String = "",
            builtin: Boolean = false,
        ): Map<String, String> {
            val errs = LinkedHashMap<String, String>()
            if (builtin) {
                errs["name"] = "Встроенный профиль нельзя редактировать."
                return errs
            }
            val cleanName = name.trim()
            when {
                cleanName.isEmpty() -> errs["name"] = "Укажи название профиля."
                cleanName.length > 40 -> errs["name"] = "Название слишком длинное (до 40 символов)."
                existingProfiles.any { it.id != editingId && it.name.trim().equals(cleanName, ignoreCase = true) } ->
                    errs["name"] = "Профиль с таким именем уже существует."
            }
            val euEp = DomainRouter.parseEndpoint(euRaw)
            if (euRaw.trim().isEmpty()) {
                errs["euEndpoint"] = "Укажи адрес основного сервера."
            } else if (euEp == null) {
                errs["euEndpoint"] = "Неверный формат адреса или порт вне диапазона 1-65535."
            }
            val mskClean = mskRaw.trim()
            if (mskClean.isNotEmpty()) {
                val mskEp = DomainRouter.parseEndpoint(mskClean)
                if (mskEp == null) {
                    errs["mskEndpoint"] = "Неверный формат доп. адреса или порт вне 1-65535."
                } else if (euEp != null && mskEp == euEp) {
                    errs["mskEndpoint"] = "Дополнительный сервер не должен совпадать с основным."
                }
            }
            val tok = tokenInput.trim()
            val effective = if (tok.isEmpty() && editingId != null && existingToken.isNotBlank()) {
                existingToken.trim()
            } else {
                tok
            }
            if (effective.length < 8) {
                errs["token"] = "Токен должен быть не короче 8 символов."
            } else if (!isValidTokenChars(effective)) {
                errs["token"] = "Токен не должен содержать пробелы."
            }
            return errs
        }

        fun normalizeCustomDomains(raw: String): Pair<List<String>, List<String>> {
            val valid = ArrayList<String>()
            val invalid = ArrayList<String>()
            val seen = HashSet<String>()
            for (chunk in raw.split(',', ';', '\n', '\r', ' ', '\t')) {
                val trimmed = chunk.trim()
                if (trimmed.isEmpty()) continue
                var item = trimmed.lowercase(Locale.ROOT)
                val schemeIdx = item.indexOf("://")
                if (schemeIdx >= 0) item = item.substring(schemeIdx + 3)
                item = item.substringBefore('/').substringBefore(':').trim().trimStart('.').trimEnd('.')
                if (item.startsWith("*.")) item = item.substring(2)
                if (item.isEmpty() || item.length > 253 || !DOMAIN_REGEX.matches(item)) {
                    invalid.add(trimmed)
                } else if (seen.add(item)) {
                    valid.add(item)
                }
            }
            return valid to invalid
        }

        fun redactSecrets(text: String, extraSecrets: Collection<String> = emptyList()): String {
            var out = AUTH_SECRET_REGEX.replace(text, "$1[СКРЫТО]")
            out = KSGCM_SECRET_REGEX.replace(out, "ksgcm:[СКРЫТО]")
            out = URI_TOKEN_REGEX.replace(out, "$1[СКРЫТО]")
            for (sec in extraSecrets) {
                val s = sec.trim()
                if (s.length >= 6 && s != PUBLIC_QUIC_TOKEN && out.contains(s)) {
                    out = out.replace(s, "[СКРЫТО]")
                }
            }
            return out
        }

        /**
         * Parse and validate a portable `quicbraslet://v1?...` profile invite URI (JVM-safe, no android.net.Uri needed).
         */
        fun parseProfileUri(raw: String): Pair<ServerProfile?, String> {
            val text = raw.trim()
            if (text.isEmpty()) return null to "Вставь ссылку вида quicbraslet://v1?eu=...&token=..."
            if (text.length > 2048) return null to "Ссылка слишком длинная."
            val schemeSep = text.indexOf("://")
            if (schemeSep <= 0 || !text.substring(0, schemeSep).equals(PROFILE_URI_SCHEME, ignoreCase = true)) {
                return null to "Неверный формат ссылки (должна начинаться с quicbraslet://)."
            }
            val afterScheme = text.substring(schemeSep + 3)
            val qIdx = afterScheme.indexOf('?')
            if (qIdx < 0) return null to "В ссылке отсутствуют параметры подключения."
            val hostVer = afterScheme.substring(0, qIdx).substringBefore('/').trim().lowercase()
            if (hostVer !in setOf("v1", "import", "profile", "")) {
                return null to "Неподдерживаемая версия ссылки: $hostVer"
            }
            val queryStr = afterScheme.substring(qIdx + 1).substringBefore('#')
            val params = LinkedHashMap<String, String>()
            for (pair in queryStr.split('&')) {
                if (pair.isEmpty()) continue
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val k = pair.substring(0, eq).trim().lowercase()
                val rawV = pair.substring(eq + 1)
                val v = try {
                    java.net.URLDecoder.decode(rawV, "UTF-8")
                } catch (_: Exception) {
                    return null to "Некорректная кодировка параметров ссылки."
                }
                if (k !in params) params[k] = v
            }
            val eu = (params["eu"] ?: "").trim()
            val tok = (params["token"] ?: "").trim()
            val name = (params["name"] ?: "").trim().take(40)
            val tlsRaw = (params["tls"] ?: "1").trim().lowercase()
            val pin = (params["pin"] ?: "").trim().lowercase().replace(":", "")
            val msk = (params["msk"] ?: "").trim()
            val allRaw = (params["all"] ?: "0").trim().lowercase()

            val ep = DomainRouter.parseEndpoint(eu)
                ?: return null to "В ссылке некорректный адрес сервера (eu)."
            if (tok.length < 8 || !isValidTokenChars(tok)) {
                return null to "В ссылке некорректный токен (минимум 8 символов без пробелов)."
            }
            if (pin.isNotEmpty() && !isValidSpkiPin(pin)) {
                return null to "В ссылке некорректный SPKI-пин (должно быть 64 hex-символа)."
            }
            val mep = if (msk.isNotEmpty()) {
                val parsedMsk = DomainRouter.parseEndpoint(msk)
                if (parsedMsk == null || parsedMsk == ep) {
                    return null to "В ссылке некорректный резервный адрес (msk)."
                }
                parsedMsk
            } else {
                null
            }
            if (isPublicEndpointAndToken(eu, tok)) {
                return null to "Это встроенный публичный EU-сервер, он уже есть в списке."
            }
            val useTls = if (pin.isNotEmpty()) true else tlsRaw !in setOf("0", "false", "no", "off")
            val routeAll = allRaw in setOf("1", "true", "yes", "on")
            val id = "srv_${java.util.UUID.randomUUID().toString().replace("-", "").take(8)}"
            val prof = ServerProfile(
                id = id,
                name = name.ifEmpty { ep.first },
                euEndpoint = "${ep.first}:${ep.second}",
                mskEndpoint = if (mep != null) "${mep.first}:${mep.second}" else "",
                token = tok,
                useTls = useTls,
                serverSpkiPin = pin,
                builtin = false,
                routeAllApps = routeAll,
            )
            return prof to ""
        }

        /** Pure-Kotlin idempotent v1 -> v2 migration helper (tested directly on JVM!). */
        fun migrateLegacyToV2(
            legacyEu: String,
            legacyMsk: String,
            legacyToken: String,
            legacyUseTls: Boolean,
        ): Pair<List<ServerProfile>, String> {
            val eu = legacyEu.trim()
            val msk = legacyMsk.trim()
            val tok = legacyToken.trim()
            val list = ArrayList<ServerProfile>()
            list.add(makeBuiltinEuProfile())
            return if ((eu.isNotEmpty() || tok.isNotEmpty() || msk.isNotEmpty()) && !isPublicEndpointAndToken(eu, tok)) {
                val migrated = ServerProfile(
                    id = "migrated_v1",
                    name = "Мой сервер",
                    euEndpoint = eu,
                    mskEndpoint = msk,
                    token = tok,
                    useTls = legacyUseTls,
                    builtin = false,
                )
                list.add(migrated)
                list to migrated.id
            } else {
                list to BUILTIN_EU_PROFILE_ID
            }
        }

        /** Pure-Kotlin profiles JSON serializer (encrypted tokens handled by caller). */
        fun serializeProfiles(profiles: List<ServerProfile>, encryptToken: (String) -> String = { it }): String {
            val sb = StringBuilder("[")
            var first = true
            for (p in profiles) {
                if (p.builtin || p.id == BUILTIN_EU_PROFILE_ID) continue
                if (!first) sb.append(',')
                first = false
                sb.append('{')
                sb.append("\"id\":\"").append(jsonEsc(p.id)).append("\",")
                sb.append("\"name\":\"").append(jsonEsc(p.name)).append("\",")
                sb.append("\"eu\":\"").append(jsonEsc(p.euEndpoint)).append("\",")
                sb.append("\"msk\":\"").append(jsonEsc(p.mskEndpoint)).append("\",")
                sb.append("\"tok\":\"").append(jsonEsc(encryptToken(p.token))).append("\",")
                sb.append("\"tls\":").append(if (p.useTls) "true" else "false").append(',')
                if (p.serverSpkiPin.isNotBlank()) {
                    sb.append("\"pin\":\"").append(jsonEsc(p.serverSpkiPin.trim().lowercase().replace(":", ""))).append("\",")
                }
                sb.append("\"all\":").append(if (p.routeAllApps) "true" else "false").append(',')
                sb.append("\"gpt\":").append(if (p.enableChatGpt) "true" else "false").append(',')
                sb.append("\"cld\":").append(if (p.enableClaude) "true" else "false").append(',')
                sb.append("\"ig\":").append(if (p.enableInstagram) "true" else "false").append(',')
                sb.append("\"tg\":").append(if (p.enableTelegram) "true" else "false").append(',')
                sb.append("\"disc\":").append(if (p.enableDiscordTcp) "true" else "false").append(',')
                sb.append("\"bk\":").append(if (p.enableBooksForums) "true" else "false").append(',')
                sb.append("\"sc\":").append(if (p.enableSupercell) "true" else "false").append(',')
                sb.append("\"doms\":\"").append(jsonEsc(p.extraDomains.joinToString(","))).append('"')
                sb.append('}')
            }
            sb.append(']')
            return sb.toString()
        }

        /** Pure-Kotlin profiles JSON parser; returns null on corrupt JSON so caller refuses overwrite. */
        fun parseProfiles(json: String, decryptToken: (String) -> String = { it }): List<ServerProfile>? {
            val trimmed = json.trim()
            if (trimmed.isEmpty() || trimmed == "[]") return listOf(makeBuiltinEuProfile())
            if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return null
            val out = ArrayList<ServerProfile>()
            out.add(makeBuiltinEuProfile())
            val seen = HashSet<String>()
            seen.add(BUILTIN_EU_PROFILE_ID)
            var i = 1
            while (i < trimmed.length) {
                while (i < trimmed.length && (trimmed[i].isWhitespace() || trimmed[i] == ',')) i++
                if (i >= trimmed.length || trimmed[i] == ']') break
                if (trimmed[i] != '{') return null
                val end = findMatchingBrace(trimmed, i)
                if (end < 0) return null
                val obj = trimmed.substring(i, end + 1)
                val id = extractJsonStr(obj, "id") ?: return null
                val name = extractJsonStr(obj, "name") ?: "Сервер"
                val eu = extractJsonStr(obj, "eu") ?: ""
                val msk = extractJsonStr(obj, "msk") ?: ""
                val tok = decryptToken(extractJsonStr(obj, "tok") ?: "")
                val tls = extractJsonBool(obj, "tls") ?: true
                val pin = (extractJsonStr(obj, "pin") ?: "").trim().lowercase().replace(":", "")
                val allApps = extractJsonBool(obj, "all") ?: false
                val gpt = extractJsonBool(obj, "gpt") ?: true
                val cld = extractJsonBool(obj, "cld") ?: true
                val ig = extractJsonBool(obj, "ig") ?: true
                val tg = extractJsonBool(obj, "tg") ?: true
                val disc = extractJsonBool(obj, "disc") ?: true
                val bk = extractJsonBool(obj, "bk") ?: true
                val sc = extractJsonBool(obj, "sc") ?: true
                val domsRaw = extractJsonStr(obj, "doms") ?: ""
                val doms = domsRaw.split(',').map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }
                if (id != BUILTIN_EU_PROFILE_ID && seen.add(id)) {
                    out.add(
                        ServerProfile(
                            id = id,
                            name = name,
                            euEndpoint = eu,
                            mskEndpoint = msk,
                            token = tok,
                            useTls = tls,
                            serverSpkiPin = pin,
                            builtin = false,
                            routeAllApps = allApps,
                            enableChatGpt = gpt,
                            enableClaude = cld,
                            enableInstagram = ig,
                            enableTelegram = tg,
                            enableDiscordTcp = disc,
                            enableBooksForums = bk,
                            enableSupercell = sc,
                            extraDomains = doms,
                        )
                    )
                }
                i = end + 1
            }
            return out
        }

        fun serializeStringMap(map: Map<String, String>): String {
            if (map.isEmpty()) return "{}"
            val sb = StringBuilder("{")
            var first = true
            for ((k, v) in map) {
                if (k.isBlank() || v.isBlank()) continue
                if (!first) sb.append(',')
                first = false
                sb.append('"').append(jsonEsc(k)).append("\":\"").append(jsonEsc(v)).append('"')
            }
            sb.append('}')
            return sb.toString()
        }

        fun parseStringMap(json: String): Map<String, String> {
            val trimmed = json.trim()
            if (trimmed.isEmpty() || trimmed == "{}" || !trimmed.startsWith("{") || !trimmed.endsWith("}")) {
                return emptyMap()
            }
            val out = LinkedHashMap<String, String>()
            var pos = 1
            val n = trimmed.length - 1
            fun readQuoted(): String? {
                while (pos < n && trimmed[pos].isWhitespace()) pos++
                if (pos >= n || trimmed[pos] != '"') return null
                pos++
                val sb = StringBuilder()
                while (pos < n) {
                    val c = trimmed[pos++]
                    if (c == '\\' && pos < n) {
                        when (val esc = trimmed[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            else -> sb.append(esc)
                        }
                    } else if (c == '"') {
                        return sb.toString()
                    } else {
                        sb.append(c)
                    }
                }
                return null
            }
            while (pos < n) {
                while (pos < n && (trimmed[pos].isWhitespace() || trimmed[pos] == ',')) pos++
                if (pos >= n) break
                val k = readQuoted() ?: break
                while (pos < n && (trimmed[pos].isWhitespace() || trimmed[pos] == ':')) pos++
                val v = readQuoted() ?: break
                if (k.isNotEmpty() && v.isNotEmpty()) out[k] = v
            }
            return out
        }

        private fun jsonEsc(s: String): String {
            val sb = StringBuilder(s.length + 8)
            for (c in s) {
                when (c) {
                    '\\' -> sb.append("\\\\")
                    '"' -> sb.append("\\\"")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    else -> sb.append(c)
                }
            }
            return sb.toString()
        }

        private fun findMatchingBrace(s: String, start: Int): Int {
            var depth = 0
            var inStr = false
            var esc = false
            for (i in start until s.length) {
                val c = s[i]
                if (inStr) {
                    if (esc) esc = false
                    else if (c == '\\') esc = true
                    else if (c == '"') inStr = false
                } else {
                    when (c) {
                        '"' -> inStr = true
                        '{' -> depth++
                        '}' -> {
                            depth--
                            if (depth == 0) return i
                        }
                    }
                }
            }
            return -1
        }

        private fun extractJsonStr(obj: String, key: String): String? {
            val needle = "\"$key\""
            val idx = obj.indexOf(needle)
            if (idx < 0) return null
            var p = idx + needle.length
            while (p < obj.length && (obj[p].isWhitespace() || obj[p] == ':')) p++
            if (p >= obj.length || obj[p] != '"') return null
            p++
            val sb = StringBuilder()
            while (p < obj.length) {
                val c = obj[p]
                if (c == '\\' && p + 1 < obj.length) {
                    when (val n = obj[p + 1]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        else -> sb.append(n)
                    }
                    p += 2
                } else if (c == '"') {
                    return sb.toString()
                } else {
                    sb.append(c)
                    p++
                }
            }
            return null
        }

        private fun extractJsonBool(obj: String, key: String): Boolean? {
            val needle = "\"$key\""
            val idx = obj.indexOf(needle)
            if (idx < 0) return null
            var p = idx + needle.length
            while (p < obj.length && (obj[p].isWhitespace() || obj[p] == ':')) p++
            return when {
                obj.startsWith("true", p) -> true
                obj.startsWith("false", p) -> false
                else -> null
            }
        }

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
            "flibusta.is", "ntc.party", "rutor.info", "rutor.is",
            "rutracker.org", "rutracker.cc", "rutracker.wiki",
            "nnmclub.to", "nnm-club.me", "kinozal.tv", "kinozal.me",
            "rustorka.com", "tapochek.net", "4pda.to", "nyaa.si"
        )
        val SERVICE_SUPERCELL = listOf(
            "brawlstarsgame.com", "supercell.com", "supercell.net", "supercellid.com",
            "clashroyaleapp.com", "clashofclans.com", "boombeach.com",
            "haydaygame.com", "squadbusters.com", "supercellgames.com"
        )

        @Volatile
        var lastLoadError: String = ""

        fun load(context: Context): BrasletConfig {
            lastLoadError = ""
            val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val savedVer = p.getInt("config_version", if (p.contains("mode") || p.contains("eu_endpoint")) 1 else 0)
            val mode = p.getString("mode", MODE_LOCAL) ?: MODE_LOCAL
            val extraRaw = p.getString("extra_domains", "") ?: ""
            val extra = extraRaw.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }
            // Preserve existing user's saved theme (v1 defaulted to light; fresh v2 defaults to dark)
            val defaultTheme = if (savedVer == 1) THEME_LIGHT else THEME_DARK
            val theme = if (p.getString("theme", defaultTheme) == THEME_LIGHT) THEME_LIGHT else THEME_DARK

            val profiles: List<ServerProfile>
            val activeId: String
            var needMigrationSave = false
            if (savedVer >= CONFIG_VERSION) {
                val rawJson = p.getString("profiles_json", "[]") ?: "[]"
                val parsed = parseProfiles(rawJson) { SecretVault.unprotect(it) }
                if (parsed == null) {
                    lastLoadError = "Не удалось прочитать список профилей; исходные данные сохранены."
                    profiles = listOf(makeBuiltinEuProfile())
                    activeId = BUILTIN_EU_PROFILE_ID
                } else {
                    profiles = ensureBuiltinFirst(parsed)
                    val cand = p.getString("active_profile_id", BUILTIN_EU_PROFILE_ID) ?: BUILTIN_EU_PROFILE_ID
                    activeId = if (profiles.any { it.id == cand }) cand else BUILTIN_EU_PROFILE_ID
                }
            } else {
                val savedEu = (p.getString("eu_endpoint", "") ?: "").trim()
                val savedMsk = (p.getString("msk_endpoint", "") ?: "").trim()
                val savedTok = SecretVault.unprotect((p.getString("token", "") ?: "").trim())
                val savedTls = p.getBoolean("use_tls", true)
                val (migratedList, migratedActive) = migrateLegacyToV2(savedEu, savedMsk, savedTok, savedTls)
                profiles = migratedList
                activeId = migratedActive
                needMigrationSave = (savedVer == 1)
            }

            val ringColor = p.getString("ring_color", "emerald") ?: "emerald"
            val evoRecipes = parseStringMap(p.getString("evo_recipes", "{}") ?: "{}")
            val dnsIgnitionEnabled = p.getBoolean("dns_ignition_enabled", true)
            val cfGeoStickyEnabled = p.getBoolean("cf_geo_sticky_enabled", true)
            val cfg = BrasletConfig(
                mode = if (mode == MODE_ONLINE) MODE_ONLINE else MODE_LOCAL,
                enableChatGpt = p.getBoolean("enable_chatgpt", true),
                enableClaude = p.getBoolean("enable_claude", true),
                enableInstagram = p.getBoolean("enable_instagram", true),
                enableTelegram = p.getBoolean("enable_telegram", true),
                enableDiscordTcp = p.getBoolean("enable_discord_tcp", true),
                enableBooksForums = p.getBoolean("enable_books_forums", true),
                enableSupercell = p.getBoolean("enable_supercell", false),
                extraDomains = extra,
                debugMode = p.getBoolean("debug_mode", false),
                betaUpdates = p.getBoolean("beta_updates", false),
                theme = theme,
                configVersion = CONFIG_VERSION,
                profiles = profiles,
                activeProfileId = activeId,
                ringColor = paletteFor(ringColor).key,
                ringWidth = p.getInt("ring_width", 3).coerceIn(1, 6),
                ringPeriodSec = p.getInt("ring_period_sec", 50).coerceIn(10, 100),
                ringAnimate = p.getBoolean("ring_animate", true),
                ringGlow = p.getBoolean("ring_glow", true),
                showTimer = p.getBoolean("show_timer", true),
                showMetrics = p.getBoolean("show_metrics", true),
                notifyConnect = p.getBoolean("notify_connect", true),
                notifyDisconnect = p.getBoolean("notify_disconnect", true),
                notifyModeChange = p.getBoolean("notify_mode_change", true),
                evoRecipes = evoRecipes,
                dnsIgnitionEnabled = dnsIgnitionEnabled,
                cfGeoStickyEnabled = cfGeoStickyEnabled,
            ).withSelectedProfile(activeId)

            if (needMigrationSave) {
                save(context, cfg)
            }
            return cfg
        }

        fun save(context: Context, cfg: BrasletConfig) {
            val synced = cfg.withSelectedProfile(cfg.activeProfileId)
            val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val profilesJson = serializeProfiles(synced.profiles) { SecretVault.protect(it) }
            p.edit()
                .putInt("config_version", CONFIG_VERSION)
                .putString("mode", synced.mode)
                .putString("active_profile_id", synced.activeProfileId)
                .putString("profiles_json", profilesJson)
                .putString("eu_endpoint", synced.euEndpoint.trim())
                .putString("msk_endpoint", synced.mskEndpoint.trim())
                .putString("token", SecretVault.protect(synced.token.trim()))
                .putBoolean("use_tls", synced.useTls)
                .putBoolean("enable_chatgpt", synced.enableChatGpt)
                .putBoolean("enable_claude", synced.enableClaude)
                .putBoolean("enable_instagram", synced.enableInstagram)
                .putBoolean("enable_telegram", synced.enableTelegram)
                .putBoolean("enable_discord_tcp", synced.enableDiscordTcp)
                .putBoolean("enable_books_forums", synced.enableBooksForums)
                .putBoolean("enable_supercell", synced.enableSupercell)
                .putString("extra_domains", synced.extraDomains.joinToString(", "))
                .putBoolean("debug_mode", synced.debugMode)
                .putBoolean("beta_updates", synced.betaUpdates)
                .putString("theme", synced.theme)
                .putString("ring_color", synced.ringColor)
                .putInt("ring_width", synced.ringWidth.coerceIn(1, 6))
                .putInt("ring_period_sec", synced.ringPeriodSec.coerceIn(10, 100))
                .putBoolean("ring_animate", synced.ringAnimate)
                .putBoolean("ring_glow", synced.ringGlow)
                .putBoolean("show_timer", synced.showTimer)
                .putBoolean("show_metrics", synced.showMetrics)
                .putBoolean("notify_connect", synced.notifyConnect)
                .putBoolean("notify_disconnect", synced.notifyDisconnect)
                .putBoolean("notify_mode_change", synced.notifyModeChange)
                .putString("evo_recipes", serializeStringMap(synced.evoRecipes))
                .putBoolean("dns_ignition_enabled", synced.dnsIgnitionEnabled)
                .putBoolean("cf_geo_sticky_enabled", synced.cfGeoStickyEnabled)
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
        "grok.com", "x.ai",
        // Meta apps/CDNs use QUIC (mvfst & RFC 9000 v1), but Russian TSPU blocks direct Meta UDP:443
        // after QUIC-Braslet migration -> drop QUIC immediately so Reels/CDN use instant local TCP!
        "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "facebook.net",
        "fbsbx.com", "threads.net", "whatsapp.com", "whatsapp.net", "meta.com"
    )

    val RU_EXCLUDE_SUFFIXES = listOf(
        ".ru", ".su", ".xn--p1ai", ".by",
        "yandex.com", "yandex.net", "yastatic.net", "vk.com", "vk.me", "vkuservideo.net",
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

    val GAME_CDN_SKIP = listOf(
        "steamcontent.com", "steamserver.net", "valve.net", "riotgames.com", "pvp.net",
        "battle.net", "blizzard.com", "xboxlive.com", "playstation.net", "nintendo.net"
    )

    // OS connectivity checks, NTP, and local network suffixes kept direct even in 'All sites & apps' mode
    val LOCAL_INFRA_SKIP = listOf(
        ".local", ".lan", ".home", ".internal", ".arpa", ".localhost",
        "msftconnecttest.com", "msftncsi.com", "captive.apple.com",
        "connectivitycheck.gstatic.com", "connectivitycheck.android.com",
        "pool.ntp.org", "time.windows.com", "update.microsoft.com", "windowsupdate.com",
        "nova-app.eu", "dns-ai.ru",
        "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
        "aicode.googleapis.com", "aisandbox-pa.googleapis.com",
        "jetski-webchannel-pa.googleapis.com"
    )

    // Meta Proxygen/Fizz drops Android Linux MSG_OOB urgent bytes -> use clean 2-record TLS split without OOB
    val META_NO_OOB_SUFFIXES = listOf(
        "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "facebook.net",
        "fbsbx.com", "threads.net", "whatsapp.com", "whatsapp.net", "meta.com"
    )

    const val DNS_IGNITION_ZONE = "q.rutrakcer.com"

    val ANYCAST_REHOME_MAP: Map<String, List<String>> = mapOf(
        "claude.ai" to listOf("104.18.32.47", "172.66.0.243"),
        "api.openai.com" to listOf("172.66.0.243", "162.159.140.245", "104.18.32.47"),
        "auth.openai.com" to listOf("172.66.0.243", "162.159.140.245", "104.18.32.47"),
        "platform.openai.com" to listOf("172.66.0.243", "162.159.140.245", "104.18.32.47"),
    )

    val CF_GEO_STICKY_EXEMPT_DOMAINS = setOf(
        "claude.ai", "api.openai.com", "auth.openai.com", "platform.openai.com"
    )

    val CF_GEO_STICKY_H3_HOSTS = setOf(
        "claude.ai",
        "api.openai.com",
        "auth.openai.com",
        "platform.openai.com",
        "www.cloudflare.com",
    )

    val STUN_EXCLUSION_PREFIXES = listOf("stun.", "turn.")

    val STUN_EXCLUSION_HOSTS = listOf(
        "g.whatsapp.net",
        "stun.l.google.com",
        "stun1.l.google.com",
        "stun2.l.google.com",
        "stun3.l.google.com",
        "stun4.l.google.com",
        "stun.services.mozilla.com",
        "global.stun.twilio.com",
        "stun.whatsapp.com",
        "turn.whatsapp.com",
        "relay.web.whatsapp.com",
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
        if (h == "cloudfront.hls.ttvnw.net" || h.endsWith(".cloudfront.hls.ttvnw.net")) return true
        if (!h.contains('.') || isRuExcluded(h) || h in GOOGLE_SEARCH_SKIP ||
            domainMatches(h, DIRECT_PASSTHROUGH_SUFFIXES) || domainMatches(h, GAME_CDN_SKIP) ||
            domainMatches(h, LOCAL_INFRA_SKIP)) return false
        return true
    }

    fun isNoOobTlsSplit(host: String): Boolean = domainMatches(host, META_NO_OOB_SUFFIXES)

    fun isGoogleAnycast(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return domainMatches(h, GOOGLE_ANYCAST_SUFFIXES) && !h.contains("googlevideo.com")
    }

    /** Match Google Anycast IPv4 frontend subnets (used for SYN-blackhole failover on mobile carriers). */
    fun isGoogleIpv4(ip: String): Boolean {
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return when {
            a == 172 && b == 217 -> true
            a == 142 && (b == 250 || b == 251) -> true
            a == 216 && b == 58 -> true
            a == 64 && b == 233 -> true
            a == 74 && b == 125 -> true
            a == 209 && b == 85 -> true
            a == 173 && b == 194 -> true
            a == 108 && b == 177 -> true
            else -> false
        }
    }

    fun isInstagramEdgeHost(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return h == "instagram.com" || h.endsWith(".instagram.com")
    }

    /** Match Meta/Instagram IPv4 edge subnets (used for SYN-blackhole failover in Local mode). */
    fun isMetaIpv4(ip: String): Boolean {
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        return when {
            a == 157 && b == 240 -> true
            a == 31 && b == 13 && c in 64..127 -> true
            a == 57 && b in 144..147 -> true
            a == 185 && b == 60 && c in 216..219 -> true
            a == 163 && b == 70 && c >= 128 -> true
            else -> false
        }
    }

    fun isPostHeaderVideo(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return h != "redirector.googlevideo.com" &&
            domainMatches(h, listOf("googlevideo.com", "xn--ngstr-lra8j.com"))
    }

    fun isDnsIgnitionDomain(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return h == DNS_IGNITION_ZONE || h.endsWith(".$DNS_IGNITION_ZONE")
    }

    fun isStunOrTurnHost(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        for (p in STUN_EXCLUSION_PREFIXES) {
            if (h.startsWith(p) || h.contains(".$p")) return true
        }
        return domainMatches(h, STUN_EXCLUSION_HOSTS)
    }

    fun anycastRehomeIps(host: String): List<String> {
        val h = host.lowercase().trimEnd('.')
        return ANYCAST_REHOME_MAP[h] ?: emptyList()
    }

    fun isGeoStickyExempt(host: String, cfGeoStickyEnabled: Boolean): Boolean {
        if (!cfGeoStickyEnabled) return false
        val h = host.lowercase().trimEnd('.')
        return h in CF_GEO_STICKY_EXEMPT_DOMAINS
    }

    fun isCfGeoStickyH3Host(host: String, cfGeoStickyEnabled: Boolean): Boolean {
        if (!cfGeoStickyEnabled) return false
        val h = host.lowercase().trimEnd('.')
        return h in CF_GEO_STICKY_H3_HOSTS
    }

    fun isForceRelayOnly(host: String, cfGeoStickyEnabled: Boolean = false): Boolean {
        if (isGeoStickyExempt(host, cfGeoStickyEnabled)) return false
        return domainMatches(host, GEO_FORCE_RELAY_ONLY_SUFFIXES)
    }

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
