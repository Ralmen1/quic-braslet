package com.quicbraslet.android.core

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.quicbraslet.android.R
import com.quicbraslet.android.ui.MainActivity
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class UpdateInfo(
    val version: String,
    val tagName: String,
    val apkUrl: String,
    val apkSize: Long,
    val notes: String,
    val htmlUrl: String,
    val sha256Url: String = "",
    val assetName: String = UpdateManager.APK_ASSET_NAME,
    val isPrerelease: Boolean = false,
)

data class UpdateCheckResult(
    val status: String, // "available" | "current" | "error"
    val info: UpdateInfo? = null,
    val error: String = "",
)

object UpdateManager {
    const val REPO_LATEST_API = "https://api.github.com/repos/Ralmen1/quic-braslet/releases/latest"
    const val REPO_RELEASES_API = "https://api.github.com/repos/Ralmen1/quic-braslet/releases?per_page=10"
    const val APK_ASSET_NAME = "QuicBraslet-android.apk"
    const val CHECKSUMS_ASSET_NAME = "SHA256SUMS.txt"
    const val EXTRA_OPEN_UPDATE = "com.quicbraslet.android.OPEN_UPDATE"

    private const val PREFS_NAME = "quic_braslet_updater"
    private const val KEY_LAST_NOTIFIED = "last_notified_version"
    private const val KEY_LAST_CHECK_MS = "last_check_ms"
    private const val UPDATE_CHANNEL_ID = "quic_braslet_updates"
    private const val UPDATE_NOTIF_ID = 2002

    @Volatile
    var latestAvailable: UpdateInfo? = null

    fun normalizeVersion(raw: String): String {
        return raw.trim().trimStart('v', 'V').substringBefore('+').trim()
    }

    private fun splitPrerelease(raw: String): String? {
        val norm = normalizeVersion(raw)
        val idx = norm.indexOf('-')
        if (idx < 0) return null
        val pre = norm.substring(idx + 1).trim().lowercase()
        return if (pre.isEmpty()) null else pre
    }

    /** Returns > 0 if version a > b, < 0 if a < b, 0 if equal (SemVer with prerelease support). */
    fun compareVersions(a: String, b: String): Int {
        val ca = normalizeVersion(a).substringBefore('-').split(".").map { it.toIntOrNull() ?: 0 }
        val cb = normalizeVersion(b).substringBefore('-').split(".").map { it.toIntOrNull() ?: 0 }
        val n = maxOf(ca.size, cb.size)
        for (i in 0 until n) {
            val va = if (i < ca.size) ca[i] else 0
            val vb = if (i < cb.size) cb[i] else 0
            if (va != vb) return va.compareTo(vb)
        }
        val pa = splitPrerelease(a)
        val pb = splitPrerelease(b)
        if (pa == null && pb == null) return 0
        if (pa == null) return 1
        if (pb == null) return -1
        val sa = pa.split(".")
        val sb = pb.split(".")
        val m = maxOf(sa.size, sb.size)
        for (i in 0 until m) {
            if (i >= sa.size) return -1
            if (i >= sb.size) return 1
            val xa = sa[i]
            val xb = sb[i]
            val na = xa.toLongOrNull()
            val nb = xb.toLongOrNull()
            val cmp = if (na != null && nb != null) na.compareTo(nb) else xa.compareTo(xb)
            if (cmp != 0) return cmp
        }
        return 0
    }

    fun getCurrentVersion(context: Context): String {
        return try {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            normalizeVersion(info.versionName ?: "1.2.0")
        } catch (_: Exception) {
            "1.2.0"
        }
    }

    /**
     * Pure-Kotlin parser for GitHub Releases /latest JSON (works identically on Android & JVM JUnit tests).
     */
    fun parseReleaseJson(json: String, currentVersion: String): UpdateInfo? {
        val tagName = extractTopJsonString(json, "tag_name") ?: return null
        val ver = normalizeVersion(tagName)
        if (ver.isEmpty() || compareVersions(ver, currentVersion) <= 0) return null

        val htmlUrl = extractTopJsonString(json, "html_url")
            ?: "https://github.com/Ralmen1/quic-braslet/releases/tag/$tagName"
        val bodyRaw = extractTopJsonString(json, "body") ?: ""
        val notes = bodyRaw.replace("\r\n", "\n").trim().take(600)

        val assetsIdx = json.indexOf("\"assets\"")
        if (assetsIdx < 0) return null
        val arrStart = json.indexOf('[', assetsIdx)
        if (arrStart < 0) return null

        val found = findReleaseAssets(json, arrStart) ?: return null
        val isPre = (extractTopJsonBoolean(json, "prerelease") == true) || (splitPrerelease(tagName) != null)
        return UpdateInfo(
            version = ver,
            tagName = tagName,
            apkUrl = found.apkUrl,
            apkSize = found.apkSize,
            notes = notes,
            htmlUrl = htmlUrl,
            sha256Url = found.sha256Url,
            assetName = found.assetName,
            isPrerelease = isPre,
        )
    }

    /**
     * Pure-Kotlin parser for GitHub Releases list JSON (`GET /releases?per_page=10`).
     * Skips drafts; includes prereleases only when [includePrerelease] is true.
     */
    fun parseReleasesListJson(json: String, currentVersion: String, includePrerelease: Boolean): UpdateInfo? {
        val arrStart = json.indexOf('[')
        if (arrStart < 0) return null
        var pos = arrStart + 1
        var best: UpdateInfo? = null
        while (pos < json.length) {
            val objStart = findNextObjectStart(json, pos)
            if (objStart < 0) break
            val objEnd = findMatchingBrace(json, objStart)
            if (objEnd < 0) break
            val obj = json.substring(objStart, objEnd + 1)
            val isDraft = extractTopJsonBoolean(obj, "draft") == true
            val isPre = extractTopJsonBoolean(obj, "prerelease") == true
            if (!isDraft && (includePrerelease || !isPre)) {
                val cand = parseReleaseJson(obj, currentVersion)
                if (cand != null && (includePrerelease || !cand.isPrerelease)) {
                    if (best == null || compareVersions(cand.version, best.version) > 0) {
                        best = cand
                    }
                }
            }
            pos = objEnd + 1
        }
        return best
    }

    private data class FoundAssets(
        val apkUrl: String,
        val apkSize: Long,
        val assetName: String,
        val sha256Url: String,
    )

    private fun findReleaseAssets(json: String, arrStart: Int): FoundAssets? {
        var pos = arrStart + 1
        val len = json.length
        var exactApk: Triple<String, Long, String>? = null
        var fallbackApk: Triple<String, Long, String>? = null
        var sha256Url = ""
        while (pos < len) {
            val objStart = findNextObjectStart(json, pos)
            if (objStart < 0) break
            val objEnd = findMatchingBrace(json, objStart)
            if (objEnd < 0) break
            val obj = json.substring(objStart, objEnd + 1)
            val name = extractTopJsonString(obj, "name") ?: ""
            val url = extractTopJsonString(obj, "browser_download_url") ?: ""
            if (url.isNotBlank()) {
                when {
                    name.equals(CHECKSUMS_ASSET_NAME, ignoreCase = true) -> sha256Url = url
                    name.equals(APK_ASSET_NAME, ignoreCase = true) -> {
                        exactApk = Triple(url, extractJsonLong(obj, "size") ?: 0L, name)
                    }
                    fallbackApk == null && name.lowercase().endsWith(".apk") -> {
                        fallbackApk = Triple(url, extractJsonLong(obj, "size") ?: 0L, name)
                    }
                }
            }
            pos = objEnd + 1
        }
        val chosen = exactApk ?: fallbackApk ?: return null
        return FoundAssets(chosen.first, chosen.second, chosen.third, sha256Url)
    }

    fun parseSha256Sums(text: String, assetName: String): String? {
        val target = assetName.lowercase()
        for (line in text.lineSequence()) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 2) {
                val digest = parts[0].trim().lowercase()
                val fname = parts.last().trimStart('*').trim().lowercase()
                if ((fname == target || fname.endsWith("/$target")) &&
                    digest.length == 64 &&
                    digest.all { it in '0'..'9' || it in 'a'..'f' }
                ) {
                    return digest
                }
            }
        }
        return null
    }

    fun computeFileSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { inp ->
            val buf = ByteArray(65536)
            while (true) {
                val r = inp.read(buf)
                if (r <= 0) break
                md.update(buf, 0, r)
            }
        }
        val d = md.digest()
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append(String.format("%02x", b.toInt() and 0xFF))
        return sb.toString()
    }

    private fun findNextObjectStart(s: String, from: Int): Int {
        var inStr = false
        var esc = false
        var i = from
        while (i < s.length) {
            val c = s[i]
            if (inStr) {
                if (esc) esc = false
                else if (c == '\\') esc = true
                else if (c == '"') inStr = false
            } else {
                when (c) {
                    '"' -> inStr = true
                    '{' -> return i
                    ']' -> return -1
                }
            }
            i++
        }
        return -1
    }

    private fun findMatchingBrace(s: String, start: Int): Int {
        var depth = 0
        var inStr = false
        var esc = false
        var i = start
        while (i < s.length) {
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
            i++
        }
        return -1
    }

    private fun extractTopJsonString(json: String, key: String): String? {
        val needle = "\"$key\""
        var depth = 0
        var inStr = false
        var esc = false
        var i = 0
        while (i < json.length) {
            val c = json[i]
            if (inStr) {
                if (esc) esc = false
                else if (c == '\\') esc = true
                else if (c == '"') inStr = false
                i++
                continue
            }
            if (c == '{' || c == '[') {
                depth++
                i++
                continue
            }
            if (c == '}' || c == ']') {
                depth--
                i++
                continue
            }
            if (c == '"' && depth == 1 && json.startsWith(needle, i)) {
                var p = i + needle.length
                while (p < json.length && json[p].isWhitespace()) p++
                if (p < json.length && json[p] == ':') {
                    p++
                    while (p < json.length && json[p].isWhitespace()) p++
                    if (p < json.length && json[p] == '"') {
                        return readJsonString(json, p)
                    }
                }
            }
            if (c == '"') inStr = true
            i++
        }
        return null
    }

    private fun extractTopJsonBoolean(json: String, key: String): Boolean? {
        val needle = "\"$key\""
        var depth = 0
        var inStr = false
        var esc = false
        var i = 0
        while (i < json.length) {
            val c = json[i]
            if (inStr) {
                if (esc) esc = false
                else if (c == '\\') esc = true
                else if (c == '"') inStr = false
                i++
                continue
            }
            if (c == '{' || c == '[') {
                depth++
                i++
                continue
            }
            if (c == '}' || c == ']') {
                depth--
                i++
                continue
            }
            if (c == '"' && depth == 1 && json.startsWith(needle, i)) {
                var p = i + needle.length
                while (p < json.length && json[p].isWhitespace()) p++
                if (p < json.length && json[p] == ':') {
                    p++
                    while (p < json.length && json[p].isWhitespace()) p++
                    if (json.startsWith("true", p)) return true
                    if (json.startsWith("false", p)) return false
                }
            }
            if (c == '"') inStr = true
            i++
        }
        return null
    }

    private fun extractJsonLong(json: String, key: String): Long? {
        val needle = "\"$key\""
        val idx = json.indexOf(needle)
        if (idx < 0) return null
        var p = idx + needle.length
        while (p < json.length && (json[p].isWhitespace() || json[p] == ':')) p++
        val start = p
        while (p < json.length && json[p].isDigit()) p++
        if (p == start) return null
        return json.substring(start, p).toLongOrNull()
    }

    private fun readJsonString(s: String, quotePos: Int): String {
        val sb = StringBuilder()
        var i = quotePos + 1
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                val n = s[i + 1]
                when (n) {
                    '"' -> { sb.append('"'); i += 2 }
                    '\\' -> { sb.append('\\'); i += 2 }
                    '/' -> { sb.append('/'); i += 2 }
                    'n' -> { sb.append('\n'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    'u' -> {
                        if (i + 6 <= s.length) {
                            val code = s.substring(i + 2, i + 6).toIntOrNull(16)
                            if (code != null) sb.append(code.toChar())
                            i += 6
                        } else {
                            i += 2
                        }
                    }
                    else -> { sb.append(n); i += 2 }
                }
            } else if (c == '"') {
                break
            } else {
                sb.append(c)
                i++
            }
        }
        return sb.toString()
    }

    fun checkForUpdateDetailed(
        currentVersion: String,
        timeoutMs: Int = 8000,
        includePrerelease: Boolean = false,
    ): UpdateCheckResult {
        var conn: HttpURLConnection? = null
        return try {
            val apiUrl = if (includePrerelease) REPO_RELEASES_API else REPO_LATEST_API
            conn = (URL(apiUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "QuicBraslet-Android/$currentVersion")
            }
            val code = conn.responseCode
            if (code != 200) return UpdateCheckResult("error", error = "HTTP $code")
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val info = if (includePrerelease) {
                parseReleasesListJson(body, currentVersion, includePrerelease = true)
            } else {
                parseReleaseJson(body, currentVersion)
            }
            if (info != null) {
                latestAvailable = info
                UpdateCheckResult("available", info = info)
            } else {
                UpdateCheckResult("current")
            }
        } catch (e: Exception) {
            UpdateCheckResult("error", error = e.message ?: e.javaClass.simpleName)
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun checkForUpdate(
        currentVersion: String,
        timeoutMs: Int = 8000,
        includePrerelease: Boolean = false,
    ): UpdateInfo? {
        val res = checkForUpdateDetailed(currentVersion, timeoutMs, includePrerelease)
        return if (res.status == "available") res.info else null
    }

    fun shouldThrottleAutoCheck(context: Context, minIntervalMs: Long = 15 * 60 * 1000L): Boolean {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val last = p.getLong(KEY_LAST_CHECK_MS, 0L)
        return (System.currentTimeMillis() - last) < minIntervalMs
    }

    fun markCheckedNow(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_CHECK_MS, System.currentTimeMillis())
            .apply()
    }

    fun wasVersionNotified(context: Context, version: String): Boolean {
        val p = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return p.getString(KEY_LAST_NOTIFIED, "") == version
    }

    fun markVersionNotified(context: Context, version: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LAST_NOTIFIED, version)
            .apply()
    }

    fun showUpdateNotification(context: Context, info: UpdateInfo) {
        try {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(
                    UPDATE_CHANNEL_ID,
                    "Обновления QuicBraslet",
                    NotificationManager.IMPORTANCE_DEFAULT
                )
                nm.createNotificationChannel(ch)
            }
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_OPEN_UPDATE, true)
            }
            val pi = PendingIntent.getActivity(
                context, 2002, openIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val sizeMb = if (info.apkSize > 0) String.format(" (%.1f МБ)", info.apkSize / 1048576.0) else ""
            val notif = NotificationCompat.Builder(context, UPDATE_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notif)
                .setContentTitle("Доступно обновление QuicBraslet v${info.version}")
                .setContentText("Нажми, чтобы скачать и установить новую версию$sizeMb.")
                .setAutoCancel(true)
                .setContentIntent(pi)
                .addAction(0, "Обновить", pi)
                .build()
            nm.notify(UPDATE_NOTIF_ID, notif)
            markVersionNotified(context, info.version)
        } catch (_: Exception) {
        }
    }

    fun downloadApk(
        info: UpdateInfo,
        destDir: File,
        onProgress: (downloaded: Long, total: Long) -> Unit,
    ): File {
        if (info.sha256Url.isBlank()) {
            throw IllegalStateException("В релизе отсутствует SHA256SUMS.txt — установка без проверки SHA-256 запрещена.")
        }
        val sumsText = fetchTextFollowingRedirects(info.sha256Url)
            ?: throw IllegalStateException("Не удалось скачать SHA256SUMS.txt для проверки APK.")
        val expectedSha256 = parseSha256Sums(sumsText, info.assetName)
            ?: throw IllegalStateException("В SHA256SUMS.txt не найдена сумма для ${info.assetName}.")

        if (!destDir.exists()) destDir.mkdirs()
        // Clean old cached APKs
        destDir.listFiles()?.forEach { f ->
            if (f.name.endsWith(".apk") || f.name.endsWith(".part")) {
                try { f.delete() } catch (_: Exception) {}
            }
        }
        val finalFile = File(destDir, "QuicBraslet-${info.version}.apk")
        val partFile = File(destDir, "QuicBraslet-${info.version}.apk.part")

        var urlStr = info.apkUrl
        var conn: HttpURLConnection? = null
        try {
            var redirects = 0
            while (redirects < 6) {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 12000
                    readTimeout = 20000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "QuicBraslet-Android-Updater")
                }
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location") ?: throw IllegalStateException("Пустой redirect Location")
                    conn.disconnect()
                    urlStr = loc
                    redirects++
                    continue
                }
                if (code != 200) {
                    throw IllegalStateException("GitHub вернул HTTP $code при загрузке APK.")
                }
                break
            }
            val activeConn = conn ?: throw IllegalStateException("Не удалось подключиться к GitHub.")
            val total = activeConn.contentLengthLong.takeIf { it > 0 } ?: info.apkSize
            BufferedInputStream(activeConn.inputStream, 32768).use { inp ->
                FileOutputStream(partFile).use { out ->
                    val buf = ByteArray(32768)
                    var got = 0L
                    var lastReport = 0L
                    while (true) {
                        val r = inp.read(buf)
                        if (r <= 0) break
                        out.write(buf, 0, r)
                        got += r
                        val now = System.currentTimeMillis()
                        if (now - lastReport >= 120L || got == total) {
                            lastReport = now
                            onProgress(got, total)
                        }
                    }
                    out.flush()
                    onProgress(got, maxOf(total, got))
                }
            }
            // Mandatory SHA-256 verification against release SHA256SUMS.txt
            val actual = computeFileSha256(partFile)
            if (actual != expectedSha256) {
                partFile.delete()
                throw IllegalStateException("Контрольная сумма SHA-256 APK не совпала.")
            }
            // Sanity check ZIP/APK magic header ("PK\x03\x04")
            val hdr = ByteArray(4)
            partFile.inputStream().use { it.read(hdr) }
            if (hdr[0] != 0x50.toByte() || hdr[1] != 0x4B.toByte()) {
                partFile.delete()
                throw IllegalStateException("Скачанный файл повреждён (не APK).")
            }
            if (!partFile.renameTo(finalFile)) {
                partFile.copyTo(finalFile, overwrite = true)
                partFile.delete()
            }
            return finalFile
        } catch (e: Exception) {
            try { partFile.delete() } catch (_: Exception) {}
            throw e
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    private fun fetchTextFollowingRedirects(startUrl: String): String? {
        var urlStr = startUrl
        var conn: HttpURLConnection? = null
        try {
            var redirects = 0
            while (redirects < 6) {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 8000
                    readTimeout = 8000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "QuicBraslet-Android-Updater")
                }
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val loc = conn.getHeaderField("Location") ?: return null
                    conn.disconnect()
                    urlStr = loc
                    redirects++
                    continue
                }
                if (code != 200) return null
                return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            }
            return null
        } catch (_: Exception) {
            return null
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }
}
