package com.quicbraslet.android.core

import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

object RuntimeStats {
    const val STATE_OFF = "off"
    const val STATE_CONNECTING = "connecting"
    const val STATE_RECONNECTING = "reconnecting"
    const val STATE_LOCAL = "local"
    const val STATE_ONLINE = "online"
    const val STATE_ERROR = "error"

    @Volatile var state: String = STATE_OFF
    @Volatile var startedAtMs: Long = 0L
    @Volatile var startedElapsedMs: Long = 0L
    @Volatile var lastError: String? = null
    @Volatile var debugMode: Boolean = false
    @Volatile var activeProfileId: String? = null
    @Volatile var activeProfileName: String = ""
    @Volatile var activeMode: String = BrasletConfig.MODE_LOCAL
    @Volatile private var debugLogFile: File? = null
    @Volatile private var secretRedactions: List<String> = emptyList()

    val directBytes = AtomicLong(0L)
    val relayBytes = AtomicLong(0L)
    val totalRxBytes = AtomicLong(0L)
    val totalTxBytes = AtomicLong(0L)
    val lastLatencyMs = AtomicLong(-1L)
    val quicFlows = AtomicInteger(0)
    val quicDirectFlows = AtomicInteger(0)
    val quicFallbacks = AtomicInteger(0)
    val tcpBridgeConns = AtomicInteger(0)
    val tcpBridgeBytes = AtomicLong(0L)
    val localTcpSplits = AtomicInteger(0)
    val localQuicDrops = AtomicInteger(0)
    val voiceBypassed = AtomicInteger(0)
    val logRevision = AtomicLong(0L)

    private const val MAX_LOG_LINES = 1000
    private const val MAX_FILE_BYTES = 512 * 1024L
    private val logs = ArrayDeque<String>(MAX_LOG_LINES + 50)
    private val entries = ArrayDeque<LogEntry>(MAX_LOG_LINES + 50)
    private val seqGen = AtomicLong(0L)
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val debugTimeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    val trafficSampler = TrafficSampler(windowSeconds = 30)

    fun setSecretRedactionValues(secrets: Collection<String>) {
        secretRedactions = secrets.map { it.trim() }.filter { it.length >= 6 && it != BrasletConfig.PUBLIC_QUIC_TOKEN }
    }

    fun isActiveState(): Boolean = state == STATE_LOCAL || state == STATE_ONLINE

    fun setDebugLogFile(file: File?, truncate: Boolean = false) {
        synchronized(logs) {
            debugLogFile = file
            if (file != null && truncate) {
                try {
                    file.parentFile?.mkdirs()
                    file.writeText("")
                } catch (_: Throwable) {}
            }
        }
    }

    fun reset() {
        directBytes.set(0)
        relayBytes.set(0)
        totalRxBytes.set(0)
        totalTxBytes.set(0)
        lastLatencyMs.set(-1L)
        quicFlows.set(0)
        quicDirectFlows.set(0)
        quicFallbacks.set(0)
        tcpBridgeConns.set(0)
        tcpBridgeBytes.set(0)
        localTcpSplits.set(0)
        localQuicDrops.set(0)
        voiceBypassed.set(0)
        lastError = null
        synchronized(trafficSampler) {
            trafficSampler.reset()
        }
    }

    fun sampleTrafficNow(): TrafficSample {
        return synchronized(trafficSampler) {
            if (!isActiveState()) {
                trafficSampler.record(null, null, null)
            } else {
                val lat = lastLatencyMs.get().let { if (it >= 0L) it else null }
                trafficSampler.record(totalRxBytes.get(), totalTxBytes.get(), lat)
            }
        }
    }

    fun trafficSnapshot(): List<TrafficSample> = synchronized(trafficSampler) { trafficSampler.snapshot() }

    private fun writeExternal(line: String) {
        try {
            if (debugMode) {
                android.util.Log.w("QuicBraslet", line)
            } else {
                android.util.Log.i("QuicBraslet", line)
            }
        } catch (_: Throwable) {
            // Safe no-op under JVM unit tests
        }
        val f = debugLogFile ?: return
        if (!debugMode) return
        try {
            if (f.exists() && f.length() > MAX_FILE_BYTES) {
                f.writeText("")
            }
            FileWriter(f, true).use { fw ->
                fw.write(line)
                fw.write("\n")
            }
        } catch (_: Throwable) {
        }
    }

    fun log(msg: String, category: LogCategory? = null) {
        val clean = BrasletConfig.redactSecrets(msg.trim(), secretRedactions)
        val cat = category ?: UiFormatters.classifyLogCategory(clean)
        synchronized(logs) {
            val ts = if (debugMode) debugTimeFmt.format(Date()) else timeFmt.format(Date())
            val l = "[$ts] $clean"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            if (entries.size >= MAX_LOG_LINES) entries.removeFirst()
            entries.addLast(LogEntry(seqGen.incrementAndGet(), ts, cat, clean))
            logRevision.incrementAndGet()
            writeExternal(l)
        }
        notifyListeners()
    }

    fun debug(msg: String) {
        if (!debugMode) return
        val clean = BrasletConfig.redactSecrets(msg.trim(), secretRedactions)
        synchronized(logs) {
            val ts = debugTimeFmt.format(Date())
            val l = "[$ts] $clean"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            if (entries.size >= MAX_LOG_LINES) entries.removeFirst()
            entries.addLast(LogEntry(seqGen.incrementAndGet(), ts, LogCategory.INFO, clean))
            logRevision.incrementAndGet()
            writeExternal(l)
        }
    }

    fun getLogsText(): String = synchronized(logs) { logs.joinToString("\n") }

    fun getFilteredEntries(categoryKey: String = "all", query: String = ""): List<LogEntry> {
        val q = query.trim().lowercase(Locale.ROOT)
        return synchronized(logs) {
            entries.filter { e ->
                val catOk = categoryKey == "all" || e.category.key == categoryKey
                val qOk = q.isEmpty() || e.text.lowercase(Locale.ROOT).contains(q) || e.ts.contains(q)
                catOk && qOk
            }
        }
    }

    fun clearLogs() {
        synchronized(logs) {
            logs.clear()
            entries.clear()
            logRevision.incrementAndGet()
            val f = debugLogFile
            if (f != null && f.exists()) {
                try {
                    f.writeText("")
                } catch (_: Throwable) {}
            }
        }
        notifyListeners()
    }

    fun addListener(l: () -> Unit) {
        listeners.addIfAbsent(l)
    }

    fun removeListener(l: () -> Unit) {
        listeners.remove(l)
    }

    fun notifyListeners() {
        for (l in listeners) {
            try {
                l()
            } catch (_: Exception) {
            }
        }
    }

    fun uptimeSeconds(): Long {
        if (!isActiveState()) return 0L
        if (startedElapsedMs > 0L) {
            return try {
                ((android.os.SystemClock.elapsedRealtime() - startedElapsedMs) / 1000L).coerceAtLeast(0L)
            } catch (_: Throwable) {
                ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
            }
        }
        if (startedAtMs <= 0L) return 0L
        return ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
    }

    fun formatUptime(sec: Long): String {
        val h = sec / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    }

    fun formatKb(bytes: Long): String {
        val kb = bytes / 1024.0
        return if (kb >= 1024.0) String.format(Locale.US, "%.2f МБ", kb / 1024.0)
        else String.format(Locale.US, "%.0f КБ", kb)
    }
}
