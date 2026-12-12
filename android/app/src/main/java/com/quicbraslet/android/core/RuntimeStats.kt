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
    const val STATE_LOCAL = "local"
    const val STATE_ONLINE = "online"

    @Volatile var state: String = STATE_OFF
    @Volatile var startedAtMs: Long = 0L
    @Volatile var lastError: String? = null
    @Volatile var debugMode: Boolean = false
    @Volatile private var debugLogFile: File? = null

    val directBytes = AtomicLong(0L)
    val relayBytes = AtomicLong(0L)
    val quicFlows = AtomicInteger(0)
    val quicDirectFlows = AtomicInteger(0)
    val quicFallbacks = AtomicInteger(0)
    val tcpBridgeConns = AtomicInteger(0)
    val tcpBridgeBytes = AtomicLong(0L)
    val localTcpSplits = AtomicInteger(0)
    val localQuicDrops = AtomicInteger(0)
    val voiceBypassed = AtomicInteger(0)
    val logRevision = AtomicLong(0L)

    private const val MAX_LOG_LINES = 1200
    private const val MAX_FILE_BYTES = 512 * 1024L
    private val logs = ArrayDeque<String>(MAX_LOG_LINES + 50)
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val debugTimeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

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
        quicFlows.set(0)
        quicDirectFlows.set(0)
        quicFallbacks.set(0)
        tcpBridgeConns.set(0)
        tcpBridgeBytes.set(0)
        localTcpSplits.set(0)
        localQuicDrops.set(0)
        voiceBypassed.set(0)
        lastError = null
    }

    private fun writeExternal(line: String) {
        try {
            // Log.w passes through OEM log filters (e.g. Vivo/OriginOS persist.sys.log.ctrl=no)
            if (debugMode) {
                android.util.Log.w("QuicBraslet", line)
            } else {
                android.util.Log.i("QuicBraslet", line)
            }
        } catch (_: Throwable) {
            // Safe no-op under JVM unit tests where android.util.Log is not mocked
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

    fun log(msg: String) {
        val line = synchronized(logs) {
            val ts = if (debugMode) debugTimeFmt.format(Date()) else timeFmt.format(Date())
            val l = "[$ts] $msg"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            logRevision.incrementAndGet()
            writeExternal(l)
            l
        }
        notifyListeners()
    }

    fun debug(msg: String) {
        if (!debugMode) return
        synchronized(logs) {
            val ts = debugTimeFmt.format(Date())
            val l = "[$ts] $msg"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            logRevision.incrementAndGet()
            writeExternal(l)
        }
    }

    fun getLogsText(): String = synchronized(logs) { logs.joinToString("\n") }

    fun clearLogs() {
        synchronized(logs) {
            logs.clear()
            logRevision.incrementAndGet()
            debugLogFile?.let { f ->
                try { if (f.exists()) f.writeText("") } catch (_: Throwable) {}
            }
        }
        notifyListeners()
    }

    fun addListener(cb: () -> Unit) {
        listeners.add(cb)
    }

    fun removeListener(cb: () -> Unit) {
        listeners.remove(cb)
    }

    fun notifyListeners() {
        for (cb in listeners) {
            try { cb() } catch (_: Exception) {}
        }
    }

    fun uptimeSeconds(): Int {
        if (state != STATE_LOCAL && state != STATE_ONLINE || startedAtMs <= 0L) return 0
        return ((System.currentTimeMillis() - startedAtMs) / 1000L).toInt().coerceAtLeast(0)
    }

    fun formatKb(bytes: Long): String {
        val kb = bytes / 1024.0
        return if (kb >= 1024.0) String.format(Locale.US, "%.2f МБ", kb / 1024.0)
        else String.format(Locale.US, "%.0f КБ", kb)
    }

    fun formatUptime(sec: Int): String {
        val h = sec / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    }
}
