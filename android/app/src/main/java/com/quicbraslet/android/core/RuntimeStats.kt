package com.quicbraslet.android.core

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

    private const val MAX_LOG_LINES = 1200
    private val logs = ArrayDeque<String>(MAX_LOG_LINES + 50)
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
    private val debugTimeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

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

    private fun writeLogcat(line: String) {
        try {
            android.util.Log.d("QuicBraslet", line)
        } catch (_: Throwable) {
            // Safe no-op under JVM unit tests where android.util.Log is not mocked
        }
    }

    fun log(msg: String) {
        val line = synchronized(logs) {
            val ts = if (debugMode) debugTimeFmt.format(Date()) else timeFmt.format(Date())
            val l = "[$ts] $msg"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            l
        }
        writeLogcat(line)
        notifyListeners()
    }

    fun debug(msg: String) {
        if (!debugMode) return
        val line = synchronized(logs) {
            val ts = debugTimeFmt.format(Date())
            val l = "[$ts] $msg"
            if (logs.size >= MAX_LOG_LINES) logs.removeFirst()
            logs.addLast(l)
            l
        }
        writeLogcat(line)
    }

    fun getLogsText(): String = synchronized(logs) { logs.joinToString("\n") }

    fun clearLogs() {
        synchronized(logs) { logs.clear() }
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
