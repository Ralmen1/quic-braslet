package com.quicbraslet.android.core

import java.util.Locale
import kotlin.math.abs

/**
 * Single monotonic-clock orbital phase controller for the Swiss Minimal 2.0 power ring.
 * Pure Kotlin (no Android framework imports) so unit tests verify exact phase continuity directly on JVM.
 */
class RingPhaseController(
    initialPeriodSec: Double = 50.0,
    private val clockSec: () -> Double = { System.nanoTime() / 1_000_000_000.0 },
    initialAngle: Double = 0.0,
) {
    var angle: Double = ((initialAngle % 360.0) + 360.0) % 360.0
        private set

    var periodSec: Double = initialPeriodSec.coerceIn(10.0, 100.0)
        private set

    var paused: Boolean = false
        private set

    private var lastTs: Double? = null

    fun tick(nowSec: Double? = null): Double {
        val ts = nowSec ?: clockSec()
        if (paused) {
            lastTs = ts
            return angle
        }
        val prev = lastTs
        lastTs = ts
        if (prev == null) return angle
        val dt = ts - prev
        if (dt > 0.0 && dt <= 5.0) {
            angle = (angle + 360.0 * dt / periodSec) % 360.0
        }
        return angle
    }

    /** Commit elapsed time under the OLD period before switching to the new period (zero phase jump). */
    fun setPeriod(newPeriodSec: Double, nowSec: Double? = null): Double {
        tick(nowSec)
        periodSec = newPeriodSec.coerceIn(10.0, 100.0)
        return angle
    }

    fun pause(nowSec: Double? = null): Double {
        if (!paused) {
            tick(nowSec)
            paused = true
        }
        return angle
    }

    fun resume(nowSec: Double? = null): Double {
        val ts = nowSec ?: clockSec()
        paused = false
        lastTs = ts
        return angle
    }
}

data class TrafficSample(
    val tsSec: Double,
    val rxMbps: Double?,
    val txMbps: Double?,
    val totalMbps: Double?,
    val windowBytes: Long?,
    val sessionBytes: Long?,
    val latencyMs: Long?,
)

class TrafficSampler(private val windowSeconds: Int = 30) {
    private val samples = ArrayDeque<TrafficSample>(windowSeconds + 2)
    private val deltas = ArrayDeque<Pair<Double, Long>>(windowSeconds + 4)
    private var prevTs: Double? = null
    private var prevRx: Long? = null
    private var prevTx: Long? = null

    fun reset() {
        samples.clear()
        deltas.clear()
        prevTs = null
        prevRx = null
        prevTx = null
    }

    fun snapshot(): List<TrafficSample> = samples.toList()

    fun latest(): TrafficSample? = samples.lastOrNull()

    fun record(
        rxBytes: Long?,
        txBytes: Long?,
        latencyMs: Long?,
        nowSec: Double = System.nanoTime() / 1_000_000_000.0,
    ): TrafficSample {
        if (rxBytes == null || txBytes == null) {
            prevTs = null
            prevRx = null
            prevTx = null
            val s = TrafficSample(nowSec, null, null, null, null, null, latencyMs)
            appendSample(s)
            return s
        }
        val rx = rxBytes.coerceAtLeast(0L)
        val tx = txBytes.coerceAtLeast(0L)
        val total = rx + tx
        val pTs = prevTs
        val pRx = prevRx
        val pTx = prevTx

        val rxMbps: Double
        val txMbps: Double
        val deltaTotal: Long
        if (pTs == null || pRx == null || pTx == null) {
            rxMbps = 0.0
            txMbps = 0.0
            deltaTotal = 0L
        } else {
            val dt = nowSec - pTs
            if (dt <= 0.01 || rx < pRx || tx < pTx) {
                // Counter reset or duplicate timestamp -> re-baseline cleanly without spikes
                rxMbps = 0.0
                txMbps = 0.0
                deltaTotal = 0L
            } else {
                val dRx = rx - pRx
                val dTx = tx - pTx
                deltaTotal = dRx + dTx
                rxMbps = (dRx.toDouble() / dt) / 1_048_576.0
                txMbps = (dTx.toDouble() / dt) / 1_048_576.0
            }
        }
        prevTs = nowSec
        prevRx = rx
        prevTx = tx

        deltas.addLast(nowSec to deltaTotal)
        val cutoff = nowSec - windowSeconds.toDouble()
        while (deltas.isNotEmpty() && deltas.first().first < cutoff) {
            deltas.removeFirst()
        }
        var winSum = 0L
        for ((_, b) in deltas) winSum += b

        val sample = TrafficSample(
            tsSec = nowSec,
            rxMbps = rxMbps,
            txMbps = txMbps,
            totalMbps = rxMbps + txMbps,
            windowBytes = winSum,
            sessionBytes = total,
            latencyMs = latencyMs,
        )
        appendSample(sample)
        return sample
    }

    private fun appendSample(s: TrafficSample) {
        if (samples.size >= windowSeconds + 1) samples.removeFirst()
        samples.addLast(s)
    }
}

enum class LogCategory(val key: String, val labelRu: String) {
    INFO("info", "Инфо"),
    SUCCESS("success", "Успех"),
    WARN("warn", "Внимание"),
    ERROR("error", "Ошибки"),
}

data class LogEntry(
    val seq: Long,
    val ts: String,
    val category: LogCategory,
    val text: String,
)

data class HelperProbeResult(
    val ok: Boolean,
    val category: String, // "ok" | "timeout" | "tls" | "auth" | "unreachable" | "cancelled"
    val rttMs: Int?,
    val usedTls: Boolean,
    val dnsOk: Boolean,
    val message: String,
)

object UiFormatters {
    fun formatSpeedMbps(v: Double?): String {
        if (v == null || v.isNaN() || v.isInfinite()) return "—"
        val s = if (v >= 100.0) String.format(Locale.US, "%.0f МБ/с", v)
        else String.format(Locale.US, "%.1f МБ/с", v)
        return s.replace('.', ',')
    }

    fun formatBytesRu(bytes: Long?): String {
        if (bytes == null) return "—"
        val b = bytes.coerceAtLeast(0L)
        return when {
            b >= 1_073_741_824L -> String.format(Locale.US, "%.2f ГБ", b / 1_073_741_824.0).replace('.', ',')
            b >= 1_048_576L -> String.format(Locale.US, "%.2f МБ", b / 1_048_576.0).replace('.', ',')
            b >= 1024L -> "${b / 1024L} КБ"
            else -> "$b Б"
        }
    }

    fun formatLatencyMs(ms: Long?): String {
        if (ms == null || ms < 0L) return "—"
        return "$ms мс"
    }

    fun classifyLogCategory(msg: String): LogCategory {
        val up = msg.uppercase(Locale.ROOT)
        return when {
            up.contains("[ОШИБКА]") || up.contains("ERROR") || up.contains("TLS_PIN_MISMATCH") || up.contains("UNAUTHORIZED") -> LogCategory.ERROR
            up.contains("[АВТООТКАТ") || up.contains("[DNS/DOH]") || up.contains("WARN") || up.contains("ВНИМАНИЕ") -> LogCategory.WARN
            up.contains("[ГОТОВО]") || up.contains("[НАПРЯМУЮ]") || up.contains("ПОДКЛЮЧЕНО") || up.contains("ОТВЕТ ЗА") -> LogCategory.SUCCESS
            else -> LogCategory.INFO
        }
    }

    fun classifyHelperError(rawMsg: String): Pair<String, String> {
        val low = rawMsg.lowercase(Locale.ROOT)
        return when {
            low.contains("tls_pin_mismatch") || low.contains("отпечаток") ->
                "tls" to "Ошибка TLS: отпечаток ключа сервера не совпал"
            low.contains("ssl") || low.contains("tls") || low.contains("certificate") || low.contains("handshake") ->
                "tls" to "Ошибка TLS при подключении к серверу"
            low.contains("rate_limited") ->
                "auth" to "Отказ авторизации: слишком много попыток"
            low.contains("unauthorized") || low.contains("rejected auth") || low.contains("bad_auth") ->
                "auth" to "Отказ авторизации: неверный токен"
            low.contains("timed out") || low.contains("timeout") ->
                "timeout" to "Таймаут ожидания ответа от сервера"
            else ->
                "unreachable" to "Сервер недоступен или отклонил соединение"
        }
    }

    fun angularDeltaDeg(a: Double, b: Double): Double {
        val d = abs((b - a + 540.0) % 360.0 - 180.0)
        return d
    }
}
