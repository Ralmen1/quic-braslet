package com.quicbraslet.android.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Authenticated TLS/TCP client for server/helper_server.py (Zero SSH!).
 * Protects all underlying sockets via VpnService.protect() callback so traffic never loops into TUN.
 */
class HelperRelayClient(
    val name: String,
    private val host: String,
    private val port: Int,
    private val token: String,
    private val useTls: Boolean,
    private val protectSocket: (Socket) -> Boolean = { true },
) {
    private val writeLock = Any()
    private val callbacks = ConcurrentHashMap<String, (ByteArray) -> Unit>()
    private val dnsWaiters = ConcurrentHashMap<String, Pair<CountDownLatch, Array<String?>>>()
    private val dnsSeq = AtomicInteger(0)

    @Volatile
    private var closed = false

    private val sock: Socket = connectHelperSocket(host, port, useTls, 8000, protectSocket)
    private val out: OutputStream = sock.getOutputStream()
    private val inp: BufferedInputStream = BufferedInputStream(sock.getInputStream())

    init {
        sock.soTimeout = 8000
        out.write("AUTH $token QUIC_MUX\n".toByteArray(Charsets.UTF_8))
        out.flush()
        val resp = readLineAscii(inp)
        if (!resp.startsWith("OK")) {
            sock.close()
            throw IllegalStateException("Helper $name ($host:$port) rejected auth: $resp")
        }
        sock.soTimeout = 0
        Thread(::readLoop, "relay-$name").apply { isDaemon = true }.start()
    }

    private fun sendLine(line: String) {
        if (closed) return
        synchronized(writeLock) {
            if (closed) return
            try {
                out.write((line + "\n").toByteArray(Charsets.US_ASCII))
                out.flush()
            } catch (_: Exception) {
            }
        }
    }

    private fun readLoop() {
        try {
            while (!closed) {
                val line = readLineAscii(inp)
                if (line.isEmpty()) {
                    if (sock.isClosed) break
                    continue
                }
                val sp1 = line.indexOf(' ')
                if (sp1 <= 0) continue
                val cmd = line.substring(0, sp1)
                if (cmd == "R") {
                    val sp2 = line.indexOf(' ', sp1 + 1)
                    if (sp2 > sp1) {
                        val fid = line.substring(sp1 + 1, sp2)
                        val b64 = line.substring(sp2 + 1)
                        val cb = callbacks[fid]
                        if (cb != null) {
                            try {
                                cb(Base64.getDecoder().decode(b64))
                            } catch (_: Exception) {
                            }
                        }
                    }
                } else if (cmd == "DNS") {
                    val sp2 = line.indexOf(' ', sp1 + 1)
                    val reqId = if (sp2 > sp1) line.substring(sp1 + 1, sp2) else line.substring(sp1 + 1)
                    val ip = if (sp2 > sp1) line.substring(sp2 + 1).trim() else ""
                    val waiter = dnsWaiters.remove(reqId)
                    if (waiter != null) {
                        waiter.second[0] = ip
                        waiter.first.countDown()
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    fun resolveHost(targetHost: String, timeoutMs: Long = 2000L): String? {
        if (closed) return null
        val reqId = dnsSeq.incrementAndGet().toString()
        val latch = CountDownLatch(1)
        val box = arrayOfNulls<String>(1)
        dnsWaiters[reqId] = latch to box
        sendLine("D $reqId $targetHost")
        if (latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            val ip = box[0]
            if (!ip.isNullOrEmpty() && !ip.startsWith("127.") && ip != "0.0.0.0") return ip
        }
        dnsWaiters.remove(reqId)
        return null
    }

    fun openFlow(fid: String, dstIp: String, dstPort: Int, onRecv: (ByteArray) -> Unit) {
        callbacks[fid] = onRecv
        sendLine("O $fid $dstIp $dstPort")
    }

    fun send(fid: String, data: ByteArray, length: Int = data.size) {
        if (!callbacks.containsKey(fid)) return
        val slice = if (length == data.size) data else data.copyOf(length)
        val b64 = Base64.getEncoder().encodeToString(slice)
        sendLine("S $fid $b64")
    }

    fun closeFlow(fid: String) {
        if (callbacks.remove(fid) != null) {
            sendLine("C $fid")
        }
    }

    fun close() {
        if (closed) return
        closed = true
        callbacks.clear()
        for ((_, w) in dnsWaiters) w.first.countDown()
        dnsWaiters.clear()
        try {
            synchronized(writeLock) {
                out.write("Q\n".toByteArray(Charsets.US_ASCII))
                out.flush()
            }
        } catch (_: Exception) {
        }
        try { sock.close() } catch (_: Exception) {}
    }

    companion object {
        private val trustAllCtx: SSLContext by lazy {
            val tm = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            SSLContext.getInstance("TLS").apply { init(null, tm, SecureRandom()) }
        }

        fun connectHelperSocket(
            host: String,
            port: Int,
            useTls: Boolean,
            timeoutMs: Int,
            protectSocket: (Socket) -> Boolean = { true }
        ): Socket {
            val raw = Socket()
            protectSocket(raw)
            raw.tcpNoDelay = true
            raw.connect(InetSocketAddress(host, port), timeoutMs)
            if (!useTls) return raw
            val sslSock = trustAllCtx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
            sslSock.soTimeout = timeoutMs
            sslSock.startHandshake()
            return sslSock
        }

        fun openTcpBridge(
            helperHost: String,
            helperPort: Int,
            token: String,
            useTls: Boolean,
            targetHost: String,
            targetPort: Int,
            protectSocket: (Socket) -> Boolean = { true }
        ): Pair<Socket, String> {
            val s = connectHelperSocket(helperHost, helperPort, useTls, 8000, protectSocket)
            s.soTimeout = 8000
            val out = s.getOutputStream()
            out.write("AUTH $token TCP_BRIDGE $targetHost $targetPort\n".toByteArray(Charsets.UTF_8))
            out.flush()
            val resp = readLineRaw(s)
            if (!resp.startsWith("OK")) {
                s.close()
                throw IllegalStateException("TCP_BRIDGE failed for $targetHost:$targetPort: $resp")
            }
            s.soTimeout = 0
            val ip = resp.substringAfter(" ", "")
            return s to ip
        }

        fun testConnection(
            host: String,
            port: Int,
            token: String,
            useTls: Boolean,
            protectSocket: (Socket) -> Boolean = { true }
        ): Pair<Boolean, String> {
            val t0 = System.nanoTime()
            var rc: HelperRelayClient? = null
            return try {
                rc = HelperRelayClient("TEST", host, port, token, useTls, protectSocket)
                val rttMs = ((System.nanoTime() - t0) / 1_000_000L).toInt()
                val ip = rc.resolveHost("chatgpt.com", 2500L)
                if (ip != null) {
                    true to "Связь ОК ($rttMs мс, IPv4 DNS готов)"
                } else {
                    true to "Связь ОК ($rttMs мс)"
                }
            } catch (e: Exception) {
                false to "Ошибка: ${e.message ?: e.javaClass.simpleName}"
            } finally {
                rc?.close()
            }
        }

        private fun readLineAscii(inp: BufferedInputStream): String {
            val buf = ByteArrayOutputStream(128)
            while (true) {
                val b = inp.read()
                if (b == -1) break
                if (b == '\n'.code) break
                if (b != '\r'.code) buf.write(b)
                if (buf.size() > 65536) break
            }
            return buf.toString("US-ASCII").trim()
        }

        private fun readLineRaw(s: Socket): String {
            val inp = s.getInputStream()
            val buf = ByteArrayOutputStream(64)
            while (true) {
                val b = inp.read()
                if (b == -1 || b == '\n'.code) break
                if (b != '\r'.code) buf.write(b)
                if (buf.size() > 1024) break
            }
            return buf.toString("US-ASCII").trim()
        }
    }
}
