package com.quicbraslet.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.quicbraslet.android.R
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.UpdateManager
import com.quicbraslet.android.ui.MainActivity
import hev.htproxy.TProxyService
import java.io.File
import java.net.Inet6Address

class BrasletVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var router: LocalSocks5Router? = null
    private var updateThread: Thread? = null

    @Volatile
    private var starting = false

    @Volatile
    private var updateWatcherAlive = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                if (!starting) {
                    starting = true
                    Thread(::startTunnel, "vpn-start").start()
                }
            }
        }
        return START_STICKY
    }

    private fun startTunnel() {
        try {
            stopTunnelInternal(silent = true)
            val cfg = BrasletConfig.load(this)
            RuntimeStats.debugMode = cfg.debugMode
            val extDir = getExternalFilesDir(null)
            RuntimeStats.setDebugLogFile(if (extDir != null) File(extDir, "debug.log") else null, truncate = cfg.debugMode)
            RuntimeStats.reset()
            RuntimeStats.state = RuntimeStats.STATE_CONNECTING
            RuntimeStats.notifyListeners()
            val hasUnderlyingIpv6 = detectUnderlyingIpv6()
            if (cfg.debugMode) {
                logNetworkSnapshot(cfg, hasUnderlyingIpv6)
            }

            startForeground(NOTIF_ID, buildNotification("Подключение...", cfg.mode))

            val socksPort = 10808
            val localRouter = LocalSocks5Router(
                config = cfg,
                listenPort = socksPort,
                protectSocket = { sock -> protect(sock) },
                protectDatagram = { ds -> protect(ds) },
            )
            localRouter.start()
            router = localRouter

            val builder = Builder()
                .setSession("QuicBraslet")
                .setMtu(8500)
                .addAddress("198.18.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")

            // Capture IPv6 routes ONLY when underlying active network actually has global IPv6!
            // On IPv4-only mobile carriers, advertising fc00::1 + ::/0 tricks apps into broken IPv6 attempts.
            var hasIpv6 = false
            if (hasUnderlyingIpv6) {
                try {
                    builder.addAddress("fc00::1", 128)
                    builder.addRoute("::", 0)
                    hasIpv6 = true
                } catch (_: Exception) {}
            }

            // Never loop our own sockets or interfere with Russian banking / government apps
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            for (pkg in DomainRouter.BYPASS_ANDROID_PACKAGES) {
                try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("Не удалось создать Android VpnService интерфейс.")
            tunInterface = pfd

            val ipv6Line = if (hasIpv6) "\n                  ipv6: 'fc00::1'" else ""
            val tproxyLogLevel = if (cfg.debugMode) "info" else "warn"
            val confFile = File(cacheDir, "tproxy.yml")
            confFile.writeText(
                """
                tunnel:
                  mtu: 8500
                  ipv4: 198.18.0.1$ipv6Line
                socks5:
                  port: $socksPort
                  address: 127.0.0.1
                  udp: 'udp'
                misc:
                  task-stack-size: 81920
                  connect-timeout: 8000
                  tcp-read-write-timeout: 300000
                  udp-read-write-timeout: 60000
                  log-level: $tproxyLogLevel
                """.trimIndent() + "\n"
            )

            val ok = TProxyService.TProxyStartService(confFile.absolutePath, pfd.fd)
            if (!ok) {
                throw IllegalStateException("Не удалось запустить нативный туннель hev-socks5-tunnel.")
            }

            RuntimeStats.startedAtMs = System.currentTimeMillis()
            RuntimeStats.state = if (cfg.mode == BrasletConfig.MODE_ONLINE) {
                RuntimeStats.STATE_ONLINE
            } else {
                RuntimeStats.STATE_LOCAL
            }
            val title = if (cfg.mode == BrasletConfig.MODE_ONLINE) {
                "Активно: Онлайн (QUIC-Браслет)"
            } else {
                "Активно: Локальный (без серверов)"
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIF_ID, buildNotification(title, cfg.mode))
            RuntimeStats.log("[ГОТОВО] $title")
            RuntimeStats.notifyListeners()
            startUpdateWatcher()
        } catch (e: Exception) {
            val msg = e.message ?: e.javaClass.simpleName
            RuntimeStats.lastError = msg
            RuntimeStats.log("[ОШИБКА] $msg")
            stopTunnelInternal(silent = true)
            RuntimeStats.state = RuntimeStats.STATE_OFF
            RuntimeStats.notifyListeners()
            stopSelf()
        } finally {
            starting = false
        }
    }

    private fun detectUnderlyingIpv6(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return false
            val net = cm.activeNetwork ?: return false
            val lp = cm.getLinkProperties(net) ?: return false
            lp.linkAddresses.any { la ->
                val a = la.address
                a is Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress && !a.isMulticastAddress
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun logNetworkSnapshot(cfg: BrasletConfig, hasUnderlyingIpv6: Boolean) {
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val net = cm?.activeNetwork
            val caps = if (net != null) cm.getNetworkCapabilities(net) else null
            val lp = if (net != null) cm.getLinkProperties(net) else null
            val transports = buildList {
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) add("WIFI")
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) add("CELLULAR")
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) add("ETH")
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) add("VPN")
            }.joinToString("+").ifEmpty { "NONE" }
            val addrs = lp?.linkAddresses?.joinToString(",") { it.toString() } ?: "none"
            val dns = lp?.dnsServers?.joinToString(",") { it.hostAddress ?: "?" } ?: "none"
            val pDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp != null) {
                "active=${lp.isPrivateDnsActive}(${lp.privateDnsServerName ?: "auto"})"
            } else {
                "n/a"
            }
            val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && lp != null) lp.mtu else -1
            RuntimeStats.debug(
                "[DEV-NET] mode=${cfg.mode} pub=${cfg.isUsingPublicHelper()} net=$transports iface=${lp?.interfaceName} mtu=$mtu v6=$hasUnderlyingIpv6 pDns=$pDns"
            )
            RuntimeStats.debug("[DEV-NET] addrs=$addrs | dns=$dns")
        } catch (e: Exception) {
            RuntimeStats.debug("[DEV-NET] snapshot err: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun startUpdateWatcher() {
        updateWatcherAlive = false
        try { updateThread?.interrupt() } catch (_: Exception) {}
        updateWatcherAlive = true
        val t = Thread({
            try {
                // First check shortly after tunnel starts, then every 30 minutes while running
                Thread.sleep(15_000L)
                while (updateWatcherAlive) {
                    val cur = UpdateManager.getCurrentVersion(this)
                    val info = UpdateManager.checkForUpdate(cur)
                    UpdateManager.markCheckedNow(this)
                    if (info != null && !UpdateManager.wasVersionNotified(this, info.version)) {
                        RuntimeStats.log("[ОБНОВЛЕНИЕ] Доступна новая версия v${info.version}!")
                        UpdateManager.showUpdateNotification(this, info)
                        RuntimeStats.notifyListeners()
                    }
                    Thread.sleep(30 * 60 * 1000L)
                }
            } catch (_: InterruptedException) {
            } catch (_: Exception) {
            }
        }, "update-watcher")
        t.isDaemon = true
        updateThread = t
        t.start()
    }

    private fun stopTunnel() {
        stopTunnelInternal(silent = false)
        RuntimeStats.state = RuntimeStats.STATE_OFF
        RuntimeStats.notifyListeners()
    }

    private fun stopTunnelInternal(silent: Boolean) {
        updateWatcherAlive = false
        try { updateThread?.interrupt() } catch (_: Exception) {}
        updateThread = null
        try {
            if (TProxyService.TProxyIsRunning()) {
                TProxyService.TProxyStopService()
            }
        } catch (_: Exception) {}
        try { router?.stop() } catch (_: Exception) {}
        router = null
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null
        if (!silent) {
            RuntimeStats.log("[СТОП] Отключено.")
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {}
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun buildNotification(statusText: String, mode: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "QuicBraslet VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(ch)
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, BrasletVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val sub = if (mode == BrasletConfig.MODE_ONLINE) {
            "95-98% трафика напрямую + Zero-MITM помощник"
        } else {
            "Локальный разрез SNI + Discord голос"
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(statusText)
            .setContentText(sub)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Выключить", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.quicbraslet.android.START"
        const val ACTION_STOP = "com.quicbraslet.android.STOP"
        private const val CHANNEL_ID = "quic_braslet_vpn"
        private const val NOTIF_ID = 1001
    }
}
