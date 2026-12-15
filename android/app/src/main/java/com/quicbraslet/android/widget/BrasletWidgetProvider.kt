package com.quicbraslet.android.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.view.View
import android.widget.RemoteViews
import com.quicbraslet.android.R
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.UiFormatters
import com.quicbraslet.android.ui.MainActivity
import com.quicbraslet.android.vpn.BrasletVpnService

/**
 * Home screen widget matching Swiss Minimal 2.0 (push-updated on state/config changes, zero background polling).
 */
class BrasletWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (id in appWidgetIds) {
            appWidgetManager.updateAppWidget(id, buildRemoteViews(context))
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_TOGGLE_POWER -> handleTogglePower(context)
            ACTION_TOGGLE_MODE -> handleToggleMode(context)
        }
    }

    private fun handleTogglePower(context: Context) {
        val st = RuntimeStats.state
        if (st == RuntimeStats.STATE_LOCAL || st == RuntimeStats.STATE_ONLINE ||
            st == RuntimeStats.STATE_CONNECTING || st == RuntimeStats.STATE_RECONNECTING
        ) {
            val stopIntent = Intent(context, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_STOP)
            context.startService(stopIntent)
            return
        }
        val cfg = BrasletConfig.load(context)
        if (cfg.mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
            openMainForAction(context, autoConnect = false)
            return
        }
        // If OS VPN consent is needed, open MainActivity cleanly instead of failing silently
        if (VpnService.prepare(context) != null) {
            openMainForAction(context, autoConnect = true)
            return
        }
        startVpn(context)
    }

    private fun handleToggleMode(context: Context) {
        val cfg = BrasletConfig.load(context)
        val nextMode = if (cfg.mode == BrasletConfig.MODE_ONLINE) BrasletConfig.MODE_LOCAL else BrasletConfig.MODE_ONLINE
        val updated = cfg.copy(mode = nextMode)
        BrasletConfig.save(context, updated)
        updateAllWidgets(context)

        if (RuntimeStats.isActiveState()) {
            if (nextMode == BrasletConfig.MODE_ONLINE && !updated.hasOnlineServer()) {
                val stopIntent = Intent(context, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_STOP)
                context.startService(stopIntent)
                openMainForAction(context, autoConnect = false)
                return
            }
            if (VpnService.prepare(context) != null) {
                openMainForAction(context, autoConnect = true)
                return
            }
            startVpn(context)
        }
    }

    private fun startVpn(context: Context) {
        val intent = Intent(context, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    private fun openMainForAction(context: Context, autoConnect: Boolean) {
        val i = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (autoConnect) putExtra(EXTRA_WIDGET_CONNECT, true)
        }
        context.startActivity(i)
    }

    companion object {
        const val ACTION_TOGGLE_POWER = "com.quicbraslet.android.widget.TOGGLE_POWER"
        const val ACTION_TOGGLE_MODE = "com.quicbraslet.android.widget.TOGGLE_MODE"
        const val EXTRA_WIDGET_CONNECT = "com.quicbraslet.android.WIDGET_CONNECT"

        fun updateAllWidgets(context: Context) {
            BrasletTileService.requestUpdate(context)
            try {
                val mgr = AppWidgetManager.getInstance(context) ?: return
                val cn = ComponentName(context, BrasletWidgetProvider::class.java)
                val ids = mgr.getAppWidgetIds(cn)
                if (ids == null || ids.isEmpty()) return
                val views = buildRemoteViews(context)
                for (id in ids) {
                    mgr.updateAppWidget(id, views)
                }
            } catch (_: Throwable) {
                // Safe no-op under JVM unit tests
            }
        }

        private fun buildRemoteViews(context: Context): RemoteViews {
            val rv = RemoteViews(context.packageName, R.layout.widget_braslet)
            val cfg = BrasletConfig.load(context)
            val st = RuntimeStats.state
            val isActive = st == RuntimeStats.STATE_LOCAL || st == RuntimeStats.STATE_ONLINE
            val isBusy = st == RuntimeStats.STATE_CONNECTING || st == RuntimeStats.STATE_RECONNECTING

            val (statusTxt, statusColor, pwrBg) = when {
                isActive -> Triple("Подключено", Color.parseColor("#00DF9A"), R.drawable.bg_widget_power_on)
                isBusy -> Triple("Подключение...", Color.parseColor("#FBBF24"), R.drawable.bg_widget_power_warn)
                st == RuntimeStats.STATE_ERROR -> Triple("Ошибка", Color.parseColor("#F87171"), R.drawable.bg_widget_power_off)
                else -> Triple("Отключено", Color.parseColor("#B6BCCB"), R.drawable.bg_widget_power_off)
            }
            rv.setTextViewText(R.id.widget_status, statusTxt)
            rv.setTextColor(R.id.widget_status, statusColor)
            rv.setInt(R.id.widget_btn_power, "setBackgroundResource", pwrBg)

            if (isActive && RuntimeStats.startedElapsedMs > 0L) {
                rv.setViewVisibility(R.id.widget_chronometer, View.VISIBLE)
                rv.setViewVisibility(R.id.widget_timer_idle, View.GONE)
                rv.setChronometer(R.id.widget_chronometer, RuntimeStats.startedElapsedMs, "%s", true)
            } else {
                rv.setViewVisibility(R.id.widget_chronometer, View.GONE)
                rv.setViewVisibility(R.id.widget_timer_idle, View.VISIBLE)
                rv.setChronometer(R.id.widget_chronometer, SystemClock.elapsedRealtime(), "%s", false)
                rv.setTextViewText(R.id.widget_timer_idle, if (isBusy) "..." else "00:00:00")
            }

            val lat = RuntimeStats.lastLatencyMs.get().let { if (isActive && it >= 0L) it else null }
            rv.setTextViewText(R.id.widget_latency, UiFormatters.formatLatencyMs(lat))

            val modeLabel = if (cfg.mode == BrasletConfig.MODE_ONLINE) "Онлайн ⇄" else "Локальный ⇄"
            rv.setTextViewText(R.id.widget_mode_val, modeLabel)

            val openIntent = PendingIntent.getActivity(
                context, 3001,
                Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val pwrIntent = PendingIntent.getBroadcast(
                context, 3002,
                Intent(context, BrasletWidgetProvider::class.java).setAction(ACTION_TOGGLE_POWER),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val modeIntent = PendingIntent.getBroadcast(
                context, 3003,
                Intent(context, BrasletWidgetProvider::class.java).setAction(ACTION_TOGGLE_MODE),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            rv.setOnClickPendingIntent(R.id.widget_root, openIntent)
            rv.setOnClickPendingIntent(R.id.widget_btn_power, pwrIntent)
            rv.setOnClickPendingIntent(R.id.widget_row_mode, modeIntent)
            return rv
        }
    }
}
