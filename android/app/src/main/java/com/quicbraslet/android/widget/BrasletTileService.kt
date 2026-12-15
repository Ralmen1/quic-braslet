package com.quicbraslet.android.widget

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.quicbraslet.android.R
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.ui.MainActivity
import com.quicbraslet.android.vpn.BrasletVpnService

/**
 * Pure JVM-testable presentation model for the Android Quick Settings tile.
 */
data class BrasletTileVisual(
    val active: Boolean,
    val busy: Boolean,
    val label: String,
    val subtitle: String,
    val contentDescription: String,
)

object BrasletTileFormatter {
    const val LABEL = "QUIC-Браслет"

    fun resolve(state: String, configuredMode: String, activeProfileName: String): BrasletTileVisual {
        val cleanProfile = activeProfileName.trim()
        val configuredModeLabel = if (configuredMode == BrasletConfig.MODE_ONLINE) "Онлайн" else "Локальный"
        return when (state) {
            RuntimeStats.STATE_ONLINE -> {
                val sub = cleanProfile.ifEmpty { "Онлайн" }
                BrasletTileVisual(
                    active = true,
                    busy = false,
                    label = LABEL,
                    subtitle = sub,
                    contentDescription = "$LABEL: включён ($sub)",
                )
            }
            RuntimeStats.STATE_LOCAL -> BrasletTileVisual(
                active = true,
                busy = false,
                label = LABEL,
                subtitle = "Локальный",
                contentDescription = "$LABEL: включён (Локальный)",
            )
            RuntimeStats.STATE_CONNECTING, RuntimeStats.STATE_RECONNECTING -> BrasletTileVisual(
                active = true,
                busy = true,
                label = LABEL,
                subtitle = "Подключение...",
                contentDescription = "$LABEL: подключение",
            )
            RuntimeStats.STATE_ERROR -> BrasletTileVisual(
                active = false,
                busy = false,
                label = LABEL,
                subtitle = "Ошибка",
                contentDescription = "$LABEL: ошибка подключения",
            )
            else -> BrasletTileVisual(
                active = false,
                busy = false,
                label = LABEL,
                subtitle = "Выкл · $configuredModeLabel",
                contentDescription = "$LABEL: выключен ($configuredModeLabel)",
            )
        }
    }

    fun shouldStopOnClick(state: String): Boolean {
        return state == RuntimeStats.STATE_ONLINE ||
            state == RuntimeStats.STATE_LOCAL ||
            state == RuntimeStats.STATE_CONNECTING ||
            state == RuntimeStats.STATE_RECONNECTING
    }
}

/**
 * Android Quick Settings shade tile for one-tap start/stop of QuicBraslet.
 * Long-press opens MainActivity via ACTION_QS_TILE_PREFERENCES.
 */
class BrasletTileService : TileService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val statsListener: () -> Unit = {
        mainHandler.post { refreshTile() }
    }

    override fun onTileAdded() {
        super.onTileAdded()
        refreshTile()
    }

    override fun onStartListening() {
        super.onStartListening()
        RuntimeStats.addListener(statsListener)
        refreshTile()
    }

    override fun onStopListening() {
        RuntimeStats.removeListener(statsListener)
        super.onStopListening()
    }

    override fun onDestroy() {
        RuntimeStats.removeListener(statsListener)
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { handleToggleClick() }
        } else {
            handleToggleClick()
        }
    }

    private fun handleToggleClick() {
        val st = RuntimeStats.state
        if (BrasletTileFormatter.shouldStopOnClick(st)) {
            val stopIntent = Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_STOP)
            try {
                startService(stopIntent)
            } catch (_: Throwable) {
                openMainAndCollapse(autoConnect = false)
            }
            refreshTile()
            return
        }

        val cfg = BrasletConfig.load(this)
        if (cfg.mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
            openMainAndCollapse(autoConnect = false)
            return
        }

        // If Android VPN consent has not been granted yet, open MainActivity cleanly.
        if (VpnService.prepare(this) != null) {
            openMainAndCollapse(autoConnect = true)
            return
        }

        val startIntent = Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_START)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(startIntent)
            } else {
                startService(startIntent)
            }
            // Show immediate feedback in the open shade before VpnService thread updates RuntimeStats.
            applyVisual(
                BrasletTileFormatter.resolve(
                    state = RuntimeStats.STATE_CONNECTING,
                    configuredMode = cfg.mode,
                    activeProfileName = cfg.activeProfile().name,
                )
            )
        } catch (_: Throwable) {
            openMainAndCollapse(autoConnect = true)
        }
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openMainAndCollapse(autoConnect: Boolean) {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (autoConnect) putExtra(BrasletWidgetProvider.EXTRA_WIDGET_CONNECT, true)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    3010,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (_: Throwable) {
            try {
                startActivity(intent)
            } catch (_: Throwable) {}
        }
    }

    private fun refreshTile() {
        val cfg = try {
            BrasletConfig.load(this)
        } catch (_: Throwable) {
            BrasletConfig()
        }
        val visual = BrasletTileFormatter.resolve(
            state = RuntimeStats.state,
            configuredMode = cfg.mode,
            activeProfileName = RuntimeStats.activeProfileName,
        )
        applyVisual(visual)
    }

    private fun applyVisual(visual: BrasletTileVisual) {
        val tile = qsTile ?: return
        tile.state = if (visual.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = visual.label
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = visual.subtitle
        }
        tile.contentDescription = visual.contentDescription
        try {
            tile.icon = Icon.createWithResource(this, R.drawable.ic_qs_tile)
        } catch (_: Throwable) {}
        try {
            tile.updateTile()
        } catch (_: Throwable) {}
    }

    companion object {
        fun requestUpdate(context: Context) {
            try {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, BrasletTileService::class.java),
                )
            } catch (_: Throwable) {
                // Safe no-op under JVM unit tests or restricted ROM states
            }
        }

        enum class TileAddOutcome {
            ADDED,
            ALREADY_ADDED,
            DISMISSED,
            UNSUPPORTED,
        }

        /**
         * Prompts Android 13+ system dialog to add the tile directly into Quick Settings.
         */
        fun requestAddTile(context: Context, onResult: (TileAddOutcome) -> Unit) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                onResult(TileAddOutcome.UNSUPPORTED)
                return
            }
            try {
                val sbm = context.getSystemService(StatusBarManager::class.java)
                if (sbm == null) {
                    onResult(TileAddOutcome.UNSUPPORTED)
                    return
                }
                val cn = ComponentName(context.applicationContext, BrasletTileService::class.java)
                val icon = Icon.createWithResource(context, R.drawable.ic_qs_tile)
                sbm.requestAddTileService(
                    cn,
                    BrasletTileFormatter.LABEL,
                    icon,
                    context.mainExecutor,
                ) { code ->
                    val outcome = when (code) {
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> TileAddOutcome.ADDED
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> TileAddOutcome.ALREADY_ADDED
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED -> TileAddOutcome.DISMISSED
                        else -> TileAddOutcome.UNSUPPORTED
                    }
                    onResult(outcome)
                }
            } catch (_: Throwable) {
                onResult(TileAddOutcome.UNSUPPORTED)
            }
        }
    }
}
