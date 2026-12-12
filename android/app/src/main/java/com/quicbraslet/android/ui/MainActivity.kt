package com.quicbraslet.android.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.UpdateInfo
import com.quicbraslet.android.core.UpdateManager
import com.quicbraslet.android.vpn.BrasletVpnService
import java.io.File
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var cfg: BrasletConfig
    private val handler = Handler(Looper.getMainLooper())

    private lateinit var btnLocal: Button
    private lateinit var btnOnline: Button
    private lateinit var lblServerBadge: TextView
    private lateinit var lblModeDesc: TextView
    private lateinit var btnPower: Button
    private lateinit var lblStatus: TextView
    private lateinit var lblStatusSub: TextView

    private lateinit var mTitle1: TextView
    private lateinit var mVal1: TextView
    private lateinit var mHint1: TextView
    private lateinit var mTitle2: TextView
    private lateinit var mVal2: TextView
    private lateinit var mHint2: TextView
    private lateinit var mTitle3: TextView
    private lateinit var mVal3: TextView
    private lateinit var mHint3: TextView

    private lateinit var btnLogToggle: Button
    private lateinit var logContainer: LinearLayout
    private lateinit var logScroll: ScrollView
    private lateinit var lblLogs: TextView
    private lateinit var devBadge: TextView
    private lateinit var updateBanner: LinearLayout
    private lateinit var lblUpdateBanner: TextView

    private var logVisible = false
    private var updateDialogOpen = false
    private var pendingInstallApk: File? = null
    private lateinit var currentVersion: String

    private val installPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { _ ->
        val apk = pendingInstallApk
        if (apk != null && apk.exists()) {
            if (packageManager.canRequestPackageInstalls()) {
                pendingInstallApk = null
                launchApkInstaller(apk)
            } else {
                Toast.makeText(this, "Разреши установку для QuicBraslet и нажми «Обновить» ещё раз.", Toast.LENGTH_LONG).show()
            }
        }
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            launchVpnService()
        } else {
            Toast.makeText(this, "Нужно разрешение Android VPN для перехвата трафика.", Toast.LENGTH_SHORT).show()
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val statsListener: () -> Unit = {
        handler.post { refreshUi() }
    }

    private val tickRunnable = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 800L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cfg = BrasletConfig.load(this)
        RuntimeStats.debugMode = cfg.debugMode
        currentVersion = UpdateManager.getCurrentVersion(this)
        setContentView(buildRootView())
        RuntimeStats.addListener(statsListener)
        refreshUi()

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        val fromNotif = intent?.getBooleanExtra(UpdateManager.EXTRA_OPEN_UPDATE, false) == true
        checkUpdatesAsync(manual = false, forceDialog = fromNotif)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(UpdateManager.EXTRA_OPEN_UPDATE, false)) {
            val cached = UpdateManager.latestAvailable
            if (cached != null) {
                showUpdateDialog(cached)
            } else {
                checkUpdatesAsync(manual = true, forceDialog = true)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        handler.post(tickRunnable)
        refreshUpdateBanner()
        if (!UpdateManager.shouldThrottleAutoCheck(this)) {
            checkUpdatesAsync(manual = false, forceDialog = false)
        }
    }

    override fun onPause() {
        handler.removeCallbacks(tickRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        RuntimeStats.removeListener(statsListener)
        handler.removeCallbacks(tickRunnable)
        super.onDestroy()
    }

    private fun dp(v: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics
    ).toInt()

    private fun roundedBg(fillHex: String, strokeHex: String, radiusDp: Int, strokeDp: Int = 1): GradientDrawable {
        return GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            setStroke(dp(strokeDp), Color.parseColor(strokeHex))
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun buildRootView(): View {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0D1117"))
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(20), dp(18), dp(24))
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(dp(18) + bars.left, dp(16) + bars.top, dp(18) + bars.right, dp(20) + bars.bottom)
            insets
        }
        scroll.addView(root)

        // Header
        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val title = TextView(this).apply {
            text = "QUIC-Браслет"
            setTextColor(Color.parseColor("#F0F6FC"))
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
        }
        val badge = TextView(this).apply {
            text = "v$currentVersion"
            setTextColor(Color.parseColor("#79C0FF"))
            textSize = 11f
            setTypeface(null, Typeface.BOLD)
            background = roundedBg("#1F2937", "#30363D", 8)
            setPadding(dp(8), dp(2), dp(8), dp(2))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(10) }
            setOnClickListener { checkUpdatesAsync(manual = true, forceDialog = true) }
        }
        devBadge = TextView(this).apply {
            text = "DEV"
            setTextColor(Color.parseColor("#F2CC60"))
            textSize = 10.5f
            setTypeface(null, Typeface.BOLD)
            background = roundedBg("#271E0B", "#D29922", 8)
            setPadding(dp(7), dp(2), dp(7), dp(2))
            visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(6) }
            setOnClickListener { openSettingsDialog() }
        }
        val spacer = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
        }
        val btnCheckUpd = TextView(this).apply {
            text = "Обновления"
            setTextColor(Color.parseColor("#8B949E"))
            textSize = 11.5f
            background = roundedBg("#161B22", "#30363D", 8)
            setPadding(dp(9), dp(4), dp(9), dp(4))
            setOnClickListener { checkUpdatesAsync(manual = true, forceDialog = true) }
        }
        hdrRow.addView(title)
        hdrRow.addView(badge)
        hdrRow.addView(devBadge)
        hdrRow.addView(spacer)
        hdrRow.addView(btnCheckUpd)
        root.addView(hdrRow)

        val subtitle = TextView(this).apply {
            text = "Android (без root): Локальный SNI + QUIC Connection Migration"
            setTextColor(Color.parseColor("#8B949E"))
            textSize = 12f
            setPadding(0, dp(4), 0, dp(12))
        }
        root.addView(subtitle)

        // Auto-Update Banner (hidden until a newer GitHub release is detected)
        updateBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBg("#0F2937", "#22D3EE", 12)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
            setOnClickListener {
                UpdateManager.latestAvailable?.let { showUpdateDialog(it) }
            }
        }
        lblUpdateBanner = TextView(this).apply {
            text = ""
            setTextColor(Color.parseColor("#A5F3FC"))
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnBannerUpd = TextView(this).apply {
            text = "Обновить"
            setTextColor(Color.parseColor("#0D1117"))
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            background = roundedBg("#22D3EE", "#22D3EE", 8)
            setPadding(dp(10), dp(5), dp(10), dp(5))
        }
        updateBanner.addView(lblUpdateBanner)
        updateBanner.addView(btnBannerUpd)
        root.addView(updateBanner)

        // Mode Card
        val modeCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg("#161B22", "#30363D", 14)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        val modeHdr = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val lblModeTitle = TextView(this).apply {
            text = "Режим подключения"
            setTextColor(Color.parseColor("#8B949E"))
            textSize = 11f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        lblServerBadge = TextView(this).apply {
            setTextColor(Color.parseColor("#6E7681"))
            textSize = 10.5f
        }
        modeHdr.addView(lblModeTitle)
        modeHdr.addView(lblServerBadge)
        modeCard.addView(modeHdr)

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8); bottomMargin = dp(8) }
        }
        btnLocal = Button(this).apply {
            text = "Локальный"
            isAllCaps = false
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f).apply { marginEnd = dp(6) }
            setOnClickListener { selectMode(BrasletConfig.MODE_LOCAL) }
        }
        btnOnline = Button(this).apply {
            text = "Онлайн"
            isAllCaps = false
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, dp(44), 1f).apply { marginStart = dp(6) }
            setOnClickListener { selectMode(BrasletConfig.MODE_ONLINE) }
        }
        btnRow.addView(btnLocal)
        btnRow.addView(btnOnline)
        modeCard.addView(btnRow)

        lblModeDesc = TextView(this).apply {
            setTextColor(Color.parseColor("#9DA7B3"))
            textSize = 12f
        }
        modeCard.addView(lblModeDesc)
        root.addView(modeCard)

        // Power Card
        val pwrCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            background = roundedBg("#161B22", "#30363D", 14)
            setPadding(dp(16), dp(22), dp(16), dp(20))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        btnPower = Button(this).apply {
            text = "Включить"
            isAllCaps = false
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(dp(136), dp(136))
            setOnClickListener { toggleConnection() }
        }
        lblStatus = TextView(this).apply {
            text = "Отключено"
            setTextColor(Color.parseColor("#F0F6FC"))
            textSize = 17f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding(0, dp(12), 0, dp(4))
        }
        lblStatusSub = TextView(this).apply {
            setTextColor(Color.parseColor("#8B949E"))
            textSize = 12f
            gravity = Gravity.CENTER
        }
        pwrCard.addView(btnPower)
        pwrCard.addView(lblStatus)
        pwrCard.addView(lblStatusSub)
        root.addView(pwrCard)

        // Metrics Strip (3 cards)
        val metRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
        }
        fun makeMetricCard(marginStartDp: Int, marginEndDp: Int): Triple<TextView, TextView, TextView> {
            val c = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = roundedBg("#161B22", "#262C36", 12)
                setPadding(dp(10), dp(9), dp(10), dp(9))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginStart = dp(marginStartDp)
                    marginEnd = dp(marginEndDp)
                }
            }
            val t = TextView(this).apply { setTextColor(Color.parseColor("#8B949E")); textSize = 11f }
            val v = TextView(this).apply {
                setTextColor(Color.parseColor("#F0F6FC")); textSize = 14.5f; setTypeface(null, Typeface.BOLD)
            }
            val h = TextView(this).apply { setTextColor(Color.parseColor("#6E7681")); textSize = 10f }
            c.addView(t); c.addView(v); c.addView(h)
            metRow.addView(c)
            return Triple(t, v, h)
        }
        val m1 = makeMetricCard(0, 4); mTitle1 = m1.first; mVal1 = m1.second; mHint1 = m1.third
        val m2 = makeMetricCard(4, 4); mTitle2 = m2.first; mVal2 = m2.second; mHint2 = m2.third
        val m3 = makeMetricCard(4, 0); mTitle3 = m3.first; mVal3 = m3.second; mHint3 = m3.third
        root.addView(metRow)

        // Action bar (Log + Sites & Server settings)
        val foot = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        btnLogToggle = Button(this).apply {
            text = "Журнал"
            isAllCaps = false
            textSize = 12.5f
            setTextColor(Color.parseColor("#C9D1D9"))
            background = roundedBg("#161B22", "#30363D", 10)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(6) }
            setOnClickListener {
                logVisible = !logVisible
                logContainer.visibility = if (logVisible) View.VISIBLE else View.GONE
                text = if (logVisible) "Скрыть журнал" else "Журнал"
                if (logVisible) {
                    lblLogs.text = RuntimeStats.getLogsText()
                    logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
                }
            }
        }
        val btnSettings = Button(this).apply {
            text = "Сайты и сервер"
            isAllCaps = false
            textSize = 12.5f
            setTextColor(Color.parseColor("#C9D1D9"))
            background = roundedBg("#161B22", "#30363D", 10)
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginStart = dp(6) }
            setOnClickListener { openSettingsDialog() }
        }
        foot.addView(btnLogToggle)
        foot.addView(btnSettings)
        root.addView(foot)

        // Collapsible log box + copy/clear toolbar
        logContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        lblLogs = TextView(this).apply {
            setTextColor(Color.parseColor("#C9D1D9"))
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        logScroll = ScrollView(this).apply {
            background = roundedBg("#0A0D12", "#262C36", 10)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(240))
            addView(lblLogs)
        }
        val logTools = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        val btnCopyLog = Button(this).apply {
            text = "Копировать лог"
            isAllCaps = false
            textSize = 11.5f
            setTextColor(Color.parseColor("#79C0FF"))
            background = roundedBg("#161B22", "#30363D", 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f).apply { marginEnd = dp(4) }
            setOnClickListener {
                val txt = RuntimeStats.getLogsText()
                val cm = getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Log", txt))
                Toast.makeText(this@MainActivity, "Лог скопирован (${txt.lines().size} строк)", Toast.LENGTH_SHORT).show()
            }
        }
        val btnClearLog = Button(this).apply {
            text = "Очистить"
            isAllCaps = false
            textSize = 11.5f
            setTextColor(Color.parseColor("#8B949E"))
            background = roundedBg("#161B22", "#30363D", 8)
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f).apply { marginStart = dp(4) }
            setOnClickListener {
                RuntimeStats.clearLogs()
                lblLogs.text = ""
            }
        }
        logTools.addView(btnCopyLog)
        logTools.addView(btnClearLog)
        logContainer.addView(logScroll)
        logContainer.addView(logTools)
        root.addView(logContainer)

        return scroll
    }

    private fun selectMode(mode: String) {
        if (cfg.mode == mode) return
        cfg = cfg.copy(mode = mode)
        BrasletConfig.save(this, cfg)
        refreshUi()
        if (RuntimeStats.state == RuntimeStats.STATE_LOCAL || RuntimeStats.state == RuntimeStats.STATE_ONLINE) {
            stopVpnService()
            if (mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
                openSettingsDialog()
                return
            }
            handler.postDelayed({ startWithConsentCheck() }, 350L)
        }
    }

    private fun toggleConnection() {
        when (RuntimeStats.state) {
            RuntimeStats.STATE_OFF -> {
                if (cfg.mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
                    openSettingsDialog()
                    return
                }
                startWithConsentCheck()
            }
            RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE -> stopVpnService()
        }
    }

    private fun startWithConsentCheck() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnConsentLauncher.launch(intent)
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopVpnService() {
        val intent = Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_STOP)
        startService(intent)
    }

    private fun refreshUi() {
        devBadge.visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
        val isOnlineMode = cfg.mode == BrasletConfig.MODE_ONLINE
        if (isOnlineMode) {
            btnOnline.background = roundedBg("#0F2937", "#22D3EE", 10)
            btnOnline.setTextColor(Color.parseColor("#79C0FF"))
            btnLocal.background = roundedBg("#0D1117", "#30363D", 10)
            btnLocal.setTextColor(Color.parseColor("#8B949E"))
            lblServerBadge.text = when {
                cfg.isUsingPublicHelper() -> "Встроенный сервер (QUIC + ИИ)"
                cfg.hasOnlineServer() -> "Помощник: ${cfg.euEndpoint}"
                else -> "Нажми «Сайты и сервер»"
            }
            lblModeDesc.text = if (cfg.isUsingPublicHelper()) {
                "YouTube, RuTracker, Discord и X идут на 95-98% напрямую; ChatGPT, Claude, Gemini и Grok — через встроенный EU-мост; Instagram и Telegram — локально."
            } else {
                "YouTube, RuTracker, Discord CDN и X идут на 95-98% напрямую с твоего IP. " +
                    "ChatGPT, Claude, Instagram, Telegram, Flibusta и Discord работают через твой сервер-помощник."
            }
        } else {
            btnLocal.background = roundedBg("#122B1E", "#3FB950", 10)
            btnLocal.setTextColor(Color.parseColor("#7EE787"))
            btnOnline.background = roundedBg("#0D1117", "#30363D", 10)
            btnOnline.setTextColor(Color.parseColor("#8B949E"))
            lblServerBadge.text = "Сервер не требуется"
            lblModeDesc.text =
                "Автономный обход без root и без серверов (разрез SNI + Discord голос). " +
                "Банки РФ и Госуслуги автоматически исключены из туннеля."
        }

        val st = RuntimeStats.state
        val up = RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())
        when (st) {
            RuntimeStats.STATE_CONNECTING -> {
                btnPower.text = "Запуск..."
                btnPower.isEnabled = false
                btnPower.background = roundedBg("#271E0B", "#D29922", 68, 4)
                btnPower.setTextColor(Color.parseColor("#F2CC60"))
                lblStatus.text = "Подключение..."
                lblStatusSub.text = if (isOnlineMode) "Подключаюсь к помощнику..." else "Запускаю локальный VpnService..."
            }
            RuntimeStats.STATE_ONLINE -> {
                btnPower.text = "Выключить"
                btnPower.isEnabled = true
                btnPower.background = roundedBg("#0C2530", "#22D3EE", 68, 4)
                btnPower.setTextColor(Color.parseColor("#A5F3FC"))
                lblStatus.text = "Активно: Онлайн"
                lblStatusSub.text = "QUIC-Браслет + TCP-мост | $up"
            }
            RuntimeStats.STATE_LOCAL -> {
                btnPower.text = "Выключить"
                btnPower.isEnabled = true
                btnPower.background = roundedBg("#102A1A", "#3FB950", 68, 4)
                btnPower.setTextColor(Color.parseColor("#A7F3D0"))
                lblStatus.text = "Активно: Локальный"
                lblStatusSub.text = "Без серверов (SNI + голос) | $up"
            }
            else -> {
                btnPower.text = "Включить"
                btnPower.isEnabled = true
                btnPower.background = roundedBg("#161B22", "#30363D", 68, 4)
                btnPower.setTextColor(Color.parseColor("#F0F6FC"))
                lblStatus.text = "Отключено"
                lblStatusSub.text = RuntimeStats.lastError ?: if (isOnlineMode) "95-98% прямой IP + Zero-MITM" else "Без серверов - 0 КБ"
            }
        }

        if (isOnlineMode) {
            val dB = RuntimeStats.directBytes.get()
            val rB = RuntimeStats.relayBytes.get()
            val pct = if (dB + rB > 0) (100.0 * dB / (dB + rB)) else 0.0
            mTitle1.text = "Напрямую"
            mVal1.text = RuntimeStats.formatKb(dB)
            mHint1.text = String.format(Locale.US, "%.0f%% твой IP", pct)
            mTitle2.text = "Браслет"
            mVal2.text = RuntimeStats.formatKb(rB)
            mHint2.text = "потоки ${RuntimeStats.quicDirectFlows.get()}/${RuntimeStats.quicFlows.get()}"
            mTitle3.text = "TCP-мост"
            mVal3.text = RuntimeStats.formatKb(RuntimeStats.tcpBridgeBytes.get())
            mHint3.text = "${RuntimeStats.tcpBridgeConns.get()} соед. | гол ${RuntimeStats.voiceBypassed.get()}"
        } else {
            mTitle1.text = "TCP-обход"
            mVal1.text = RuntimeStats.localTcpSplits.get().toString()
            mHint1.text = "QUIC->TCP: ${RuntimeStats.localQuicDrops.get()}"
            mTitle2.text = "Discord голос"
            mVal2.text = RuntimeStats.voiceBypassed.get().toString()
            mHint2.text = "свой decoy"
            mTitle3.text = "Сервер"
            mVal3.text = "0 КБ"
            mHint3.text = "автономно"
        }

        if (logVisible) {
            lblLogs.text = RuntimeStats.getLogsText()
            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        }
        refreshUpdateBanner()
    }

    private fun refreshUpdateBanner() {
        val info = UpdateManager.latestAvailable
        if (info != null && UpdateManager.compareVersions(info.version, currentVersion) > 0) {
            lblUpdateBanner.text = "Доступно обновление v${info.version}"
            updateBanner.visibility = View.VISIBLE
        } else {
            updateBanner.visibility = View.GONE
        }
    }

    private fun checkUpdatesAsync(manual: Boolean, forceDialog: Boolean) {
        if (manual) {
            Toast.makeText(this, "Проверяю обновления...", Toast.LENGTH_SHORT).show()
        }
        Thread {
            val info = UpdateManager.checkForUpdate(currentVersion)
            UpdateManager.markCheckedNow(this)
            handler.post {
                if (isFinishing || isDestroyed) return@post
                refreshUpdateBanner()
                if (info != null) {
                    val isNewNotification = !UpdateManager.wasVersionNotified(this, info.version)
                    if (isNewNotification) {
                        UpdateManager.showUpdateNotification(this, info)
                    }
                    if (forceDialog || manual || isNewNotification) {
                        showUpdateDialog(info)
                    }
                } else if (manual) {
                    Toast.makeText(this, "Установлена последняя версия v$currentVersion", Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }

    private fun showUpdateDialog(info: UpdateInfo) {
        if (updateDialogOpen || isFinishing || isDestroyed) return
        updateDialogOpen = true
        val sizeStr = if (info.apkSize > 0) String.format(Locale.US, "%.1f МБ", info.apkSize / 1048576.0) else "APK"
        val msg = buildString {
            append("Найдена новая версия QuicBraslet: v").append(info.version)
            append(" (сейчас v").append(currentVersion).append(").\n")
            append("Размер: ").append(sizeStr)
            if (info.notes.isNotBlank()) {
                append("\n\nЧто нового:\n").append(info.notes)
            }
        }
        AlertDialog.Builder(this)
            .setTitle("Доступно обновление v${info.version}")
            .setMessage(msg)
            .setOnDismissListener { updateDialogOpen = false }
            .setNegativeButton("Позже", null)
            .setPositiveButton("Обновить сейчас") { _, _ ->
                startApkDownloadAndInstall(info)
            }
            .show()
    }

    private fun startApkDownloadAndInstall(info: UpdateInfo) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(12))
        }
        val lblProg = TextView(this).apply {
            text = "Подключаюсь к GitHub..."
            textSize = 13f
            setPadding(0, 0, 0, dp(10))
        }
        val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            isIndeterminate = true
        }
        box.addView(lblProg)
        box.addView(bar)

        val dlg = AlertDialog.Builder(this)
            .setTitle("Загрузка v${info.version}")
            .setView(box)
            .setCancelable(false)
            .create()
        dlg.show()

        Thread {
            try {
                val updatesDir = File(cacheDir, "updates")
                val apkFile = UpdateManager.downloadApk(info, updatesDir) { got, total ->
                    handler.post {
                        if (total > 0) {
                            val pct = ((got * 100L) / total).toInt().coerceIn(0, 100)
                            bar.isIndeterminate = false
                            bar.progress = pct
                            lblProg.text = String.format(
                                Locale.US,
                                "Скачивание: %.1f / %.1f МБ (%d%%)",
                                got / 1048576.0, total / 1048576.0, pct
                            )
                        } else {
                            lblProg.text = String.format(Locale.US, "Скачивание: %.1f МБ...", got / 1048576.0)
                        }
                    }
                }
                handler.post {
                    try { dlg.dismiss() } catch (_: Exception) {}
                    installDownloadedApk(apkFile)
                }
            } catch (e: Exception) {
                handler.post {
                    try { dlg.dismiss() } catch (_: Exception) {}
                    Toast.makeText(this, "Ошибка загрузки: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }.start()
    }

    private fun installDownloadedApk(apkFile: File) {
        if (!packageManager.canRequestPackageInstalls()) {
            pendingInstallApk = apkFile
            AlertDialog.Builder(this)
                .setTitle("Разрешить установку обновлений")
                .setMessage("Чтобы QuicBraslet обновлялся сам, включи «Разрешение на установку» для этого приложения и вернись назад.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Открыть настройки") { _, _ ->
                    val i = Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:$packageName")
                    )
                    installPermLauncher.launch(i)
                }
                .show()
            return
        }
        launchApkInstaller(apkFile)
    }

    private fun launchApkInstaller(apkFile: File) {
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            Toast.makeText(this, "Не удалось запустить установщик: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun openSettingsDialog() {
        val scroll = ScrollView(this)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0D1117"))
            setPadding(dp(18), dp(14), dp(18), dp(14))
        }
        scroll.addView(box)

        fun label(txt: String) = TextView(this).apply {
            text = txt
            setTextColor(Color.parseColor("#8B949E"))
            textSize = 11.5f
            setPadding(0, dp(8), 0, dp(3))
        }

        fun input(value: String, hintTxt: String, password: Boolean = false) = EditText(this).apply {
            setText(value)
            hint = hintTxt
            setTextColor(Color.parseColor("#F0F6FC"))
            setHintTextColor(Color.parseColor("#6E7681"))
            textSize = 13f
            background = roundedBg("#161B22", "#30363D", 8)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            inputType = if (password) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            }
        }

        fun check(txt: String, checked: Boolean) = CheckBox(this).apply {
            text = txt
            isChecked = checked
            setTextColor(Color.parseColor("#E6EDF3"))
            textSize = 13f
        }

        box.addView(label("Основной сервер-помощник (host:port):"))
        val inEu = input(cfg.euEndpoint, "helper.example.com:8443")
        box.addView(inEu)

        box.addView(label("Доп. сервер Anycast (необязательно):"))
        val inMsk = input(cfg.mskEndpoint, "ru-helper.example.com:8443")
        box.addView(inMsk)

        box.addView(label("Токен доступа (от 8 символов):"))
        val inToken = input(cfg.token, "секретный токен", password = true)
        box.addView(inToken)

        val chkTls = check("Использовать TLS (рекомендуется)", cfg.useTls)
        box.addView(chkTls)

        // Live ping test row
        val pingRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        val btnPing = Button(this).apply {
            text = "Проверить связь"
            isAllCaps = false
            textSize = 12f
            setTextColor(Color.parseColor("#E6EDF3"))
            background = roundedBg("#161B22", "#30363D", 8)
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        val lblPing = TextView(this).apply {
            textSize = 11.5f
            setPadding(dp(10), 0, 0, 0)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnPing.setOnClickListener {
            val ep = DomainRouter.parseEndpoint(inEu.text.toString())
            val tok = inToken.text.toString().trim()
            if (ep == null) {
                lblPing.setTextColor(Color.parseColor("#F85149"))
                lblPing.text = "Укажи host:port"
                return@setOnClickListener
            }
            if (tok.length < 8) {
                lblPing.setTextColor(Color.parseColor("#F85149"))
                lblPing.text = "Токен короче 8 символов"
                return@setOnClickListener
            }
            btnPing.isEnabled = false
            lblPing.setTextColor(Color.parseColor("#D29922"))
            lblPing.text = "Проверяю..."
            val tls = chkTls.isChecked
            Thread {
                val (ok, msg) = HelperRelayClient.testConnection(ep.first, ep.second, tok, tls)
                handler.post {
                    btnPing.isEnabled = true
                    lblPing.setTextColor(Color.parseColor(if (ok) "#3FB950" else "#F85149"))
                    lblPing.text = msg
                }
            }.start()
        }
        pingRow.addView(btnPing)
        pingRow.addView(lblPing)
        box.addView(pingRow)

        val btnUsePublic = Button(this).apply {
            text = "Вернуть встроенный сервер (QUIC + ИИ)"
            isAllCaps = false
            textSize = 11.5f
            setTextColor(Color.parseColor("#79C0FF"))
            background = roundedBg("#0F2937", "#22D3EE", 8)
            setPadding(dp(10), dp(6), dp(10), dp(6))
            setOnClickListener {
                inEu.setText(BrasletConfig.PUBLIC_EU_ENDPOINT)
                inMsk.setText("")
                inToken.setText(BrasletConfig.PUBLIC_QUIC_TOKEN)
                chkTls.isChecked = true
                lblPing.setTextColor(Color.parseColor("#79C0FF"))
                lblPing.text = "Подставлен встроенный сервер (QUIC + ИИ)"
            }
        }
        box.addView(btnUsePublic)

        box.addView(label("Сайты через Zero-MITM помощник (Онлайн):"))
        val chkGpt = check("ChatGPT / OpenAI", cfg.enableChatGpt)
        val chkClaude = check("Claude / Anthropic", cfg.enableClaude)
        val chkIg = check("Instagram", cfg.enableInstagram)
        val chkTg = check("Telegram (чаты и медиа, IP-блок)", cfg.enableTelegram)
        val chkDisc = check("Discord (чат и обновления)", cfg.enableDiscordTcp)
        val chkBooks = check("Flibusta / ntc.party", cfg.enableBooksForums)
        box.addView(chkGpt); box.addView(chkClaude); box.addView(chkIg); box.addView(chkTg); box.addView(chkDisc); box.addView(chkBooks)

        box.addView(label("Свои домены (через запятую):"))
        val inExtra = input(cfg.extraDomains.joinToString(", "), "gemini.google.com, spotify.com")
        box.addView(inExtra)

        box.addView(label("Диагностика:"))
        val chkDebug = check("Режим разработки (лог всех запросов и ошибок)", cfg.debugMode)
        box.addView(chkDebug)

        AlertDialog.Builder(this)
            .setTitle("Сайты и сервер-помощник")
            .setView(scroll)
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить") { _, _ ->
                val euRaw = inEu.text.toString().trim()
                val mskRaw = inMsk.text.toString().trim()
                val tok = inToken.text.toString().trim()
                val extra = inExtra.text.toString().split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }
                cfg = cfg.copy(
                    euEndpoint = euRaw,
                    mskEndpoint = mskRaw,
                    token = tok,
                    useTls = chkTls.isChecked,
                    enableChatGpt = chkGpt.isChecked,
                    enableClaude = chkClaude.isChecked,
                    enableInstagram = chkIg.isChecked,
                    enableTelegram = chkTg.isChecked,
                    enableDiscordTcp = chkDisc.isChecked,
                    enableBooksForums = chkBooks.isChecked,
                    extraDomains = extra,
                    debugMode = chkDebug.isChecked,
                )
                RuntimeStats.debugMode = cfg.debugMode
                BrasletConfig.save(this, cfg)
                refreshUi()
                if (RuntimeStats.state == RuntimeStats.STATE_ONLINE || RuntimeStats.state == RuntimeStats.STATE_LOCAL) {
                    stopVpnService()
                    handler.postDelayed({ startWithConsentCheck() }, 350L)
                }
            }
            .show()
    }
}
