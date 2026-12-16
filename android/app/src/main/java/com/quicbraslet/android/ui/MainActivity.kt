package com.quicbraslet.android.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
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
import android.text.TextUtils
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.RingPhaseController
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.ServerProfile
import com.quicbraslet.android.core.UiFormatters
import com.quicbraslet.android.core.UpdateInfo
import com.quicbraslet.android.core.UpdateManager
import com.quicbraslet.android.vpn.BrasletVpnService
import com.quicbraslet.android.widget.BrasletTileService
import com.quicbraslet.android.widget.BrasletWidgetProvider
import java.io.File
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {

    private lateinit var cfg: BrasletConfig
    private var pal: UiPalette = uiPaletteFor(BrasletConfig.THEME_DARK, "emerald")
    private val handler = Handler(Looper.getMainLooper())
    private val phaseCtrl = RingPhaseController(initialPeriodSec = 50.0)

    private lateinit var rootFrame: FrameLayout
    private lateinit var rootScroll: ScrollView
    private lateinit var rootContent: LinearLayout

    private lateinit var lblTitle: TextView
    private lateinit var devBadge: TextView
    private lateinit var btnTheme: SwissIconView
    private lateinit var btnConsole: SwissIconView
    private lateinit var btnSettings: SwissIconView

    private lateinit var updateBanner: LinearLayout
    private lateinit var lblUpdateBanner: TextView
    private lateinit var btnBannerUpd: TextView

    private lateinit var statusPill: LinearLayout
    private lateinit var statusDot: View
    private lateinit var lblStatusPill: TextView
    private lateinit var icoStatusChev: SwissIconView

    private lateinit var btnPower: SwissRingButtonView
    private lateinit var lblTimer: TextView

    private lateinit var segCard: FrameLayout
    private lateinit var segPill: View
    private lateinit var btnLocal: TextView
    private lateinit var btnOnline: TextView

    private lateinit var metricsBar: LinearLayout
    private lateinit var lblRx: TextView
    private lateinit var divM1: View
    private lateinit var lblTx: TextView
    private lateinit var divM2: View
    private lateinit var icoBars: SwissIconView
    private lateinit var lblLat: TextView
    private lateinit var icoUp: SwissIconView
    private lateinit var btnStatsCompact: TextView

    private lateinit var toastCard: LinearLayout
    private lateinit var toastIcon: SwissIconView
    private lateinit var lblToast: TextView
    private lateinit var btnToastClose: TextView
    private var lastToastText = ""
    private var toastAnimGen = 0
    private var lastDisplayedState = ""
    private val hideToastRunnable = Runnable { hideToastAnimated() }

    private lateinit var sheetHost: SheetHostController
    private var ringPreviewRef: SwissRingButtonView? = null

    private var isResumedState = false
    private var updateDialogOpen = false
    private var pendingInstallApk: File? = null
    private lateinit var currentVersion: String
    private var lastPaletteKey = ""
    private var lastAnimatedMode = ""
    private var prevStateSeen = RuntimeStats.STATE_OFF
    private var prevWorkingProfileId: String? = null
    private var pendingSwitchFromProfileId: String? = null
    private val updateCheckInFlight = AtomicBoolean(false)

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
            showToast("Нужно разрешение Android VPN", force = true)
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val statsListener: () -> Unit = {
        handler.post { onRuntimeStateUpdated() }
    }

    private val ringTickRunnable = object : Runnable {
        override fun run() {
            if (!shouldAnimateRing()) return
            phaseCtrl.tick()
            btnPower.invalidate()
            val pv = ringPreviewRef
            if (pv != null && pv.isAttachedToWindow) {
                pv.invalidate()
            } else if (pv != null) {
                ringPreviewRef = null
            }
            handler.postDelayed(this, 33L)
        }
    }

    private val oneSecTickRunnable = object : Runnable {
        override fun run() {
            RuntimeStats.sampleTrafficNow()
            refreshUi()
            sheetHost.currentPage()?.refreshLive()
            handler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        cfg = BrasletConfig.load(this)
        pal = uiPaletteFor(cfg.theme, cfg.ringColor)
        phaseCtrl.setPeriod(cfg.ringPeriodSec.toDouble())
        RuntimeStats.debugMode = cfg.debugMode
        RuntimeStats.setSecretRedactionValues(cfg.allCustomSecrets())
        currentVersion = UpdateManager.getCurrentVersion(this)

        setContentView(buildRootView())
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (sheetHost.isOpen()) {
                    sheetHost.requestBack()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                    isEnabled = true
                }
            }
        })

        refreshUi()
        btnPower.post {
            if (!btnPower.isInTouchMode && !sheetHost.isOpen()) {
                btnPower.requestFocus()
            }
        }
        if (BrasletConfig.lastLoadError.isNotEmpty()) {
            showToast("Ошибка чтения настроек", force = true)
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        if (intent?.getBooleanExtra(BrasletWidgetProvider.EXTRA_WIDGET_CONNECT, false) == true) {
            startWithConsentCheck()
        }
        handleIncomingProfileUri(intent)
        val fromNotif = intent?.getBooleanExtra(UpdateManager.EXTRA_OPEN_UPDATE, false) == true
        checkUpdatesAsync(manual = false, forceDialog = fromNotif)
    }

    override fun onStart() {
        super.onStart()
        RuntimeStats.addListener(statsListener)
        refreshUi()
    }

    override fun onStop() {
        RuntimeStats.removeListener(statsListener)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        isResumedState = true
        phaseCtrl.resume()
        syncRingTicker()
        handler.removeCallbacks(oneSecTickRunnable)
        handler.post(oneSecTickRunnable)
        refreshUpdateBanner()
        if (!UpdateManager.shouldThrottleAutoCheck(this)) {
            checkUpdatesAsync(manual = false, forceDialog = false)
        }
    }

    override fun onPause() {
        isResumedState = false
        phaseCtrl.pause()
        handler.removeCallbacks(ringTickRunnable)
        handler.removeCallbacks(oneSecTickRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        RuntimeStats.removeListener(statsListener)
        handler.removeCallbacks(ringTickRunnable)
        handler.removeCallbacks(oneSecTickRunnable)
        handler.removeCallbacks(hideToastRunnable)
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(BrasletWidgetProvider.EXTRA_WIDGET_CONNECT, false)) {
            startWithConsentCheck()
        }
        handleIncomingProfileUri(intent)
        if (intent.getBooleanExtra(UpdateManager.EXTRA_OPEN_UPDATE, false)) {
            val cached = UpdateManager.latestAvailable
            if (cached != null) showUpdateDialog(cached)
            else checkUpdatesAsync(manual = true, forceDialog = true)
        }
    }

    private fun shouldAnimateRing(): Boolean {
        val hasAttachedPreview = ringPreviewRef?.isAttachedToWindow == true
        return isResumedState &&
            cfg.ringAnimate &&
            !isReducedMotionEnabled(this) &&
            (RuntimeStats.state != RuntimeStats.STATE_OFF || hasAttachedPreview)
    }

    private fun syncRingTicker() {
        handler.removeCallbacks(ringTickRunnable)
        if (shouldAnimateRing()) {
            phaseCtrl.resume()
            handler.post(ringTickRunnable)
        } else {
            phaseCtrl.pause()
        }
    }

    private fun saveCfg(updated: BrasletConfig) {
        cfg = updated.withSelectedProfile(updated.activeProfileId)
        pal = uiPaletteFor(cfg.theme, cfg.ringColor)
        RuntimeStats.debugMode = cfg.debugMode
        RuntimeStats.setSecretRedactionValues(cfg.allCustomSecrets())
        BrasletConfig.save(this, cfg)
        BrasletWidgetProvider.updateAllWidgets(this)
    }

    private fun isTelevisionDevice(): Boolean {
        val uiMode = resources.configuration.uiMode and Configuration.UI_MODE_TYPE_MASK
        return uiMode == Configuration.UI_MODE_TYPE_TELEVISION ||
            !packageManager.hasSystemFeature(PackageManager.FEATURE_TOUCHSCREEN)
    }

    private fun buildRootView(): View {
        rootFrame = FrameLayout(this)

        rootScroll = ScrollView(this).apply {
            isFillViewport = true
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        val isWideScreen = resources.configuration.screenWidthDp >= 640
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = FrameLayout.LayoutParams(
                if (isWideScreen) dp(520) else FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_HORIZONTAL
            )
        }
        rootContent = root
        rootScroll.addView(root)
        rootFrame.addView(rootScroll)

        // Header: QUIC-Браслет + DEV + Theme / Console / Settings
        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val titleWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) }
        }
        lblTitle = TextView(this).apply {
            text = "QUIC-Браслет"
            textSize = 18f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setTypeface(null, Typeface.BOLD)
        }
        devBadge = TextView(this).apply {
            text = "DEV"
            textSize = 9.5f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(5), dp(1), dp(5), dp(1))
            visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(6) }
        }
        titleWrap.addView(lblTitle); titleWrap.addView(devBadge)

        btnTheme = SwissIconView(this, "sun").apply {
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply { marginEnd = dp(6) }
            contentDescription = "Сменить тему"
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.88f)
            setOnClickListener { toggleTheme() }
        }
        btnConsole = SwissIconView(this, "terminal").apply {
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36)).apply { marginEnd = dp(6) }
            contentDescription = "Консоль"
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.88f)
            setOnClickListener { openConsoleSheet() }
        }
        btnSettings = SwissIconView(this, "sliders").apply {
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36))
            contentDescription = "Настройки"
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.88f)
            setOnClickListener { openSettingsMenuSheet() }
        }
        hdrRow.addView(titleWrap); hdrRow.addView(btnTheme); hdrRow.addView(btnConsole); hdrRow.addView(btnSettings)
        root.addView(hdrRow)

        // Compact Update Banner
        updateBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(8), dp(10), dp(8))
            visibility = View.GONE
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.975f)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
            setOnClickListener { UpdateManager.latestAvailable?.let { showUpdateDialog(it) } }
        }
        lblUpdateBanner = TextView(this).apply {
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnBannerUpd = TextView(this).apply {
            text = "Обновить"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(11), dp(5), dp(11), dp(5))
            attachPressAnimation(this, 0.94f)
        }
        updateBanner.addView(lblUpdateBanner); updateBanner.addView(btnBannerUpd)
        root.addView(updateBanner)

        // Center Hero: Status Pill + 174dp Power Ring + Timer
        val heroWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f).apply {
                topMargin = dp(8); bottomMargin = dp(8)
            }
            minimumHeight = dp(268)
        }
        statusPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(6), dp(12), dp(6))
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.96f)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(12) }
            setOnClickListener { openServersSheet(showBack = false) }
        }
        statusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(9), dp(9)).apply { marginEnd = dp(8) }
        }
        lblStatusPill = TextView(this).apply {
            text = "Отключено · Локально"
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            maxWidth = dp(230)
        }
        icoStatusChev = SwissIconView(this, "chevron_down").apply {
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply { marginStart = dp(6) }
        }
        statusPill.addView(statusDot); statusPill.addView(lblStatusPill); statusPill.addView(icoStatusChev)
        heroWrap.addView(statusPill)

        btnPower = SwissRingButtonView(this, phaseCtrl, interactive = true).apply {
            layoutParams = LinearLayout.LayoutParams(dp(206), dp(206))
            contentDescription = "Кнопка подключения QUIC-Браслет"
            attachPressAnimation(this, 0.94f)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                toggleConnection()
            }
        }
        heroWrap.addView(btnPower)

        lblTimer = TextView(this).apply {
            text = "00:00:00"
            textSize = 18f
            typeface = Typeface.MONOSPACE
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        heroWrap.addView(lblTimer)
        root.addView(heroWrap)

        // Mode Switcher ('Локальный' | 'Онлайн')
        segCard = FrameLayout(this).apply {
            setPadding(dp(5), dp(5), dp(5), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        segPill = View(this).apply {
            layoutParams = FrameLayout.LayoutParams(0, dp(42), Gravity.START or Gravity.CENTER_VERTICAL)
        }
        val segRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, dp(42))
        }
        btnLocal = TextView(this).apply {
            text = "Локальный"; textSize = 13.5f; setTypeface(null, Typeface.BOLD); gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(2) }
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.96f)
            setOnClickListener { selectMode(BrasletConfig.MODE_LOCAL) }
        }
        btnOnline = TextView(this).apply {
            text = "Онлайн"; textSize = 13.5f; setTypeface(null, Typeface.BOLD); gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginStart = dp(2) }
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.96f)
            setOnClickListener { selectMode(BrasletConfig.MODE_ONLINE) }
        }
        segRow.addView(btnLocal); segRow.addView(btnOnline)
        segCard.addView(segPill); segCard.addView(segRow)
        segCard.addOnLayoutChangeListener { _, l, _, r, _, ol, _, or, _ ->
            if ((r - l) != (or - ol) || segPill.layoutParams.width <= 0) updateSegPill(animate = false)
        }
        root.addView(segCard)

        // Bottom Metrics Bar -> opens Statistics Sheet
        metricsBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(4), dp(8), dp(4), dp(6))
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.97f)
            setOnClickListener { openStatsSheet() }
        }
        lblRx = TextView(this).apply {
            text = "↓ —"; textSize = 12f; typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        divM1 = View(this).apply { layoutParams = LinearLayout.LayoutParams(dp(1), dp(14)) }
        lblTx = TextView(this).apply {
            text = "↑ —"; textSize = 12f; typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        divM2 = View(this).apply { layoutParams = LinearLayout.LayoutParams(dp(1), dp(14)) }
        val latWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        icoBars = SwissIconView(this, "bars").apply {
            layoutParams = LinearLayout.LayoutParams(dp(13), dp(13)).apply { marginEnd = dp(4) }
        }
        lblLat = TextView(this).apply {
            text = "—"; textSize = 12f; typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        icoUp = SwissIconView(this, "chevron_up").apply {
            layoutParams = LinearLayout.LayoutParams(dp(11), dp(11)).apply { marginStart = dp(4) }
        }
        latWrap.addView(icoBars); latWrap.addView(lblLat); latWrap.addView(icoUp)
        metricsBar.addView(lblRx); metricsBar.addView(divM1); metricsBar.addView(lblTx); metricsBar.addView(divM2); metricsBar.addView(latWrap)
        root.addView(metricsBar)

        btnStatsCompact = TextView(this).apply {
            text = "Диагностика  ^"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
            visibility = View.GONE
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.96f)
            setOnClickListener { openStatsSheet() }
        }
        root.addView(btnStatsCompact)

        // Nested Bottom Sheet Host (locks D-pad focus inside open sheet on TV/keyboard!)
        sheetHost = SheetHostController(
            context = this,
            onClosed = {
                ringPreviewRef = null
                lastPaletteKey = ""
                refreshUi()
                syncRingTicker()
                if (!btnPower.isInTouchMode) btnPower.requestFocus()
            },
            onOpenStateChanged = { open ->
                rootScroll.descendantFocusability = if (open) {
                    android.view.ViewGroup.FOCUS_BLOCK_DESCENDANTS
                } else {
                    android.view.ViewGroup.FOCUS_AFTER_DESCENDANTS
                }
                rootScroll.importantForAccessibility = if (open) {
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
                } else {
                    View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
                }
            },
        )
        rootFrame.addView(sheetHost.overlayRoot)

        // Top Floating Compact Toast Overlay (~2.3s)
        toastCard = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(9), dp(10), dp(9))
            visibility = View.GONE
            elevation = dp(8).toFloat()
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.TOP
            ).apply { setMargins(dp(14), dp(10), dp(14), 0) }
        }
        toastIcon = SwissIconView(this, "bell").apply {
            layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply { marginEnd = dp(8) }
        }
        lblToast = TextView(this).apply {
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnToastClose = TextView(this).apply {
            text = "×"
            textSize = 16f
            setPadding(dp(6), 0, dp(4), 0)
            isClickable = true
            attachPressAnimation(this, 0.85f)
            setOnClickListener { hideToastAnimated() }
        }
        toastCard.addView(toastIcon); toastCard.addView(lblToast); toastCard.addView(btnToastClose)
        rootFrame.addView(toastCard)

        // System bar + IME keyboard insets
        ViewCompat.setOnApplyWindowInsetsListener(rootFrame) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            root.setPadding(dp(16) + bars.left, dp(14) + bars.top, dp(16) + bars.right, dp(14) + bars.bottom)
            (toastCard.layoutParams as FrameLayout.LayoutParams).topMargin = bars.top + dp(10)
            sheetHost.applyBottomInset(maxOf(bars.bottom, ime.bottom), resources.displayMetrics.heightPixels)
            insets
        }

        return rootFrame
    }

    private fun showToast(msg: String, force: Boolean = false) {
        val clean = msg.trim()
        if (clean.isEmpty()) return
        if (!force && !isResumedState) return
        val wasVisible = toastCard.visibility == View.VISIBLE
        if (wasVisible && lastToastText == clean && toastCard.alpha > 0.9f) {
            handler.removeCallbacks(hideToastRunnable)
            handler.postDelayed(hideToastRunnable, 2300L)
            return
        }
        toastAnimGen++
        lastToastText = clean
        lblToast.text = clean
        toastCard.animate().cancel()
        toastCard.bringToFront()
        if (isReducedMotionEnabled(this)) {
            toastCard.alpha = 1f
            toastCard.translationY = 0f
            toastCard.visibility = View.VISIBLE
        } else {
            if (!wasVisible) {
                toastCard.alpha = 0f
                toastCard.translationY = -dp(28).toFloat()
                toastCard.visibility = View.VISIBLE
            }
            toastCard.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(240L)
                .setInterpolator(SwissMotion.EASE_OUT_EXPO)
                .start()
        }
        handler.removeCallbacks(hideToastRunnable)
        handler.postDelayed(hideToastRunnable, 2300L)
    }

    private fun hideToastAnimated() {
        handler.removeCallbacks(hideToastRunnable)
        if (toastCard.visibility != View.VISIBLE) return
        toastAnimGen++
        val myGen = toastAnimGen
        toastCard.animate().cancel()
        if (isReducedMotionEnabled(this)) {
            toastCard.visibility = View.GONE
            toastCard.alpha = 1f
            toastCard.translationY = 0f
            return
        }
        toastCard.animate()
            .alpha(0f)
            .translationY(-dp(24).toFloat())
            .setDuration(180L)
            .setInterpolator(SwissMotion.EASE_IN_OUT)
            .withEndAction {
                if (toastAnimGen == myGen) {
                    toastCard.visibility = View.GONE
                    toastCard.alpha = 1f
                    toastCard.translationY = 0f
                }
            }
            .start()
    }

    private fun onRuntimeStateUpdated() {
        val st = RuntimeStats.state
        if (st != prevStateSeen) {
            when (st) {
                RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE -> {
                    if (st == RuntimeStats.STATE_ONLINE) {
                        prevWorkingProfileId = RuntimeStats.activeProfileId
                        pendingSwitchFromProfileId = null
                    }
                    if (cfg.notifyConnect) {
                        val lbl = if (st == RuntimeStats.STATE_ONLINE) RuntimeStats.activeProfileName.ifBlank { cfg.activeProfile().name } else "Локально"
                        showToast("Подключено · $lbl")
                    }
                }
                RuntimeStats.STATE_ERROR -> {
                    val rollbackId = pendingSwitchFromProfileId
                    pendingSwitchFromProfileId = null
                    if (rollbackId != null && rollbackId != cfg.activeProfileId && cfg.getProfile(rollbackId) != null) {
                        saveCfg(cfg.withSelectedProfile(rollbackId))
                        val prevName = cfg.activeProfile().name
                        SwissMotion.showAnimated(
                            AlertDialog.Builder(this)
                                .setTitle("Ошибка применения профиля")
                                .setMessage("Не удалось подключиться:\n${RuntimeStats.lastError ?: ""}\n\nВозвращён профиль «$prevName». Восстановить сеанс?")
                                .setNegativeButton("Отмена", null)
                                .setPositiveButton("Восстановить") { _, _ -> startWithConsentCheck() }
                        )
                    } else {
                        showToast("Ошибка: ${RuntimeStats.lastError ?: "сбой подключения"}", force = true)
                    }
                }
            }
            prevStateSeen = st
        }
        refreshUi()
        syncRingTicker()
    }

    private fun toggleTheme() {
        btnTheme.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        val next = if (cfg.theme == BrasletConfig.THEME_DARK) BrasletConfig.THEME_LIGHT else BrasletConfig.THEME_DARK
        saveCfg(cfg.copy(theme = next))
        lastPaletteKey = ""
        refreshUi()
        if (!isReducedMotionEnabled(this)) {
            btnTheme.animate().cancel()
            btnTheme.rotation = -90f
            btnTheme.animate().rotation(0f).setDuration(280L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
            rootScroll.animate().cancel()
            rootScroll.alpha = 0.88f
            rootScroll.animate().alpha(1f).setDuration(190L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
        }
    }

    private fun updateSegPill(animate: Boolean) {
        val innerW = segCard.width - segCard.paddingLeft - segCard.paddingRight
        if (innerW <= 0) return
        val gap = dp(4)
        val pillW = (innerW - gap) / 2
        if (segPill.layoutParams.width != pillW) {
            segPill.layoutParams = (segPill.layoutParams as FrameLayout.LayoutParams).apply { width = pillW }
        }
        val targetX = if (cfg.mode == BrasletConfig.MODE_ONLINE) (pillW + gap).toFloat() else 0f
        segPill.animate().cancel()
        if (animate && !isReducedMotionEnabled(this)) {
            segPill.animate().translationX(targetX).setDuration(240L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
        } else {
            segPill.translationX = targetX
        }
        lastAnimatedMode = cfg.mode
    }

    private fun selectMode(mode: String) {
        if (cfg.mode == mode) return
        segCard.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        saveCfg(cfg.copy(mode = mode))
        updateSegPill(animate = true)
        refreshUi()
        if (cfg.notifyModeChange) {
            showToast("Режим: ${if (mode == BrasletConfig.MODE_ONLINE) "Онлайн" else "Локальный"}")
        }
        if (RuntimeStats.isActiveState()) {
            stopVpnService()
            if (mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
                openServersSheet(showBack = false)
                return
            }
            handler.postDelayed({ startWithConsentCheck() }, 350L)
        }
    }

    private fun toggleConnection() {
        when (RuntimeStats.state) {
            RuntimeStats.STATE_OFF, RuntimeStats.STATE_ERROR -> {
                if (cfg.mode == BrasletConfig.MODE_ONLINE && !cfg.hasOnlineServer()) {
                    openServersSheet(showBack = false)
                    return
                }
                startWithConsentCheck()
            }
            RuntimeStats.STATE_CONNECTING, RuntimeStats.STATE_RECONNECTING -> {
                stopVpnService()
                if (cfg.notifyDisconnect) showToast("Подключение отменено")
            }
            RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE -> {
                stopVpnService()
                if (cfg.notifyDisconnect) showToast("Отключено")
            }
        }
    }

    private fun startWithConsentCheck() {
        val intent = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            showToast("Система не поддерживает Android VPN (${e.javaClass.simpleName})", force = true)
            return
        }
        if (intent != null) {
            try {
                vpnConsentLauncher.launch(intent)
            } catch (_: Exception) {
                showToast("Не удалось открыть системное окно VPN на этом устройстве", force = true)
            }
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(intent) else startService(intent)
    }

    private fun stopVpnService() {
        startService(Intent(this, BrasletVpnService::class.java).setAction(BrasletVpnService.ACTION_STOP))
    }

    private fun applyPalette() {
        val key = "${cfg.theme}:${cfg.ringColor}:${sheetHost.isOpen()}"
        if (lastPaletteKey == key) return
        lastPaletteKey = key
        pal = uiPaletteFor(cfg.theme, cfg.ringColor)

        rootScroll.setBackgroundColor(Color.parseColor(pal.bg))
        window.statusBarColor = Color.parseColor(pal.bg)
        window.navigationBarColor = Color.parseColor(pal.bg)
        val ctrl = WindowInsetsControllerCompat(window, window.decorView)
        ctrl.isAppearanceLightStatusBars = !pal.dark
        ctrl.isAppearanceLightNavigationBars = !pal.dark

        lblTitle.setTextColor(Color.parseColor(pal.text))
        devBadge.setTextColor(Color.parseColor(pal.warn))
        devBadge.background = roundedBg(pal.surfaceAlt, pal.warn, 6)

        btnTheme.setIconStyle(roundedBg(pal.surface, pal.border, 10), pal.muted, if (pal.dark) "sun" else "moon")
        btnConsole.setIconStyle(roundedBg(pal.surface, pal.border, 10), pal.muted, "terminal")
        btnSettings.setIconStyle(roundedBg(pal.surface, pal.border, 10), pal.muted, "sliders")

        updateBanner.background = roundedBg(pal.surface, pal.accent, 12)
        lblUpdateBanner.setTextColor(Color.parseColor(pal.accent))
        btnBannerUpd.background = roundedBg(pal.primaryBg, null, 8, 0)
        btnBannerUpd.setTextColor(Color.parseColor(pal.primaryText))

        lblStatusPill.setTextColor(Color.parseColor(pal.text))
        icoStatusChev.setIconStyle(null, pal.muted, "chevron_down")

        segCard.background = roundedBg(pal.surface, pal.border, 14)
        segPill.background = roundedBg(pal.primaryBg, null, 10, 0)

        val txtCol = Color.parseColor(pal.text)
        lblRx.setTextColor(txtCol); lblTx.setTextColor(txtCol); lblLat.setTextColor(txtCol)
        divM1.setBackgroundColor(Color.parseColor(pal.divider))
        divM2.setBackgroundColor(Color.parseColor(pal.divider))
        icoBars.setIconStyle(null, pal.muted, "bars")
        icoUp.setIconStyle(null, pal.muted, "chevron_up")
        btnStatsCompact.background = roundedBg(pal.surface, pal.border, 10)
        btnStatsCompact.setTextColor(Color.parseColor(pal.muted))

        toastCard.background = roundedBg(pal.surfaceAlt, pal.border, 12)
        toastIcon.setIconStyle(null, pal.accent, "bell")
        lblToast.setTextColor(txtCol)
        btnToastClose.setTextColor(Color.parseColor(pal.muted))

        sheetHost.applyPalette(pal)
    }

    private fun refreshUi() {
        applyPalette()
        devBadge.visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
        val isOnlineMode = cfg.mode == BrasletConfig.MODE_ONLINE
        val modeChanged = lastAnimatedMode.isNotEmpty() && lastAnimatedMode != cfg.mode
        if (lastAnimatedMode != cfg.mode) updateSegPill(animate = lastAnimatedMode.isNotEmpty())
        val onlineCol = Color.parseColor(if (isOnlineMode) pal.primaryText else pal.muted)
        val localCol = Color.parseColor(if (isOnlineMode) pal.muted else pal.primaryText)
        if (modeChanged) {
            SwissMotion.animateTextColor(btnOnline, onlineCol, 220L)
            SwissMotion.animateTextColor(btnLocal, localCol, 220L)
        } else {
            btnOnline.setTextColor(onlineCol)
            btnLocal.setTextColor(localCol)
        }

        val st = RuntimeStats.state
        val savedProf = cfg.activeProfile()
        val (dotHex, word, target) = when (st) {
            RuntimeStats.STATE_LOCAL -> Triple(pal.accent, "Подключено", "Локально")
            RuntimeStats.STATE_ONLINE -> Triple(pal.accent, "Подключено", RuntimeStats.activeProfileName.ifBlank { savedProf.name })
            RuntimeStats.STATE_CONNECTING -> Triple(pal.warn, "Подключение", if (isOnlineMode) savedProf.name else "Локально")
            RuntimeStats.STATE_RECONNECTING -> Triple(pal.warn, "Переподключение", if (isOnlineMode) savedProf.name else "Локально")
            RuntimeStats.STATE_ERROR -> Triple(pal.danger, "Ошибка", if (isOnlineMode) savedProf.name else "Локально")
            else -> Triple(pal.muted, "Отключено", if (isOnlineMode) savedProf.name else "Локально")
        }
        statusDot.background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(Color.parseColor(dotHex)) }
        val newPillText = "$word · $target"
        val statusChanged = lastDisplayedState.isNotEmpty() && lastDisplayedState != st
        lastDisplayedState = st
        lblStatusPill.text = newPillText
        if (statusChanged && !isReducedMotionEnabled(this)) {
            statusDot.scaleX = 0.65f
            statusDot.scaleY = 0.65f
            SwissMotion.animateScale(statusDot, 1f, 250L, SwissMotion.EASE_OUT_BACK)
            lblStatusPill.animate().cancel()
            lblStatusPill.alpha = 0.55f
            lblStatusPill.animate().alpha(1f).setDuration(190L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
        }

        btnPower.applyAppearance(st, pal, cfg.ringWidth, cfg.ringGlow, animateColor = true)

        lblTimer.visibility = if (cfg.showTimer) View.VISIBLE else View.GONE
        when (st) {
            RuntimeStats.STATE_CONNECTING, RuntimeStats.STATE_RECONNECTING -> {
                lblTimer.setTextColor(Color.parseColor(pal.warn))
                lblTimer.text = "..."
            }
            RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE -> {
                lblTimer.setTextColor(Color.parseColor(pal.accent))
                lblTimer.text = RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())
            }
            RuntimeStats.STATE_ERROR -> {
                lblTimer.setTextColor(Color.parseColor(pal.danger))
                lblTimer.text = "00:00:00"
            }
            else -> {
                lblTimer.setTextColor(Color.parseColor(pal.muted))
                lblTimer.text = "00:00:00"
            }
        }

        metricsBar.visibility = if (cfg.showMetrics) View.VISIBLE else View.GONE
        btnStatsCompact.visibility = if (cfg.showMetrics) View.GONE else View.VISIBLE
        if (RuntimeStats.isActiveState()) {
            val latest = RuntimeStats.trafficSnapshot().lastOrNull()
            lblRx.text = "↓ ${UiFormatters.formatSpeedMbps(latest?.rxMbps)}"
            lblTx.text = "↑ ${UiFormatters.formatSpeedMbps(latest?.txMbps)}"
            val lat = RuntimeStats.lastLatencyMs.get().let { if (it >= 0L) it else null }
            lblLat.text = UiFormatters.formatLatencyMs(lat)
        } else {
            lblRx.text = "↓ —"; lblTx.text = "↑ —"; lblLat.text = "—"
        }
        refreshUpdateBanner()
    }

    // ---------------- Sheets Navigation ----------------

    private fun openSettingsMenuSheet() {
        sheetHost.openRoot(
            SwissSheetFactory.buildSettingsMenu(this, cfg, pal, currentVersion) { key ->
                openSettingsSection(key)
            }
        )
    }

    private fun openServersSheet(showBack: Boolean) {
        val page = makeServersPage(showBack)
        if (showBack && sheetHost.isOpen()) sheetHost.pushPage(page) else sheetHost.openRoot(page)
    }

    private fun makeServersPage(showBack: Boolean): SheetPage {
        val runningId = if (RuntimeStats.state == RuntimeStats.STATE_ONLINE) RuntimeStats.activeProfileId else null
        return SwissSheetFactory.buildServersPage(
            ctx = this,
            handler = handler,
            cfg = cfg,
            pal = pal,
            showBackBtn = showBack,
            runningProfileId = runningId,
            onAdd = { openProfileEditorSheet(null) },
            onEdit = { pid -> openProfileEditorSheet(pid) },
            onApply = { pid -> applyServerProfile(pid) },
            onQuickPaste = { prof -> importProfile(prof, selectAndNotify = true) },
        )
    }

    private fun handleIncomingProfileUri(incoming: Intent?) {
        val data = incoming?.data ?: return
        if (!BrasletConfig.PROFILE_URI_SCHEME.equals(data.scheme, ignoreCase = true)) return
        incoming.data = null
        val (prof, err) = BrasletConfig.parseProfileUri(data.toString())
        if (prof == null) {
            showToast(err.ifEmpty { "Некорректная ссылка профиля" }, force = true)
            return
        }
        val secInfo = buildString {
            append(if (prof.effectiveUseTls()) "TLS" else "TCP")
            if (prof.serverSpkiPin.isNotEmpty()) append(" + SPKI-пин")
        }
        SwissMotion.showAnimated(
            AlertDialog.Builder(this)
                .setTitle("Импорт сервера")
                .setMessage("Добавить сервер «${prof.name}»?\nАдрес: ${prof.euEndpoint}\nЗащита: $secInfo")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Импортировать") { _, _ ->
                    importProfile(prof, selectAndNotify = true)
                }
        )
    }

    private fun importProfile(prof: ServerProfile, selectAndNotify: Boolean) {
        val existingByEndpoint = cfg.profiles.firstOrNull {
            !it.builtin && it.euEndpoint.equals(prof.euEndpoint, ignoreCase = true)
        }
        val merged = if (existingByEndpoint != null) {
            prof.copy(id = existingByEndpoint.id)
        } else {
            prof
        }
        val updated = cfg.withUpsertedProfile(merged).withSelectedProfile(merged.id)
        saveCfg(updated)
        if (sheetHost.currentPage()?.title == "Серверы") {
            val sb = sheetHost.currentPage()?.showBack == true
            sheetHost.replaceTop(makeServersPage(sb))
        }
        refreshUi()
        if (selectAndNotify) {
            showToast("Сервер «${merged.name}» импортирован", force = true)
        }
    }

    private fun openProfileEditorSheet(profileId: String?) {
        val editing = if (profileId != null) cfg.getProfile(profileId) else null
        if (editing?.builtin == true) return
        sheetHost.pushPage(
            SwissSheetFactory.buildProfileEditorPage(
                ctx = this,
                handler = handler,
                cfg = cfg,
                pal = pal,
                editing = editing,
                onSaved = { prof -> onProfileSaved(prof) },
                onDeleted = { pid -> onProfileDeleted(pid) },
            )
        )
    }

    private fun onProfileSaved(prof: ServerProfile) {
        val old = cfg.getProfile(prof.id)
        val wasRunning = RuntimeStats.state == RuntimeStats.STATE_ONLINE && RuntimeStats.activeProfileId == prof.id
        val netChanged = old != null && (
            old.euEndpoint != prof.euEndpoint || old.mskEndpoint != prof.mskEndpoint ||
                old.token != prof.token || old.useTls != prof.useTls
            )
        saveCfg(cfg.withUpsertedProfile(prof))
        if (wasRunning && !netChanged) RuntimeStats.activeProfileName = prof.name
        showToast("Профиль «${prof.name}» сохранён")
        sheetHost.requestBack()
        if (sheetHost.currentPage()?.title == "Серверы") {
            val sb = sheetHost.currentPage()?.showBack == true
            sheetHost.replaceTop(makeServersPage(sb))
        }
        refreshUi()
        if (wasRunning && netChanged) {
            SwissMotion.showAnimated(
                AlertDialog.Builder(this)
                    .setTitle("Применить изменения")
                    .setMessage("Параметры активного профиля изменены. Переподключиться сейчас?")
                    .setNegativeButton("Позже", null)
                    .setPositiveButton("Переподключиться") { _, _ ->
                        stopVpnService()
                        handler.postDelayed({ startWithConsentCheck() }, 350L)
                    }
            )
        }
    }

    private fun onProfileDeleted(pid: String) {
        val wasRunning = RuntimeStats.state == RuntimeStats.STATE_ONLINE && RuntimeStats.activeProfileId == pid
        saveCfg(cfg.withDeletedProfile(pid))
        showToast("Профиль удалён")
        sheetHost.requestBack()
        if (sheetHost.currentPage()?.title == "Серверы") {
            val sb = sheetHost.currentPage()?.showBack == true
            sheetHost.replaceTop(makeServersPage(sb))
        }
        refreshUi()
        if (wasRunning) {
            SwissMotion.showAnimated(
                AlertDialog.Builder(this)
                    .setTitle("Активный профиль удалён")
                    .setMessage("Переподключиться через «Встроенный EU» сейчас?")
                    .setNegativeButton("Позже", null)
                    .setPositiveButton("Переподключиться") { _, _ ->
                        stopVpnService()
                        handler.postDelayed({ startWithConsentCheck() }, 350L)
                    }
            )
        }
    }

    private fun applyServerProfile(pid: String) {
        val prof = cfg.getProfile(pid) ?: return
        if (!prof.isValid()) return
        if (RuntimeStats.state == RuntimeStats.STATE_ONLINE && RuntimeStats.activeProfileId != pid) {
            SwissMotion.showAnimated(
                AlertDialog.Builder(this)
                    .setTitle("Смена сервера")
                    .setMessage("Сейчас активен онлайн-сеанс («${RuntimeStats.activeProfileName}»).\nПереподключиться к «${prof.name}»?")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Переподключиться") { _, _ ->
                        pendingSwitchFromProfileId = RuntimeStats.activeProfileId ?: prevWorkingProfileId
                        saveCfg(cfg.withSelectedProfile(pid))
                        sheetHost.forceClose()
                        stopVpnService()
                        handler.postDelayed({ startWithConsentCheck() }, 350L)
                    }
            )
            return
        }
        saveCfg(cfg.withSelectedProfile(pid))
        showToast("Выбран профиль «${prof.name}»")
        sheetHost.forceClose()
        refreshUi()
    }

    private fun openSettingsSection(key: String) {
        when (key) {
            "servers" -> openServersSheet(showBack = true)
            "services" -> sheetHost.pushPage(
                SwissSheetFactory.buildServicesPage(this, cfg, pal) { updated ->
                    saveCfg(updated)
                    showToast("Настройки профиля «${cfg.activeProfile().name}» сохранены")
                    sheetHost.requestBack()
                    if (sheetHost.currentPage()?.title == "Настройки") {
                        sheetHost.replaceTop(
                            SwissSheetFactory.buildSettingsMenu(this, cfg, pal, currentVersion) { k ->
                                openSettingsSection(k)
                            }
                        )
                    }
                    refreshUi()
                    if (RuntimeStats.state == RuntimeStats.STATE_ONLINE) {
                        SwissMotion.showAnimated(
                            AlertDialog.Builder(this)
                                .setTitle("Применить правила доменов")
                                .setMessage("Переподключить онлайн-сеанс сейчас?")
                                .setNegativeButton("Позже", null)
                                .setPositiveButton("Переподключиться") { _, _ ->
                                    stopVpnService()
                                    handler.postDelayed({ startWithConsentCheck() }, 350L)
                                }
                        )
                    }
                }
            )
            "evo" -> sheetHost.pushPage(
                SwissSheetFactory.buildEvoPage(
                    ctx = this,
                    handler = handler,
                    cfgProvider = { cfg },
                    pal = pal,
                    onConfigPatched = { patch -> saveCfg(patch(cfg)) },
                    onToast = { msg -> showToast(msg, force = true) },
                )
            )
            "ring" -> sheetHost.pushPage(
                SwissSheetFactory.buildRingPage(
                    ctx = this,
                    cfgProvider = { cfg },
                    palProvider = { pal },
                    phaseCtrl = phaseCtrl,
                    onConfigPatched = { patch ->
                        saveCfg(patch(cfg))
                        lastPaletteKey = ""
                        refreshUi()
                        syncRingTicker()
                    },
                    onPreviewCreated = { pv ->
                        ringPreviewRef = pv
                        syncRingTicker()
                    },
                )
            )
            "display" -> sheetHost.pushPage(
                SwissSheetFactory.buildDisplayPage(
                    ctx = this,
                    cfg = cfg,
                    pal = pal,
                    onConfigPatched = { patch ->
                        saveCfg(patch(cfg))
                        lastPaletteKey = ""
                        refreshUi()
                    },
                    onAddQuickTile = if (isTelevisionDevice()) null else {
                        {
                            BrasletTileService.requestAddTile(this) { outcome ->
                                when (outcome) {
                                    BrasletTileService.Companion.TileAddOutcome.ADDED ->
                                        showToast("Плитка добавлена в шторку", force = true)
                                    BrasletTileService.Companion.TileAddOutcome.ALREADY_ADDED ->
                                        showToast("Плитка уже есть в шторке", force = true)
                                    BrasletTileService.Companion.TileAddOutcome.DISMISSED -> Unit
                                    BrasletTileService.Companion.TileAddOutcome.UNSUPPORTED ->
                                        showToast("Открой шторку -> Изменить -> добавь QUIC-Браслет", force = true)
                                }
                            }
                        }
                    },
                )
            )
            "alerts" -> sheetHost.pushPage(
                SwissSheetFactory.buildAlertsPage(
                    ctx = this,
                    cfg = cfg,
                    pal = pal,
                    onConfigPatched = { patch -> saveCfg(patch(cfg)) },
                    onTestToast = { showToast("Проверка · QUIC-Браслет", force = true) },
                )
            )
            "about" -> sheetHost.pushPage(
                SwissSheetFactory.buildAboutPage(
                    ctx = this,
                    cfg = cfg,
                    pal = pal,
                    currentVersion = currentVersion,
                    onCheckUpdates = { checkUpdatesAsync(manual = true, forceDialog = true) },
                    onBetaChanged = { on ->
                        saveCfg(cfg.copy(betaUpdates = on))
                        if (!on && UpdateManager.latestAvailable?.isPrerelease == true) {
                            UpdateManager.latestAvailable = null
                        }
                        refreshUpdateBanner()
                    },
                    onDebugChanged = { on ->
                        saveCfg(cfg.copy(debugMode = on))
                        refreshUi()
                    },
                )
            )
        }
    }

    private fun openConsoleSheet() {
        sheetHost.openRoot(
            SwissSheetFactory.buildConsolePage(this, pal) { msg -> showToast(msg, force = true) }
        )
    }

    private fun openStatsSheet() {
        sheetHost.openRoot(
            SwissSheetFactory.buildStatsPage(this, { cfg }, pal, currentVersion) {
                checkUpdatesAsync(manual = true, forceDialog = true)
            }
        )
    }

    // ---------------- Auto-Update (unchanged SHA-256 verified pipeline) ----------------

    private fun refreshUpdateBanner() {
        val info = UpdateManager.latestAvailable
        val shouldShow = info != null && UpdateManager.compareVersions(info.version, currentVersion) > 0
        val newVis = if (shouldShow) View.VISIBLE else View.GONE
        if (shouldShow) {
            val prefix = if (info!!.isPrerelease) "Доступна бета v" else "Доступна v"
            lblUpdateBanner.text = "$prefix${info.version}"
        }
        if (updateBanner.visibility != newVis) {
            if (!isReducedMotionEnabled(this)) {
                TransitionManager.beginDelayedTransition(
                    rootContent,
                    AutoTransition().apply {
                        duration = 220L
                        interpolator = SwissMotion.EASE_OUT_EXPO
                    }
                )
            }
            updateBanner.visibility = newVis
        }
    }

    private fun checkUpdatesAsync(manual: Boolean, forceDialog: Boolean) {
        if (!updateCheckInFlight.compareAndSet(false, true)) {
            if (manual) showToast("Проверка обновлений уже выполняется", force = true)
            return
        }
        if (manual) showToast("Проверяю обновления...", force = true)
        val includeBeta = cfg.betaUpdates
        Thread {
            try {
                val res = UpdateManager.checkForUpdateDetailed(currentVersion, includePrerelease = includeBeta)
                if (res.status != "error") UpdateManager.markCheckedNow(this)
                val info = res.info
                handler.post {
                    if (isFinishing || isDestroyed) return@post
                    refreshUpdateBanner()
                    when (res.status) {
                        "available" -> if (info != null) {
                            val isNewNotif = !UpdateManager.wasVersionNotified(this, info.version)
                            if (isNewNotif) UpdateManager.showUpdateNotification(this, info)
                            if (forceDialog || manual || isNewNotif) showUpdateDialog(info)
                        }
                        "error" -> if (manual) showToast("Ошибка проверки: ${res.error}", force = true)
                        else -> if (manual) showToast("Актуальная версия v$currentVersion", force = true)
                    }
                }
            } finally {
                updateCheckInFlight.set(false)
            }
        }.start()
    }

    private fun showUpdateDialog(info: UpdateInfo) {
        if (updateDialogOpen || isFinishing || isDestroyed) return
        updateDialogOpen = true
        val sizeStr = if (info.apkSize > 0) String.format(Locale.US, "%.1f МБ", info.apkSize / 1048576.0) else "APK"
        val msg = buildString {
            append("Новая версия v").append(info.version).append(" (").append(sizeStr).append(").")
            if (info.notes.isNotBlank()) append("\n\n").append(info.notes)
        }
        val title = if (info.isPrerelease) "Тестовое обновление v${info.version}" else "Обновление v${info.version}"
        SwissMotion.showAnimated(
            AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(msg)
                .setOnDismissListener { updateDialogOpen = false }
                .setNegativeButton("Позже", null)
                .setPositiveButton("Обновить") { _, _ -> startApkDownloadAndInstall(info) }
        )
    }

    private fun startApkDownloadAndInstall(info: UpdateInfo) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(16), dp(20), dp(12))
        }
        val lblProg = TextView(this).apply {
            text = "Загрузка v${info.version}..."
            textSize = 13f
            setPadding(0, 0, 0, dp(10))
        }
        val bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100; progress = 0; isIndeterminate = true
        }
        box.addView(lblProg); box.addView(bar)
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
                            bar.isIndeterminate = false; bar.progress = pct
                            lblProg.text = String.format(Locale.US, "%.1f / %.1f МБ (%d%%)", got / 1048576.0, total / 1048576.0, pct)
                        } else {
                            lblProg.text = String.format(Locale.US, "%.1f МБ...", got / 1048576.0)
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
        val pkgInfo = try { packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0) } catch (_: Exception) { null }
        if (pkgInfo == null || pkgInfo.packageName != packageName) {
            try { apkFile.delete() } catch (_: Exception) {}
            Toast.makeText(this, "Ошибка проверки APK: пакет не совпадает с QuicBraslet.", Toast.LENGTH_LONG).show()
            return
        }
        val curCode = try { PackageInfoCompat.getLongVersionCode(packageManager.getPackageInfo(packageName, 0)) } catch (_: Exception) { 0L }
        val newCode = PackageInfoCompat.getLongVersionCode(pkgInfo)
        if (curCode > 0L && newCode <= curCode) {
            try { apkFile.delete() } catch (_: Exception) {}
            Toast.makeText(this, "APK не новее текущей сборки.", Toast.LENGTH_LONG).show()
            return
        }
        if (!packageManager.canRequestPackageInstalls()) {
            pendingInstallApk = apkFile
            SwissMotion.showAnimated(
                AlertDialog.Builder(this)
                    .setTitle("Разрешить установку")
                    .setMessage("Включи разрешение на установку обновлений для QuicBraslet и вернись назад.")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Настройки") { _, _ ->
                        installPermLauncher.launch(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
                    }
            )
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
}
