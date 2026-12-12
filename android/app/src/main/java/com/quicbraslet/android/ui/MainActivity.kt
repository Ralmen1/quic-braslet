package com.quicbraslet.android.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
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
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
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
import androidx.core.view.WindowInsetsControllerCompat
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.UpdateInfo
import com.quicbraslet.android.core.UpdateManager
import com.quicbraslet.android.vpn.BrasletVpnService
import java.io.File
import java.util.Locale
import kotlin.math.cos
import kotlin.math.sin

private class SwissPowerButtonView(context: Context) : View(context) {
    private var state: String = RuntimeStats.STATE_OFF
    private var isDark: Boolean = false

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val ringStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val innerFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcRect = RectF()
    private val density = resources.displayMetrics.density

    init {
        isClickable = true
        isFocusable = true
    }

    fun setVisualState(newState: String, dark: Boolean) {
        if (state != newState || isDark != dark) {
            state = newState
            isDark = dark
            invalidate()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val minDim = minOf(width, height).toFloat()
        if (minDim <= 0f) return

        val active = state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE
        val connecting = state == RuntimeStats.STATE_CONNECTING

        // Soft radial glow behind active ring
        if (active || connecting) {
            val glowColor = if (active) {
                Color.argb(if (isDark) 58 else 46, 16, 185, 129)
            } else {
                Color.argb(44, 245, 158, 11)
            }
            glowPaint.shader = RadialGradient(
                cx, cy, minDim * 0.5f,
                intArrayOf(glowColor, Color.TRANSPARENT),
                floatArrayOf(0.55f, 1.0f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(cx, cy, minDim * 0.5f, glowPaint)
        }

        // Outer ring
        val ringR = minDim * 0.425f
        ringFillPaint.color = Color.parseColor(if (isDark) "#171A22" else "#FFFFFF")
        ringStrokePaint.strokeWidth = 2.4f * density
        ringStrokePaint.color = when {
            active -> Color.parseColor("#10B981")
            connecting -> Color.parseColor("#F59E0B")
            isDark -> Color.parseColor("#2A3040")
            else -> Color.parseColor("#D1D5DB")
        }
        canvas.drawCircle(cx, cy, ringR, ringFillPaint)
        canvas.drawCircle(cx, cy, ringR, ringStrokePaint)

        // Inner circle
        val innerR = minDim * 0.352f
        innerFillPaint.color = when {
            isDark && active -> Color.parseColor("#1D212C")
            isDark -> Color.parseColor("#12151C")
            else -> Color.parseColor("#111318")
        }
        canvas.drawCircle(cx, cy, innerR, innerFillPaint)

        // Vector power icon
        glyphPaint.strokeWidth = 3.0f * density
        glyphPaint.color = when {
            active -> Color.parseColor("#10B981")
            connecting -> Color.parseColor("#F59E0B")
            else -> Color.parseColor("#9CA3AF")
        }
        val arcR = minDim * 0.105f
        arcRect.set(cx - arcR, cy - arcR + 1.2f * density, cx + arcR, cy + arcR + 1.2f * density)
        canvas.drawArc(arcRect, -52f, 284f, false, glyphPaint)
        canvas.drawLine(cx, cy - arcR - 3.2f * density, cx, cy - 1.5f * density, glyphPaint)
    }
}

private class SwissIconButtonView(context: Context, var iconKind: String) : View(context) {
    private var iconColor: Int = Color.parseColor("#374151")
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val path = Path()
    private val rect = RectF()
    private val density = resources.displayMetrics.density

    init {
        isClickable = true
        isFocusable = true
    }

    fun setStyle(bg: GradientDrawable, colorHex: String, newKind: String? = null) {
        background = bg
        iconColor = Color.parseColor(colorHex)
        if (newKind != null) iconKind = newKind
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val s = minOf(w, h) * 0.48f
        val ox = (w - s) / 2f
        val oy = (h - s) / 2f
        paint.color = iconColor
        paint.strokeWidth = 1.9f * density

        when (iconKind) {
            "moon" -> {
                rect.set(ox + s * 0.12f, oy + s * 0.10f, ox + s * 0.88f, oy + s * 0.86f)
                path.reset()
                path.addArc(rect, 35f, 250f)
                val inner = RectF(ox + s * 0.38f, oy + s * 0.04f, ox + s * 0.96f, oy + s * 0.62f)
                path.arcTo(inner, 185f, -135f, false)
                path.close()
                canvas.drawPath(path, paint)
            }
            "sun" -> {
                val cx = ox + s * 0.5f
                val cy = oy + s * 0.5f
                canvas.drawCircle(cx, cy, s * 0.19f, paint)
                for (deg in 0 until 360 step 45) {
                    val rad = Math.toRadians(deg.toDouble())
                    val x1 = cx + (cos(rad) * s * 0.31f).toFloat()
                    val y1 = cy + (sin(rad) * s * 0.31f).toFloat()
                    val x2 = cx + (cos(rad) * s * 0.45f).toFloat()
                    val y2 = cy + (sin(rad) * s * 0.45f).toFloat()
                    canvas.drawLine(x1, y1, x2, y2, paint)
                }
            }
            "terminal" -> {
                canvas.drawLine(ox + s * 0.10f, oy + s * 0.24f, ox + s * 0.42f, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.42f, oy + s * 0.50f, ox + s * 0.10f, oy + s * 0.76f, paint)
                canvas.drawLine(ox + s * 0.50f, oy + s * 0.76f, ox + s * 0.92f, oy + s * 0.76f, paint)
            }
            "sliders" -> {
                val xs = floatArrayOf(ox + s * 0.20f, ox + s * 0.50f, ox + s * 0.80f)
                val ks = floatArrayOf(oy + s * 0.62f, oy + s * 0.34f, oy + s * 0.68f)
                for (i in 0..2) {
                    val x = xs[i]
                    val ky = ks[i]
                    canvas.drawLine(x, oy + s * 0.08f, x, ky - s * 0.11f, paint)
                    canvas.drawLine(x, ky + s * 0.11f, x, oy + s * 0.92f, paint)
                    canvas.drawLine(x - s * 0.11f, ky, x + s * 0.11f, ky, paint)
                }
            }
        }
    }
}

private class StatusDotView(context: Context) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = Color.parseColor("#9CA3AF")
    }

    fun setDotColor(hex: String) {
        paint.color = Color.parseColor(hex)
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val r = minOf(width, height) / 2f
        canvas.drawCircle(width / 2f, height / 2f, r, paint)
    }
}

class MainActivity : AppCompatActivity() {

    private lateinit var cfg: BrasletConfig
    private val handler = Handler(Looper.getMainLooper())

    private lateinit var rootScroll: ScrollView
    private lateinit var lblTitle: TextView
    private lateinit var devBadge: TextView
    private lateinit var btnTheme: SwissIconButtonView
    private lateinit var btnLogToggle: SwissIconButtonView
    private lateinit var btnSettings: SwissIconButtonView

    private lateinit var updateBanner: LinearLayout
    private lateinit var lblUpdateBanner: TextView
    private lateinit var btnBannerUpd: TextView

    private lateinit var btnPower: SwissPowerButtonView
    private lateinit var statusPill: LinearLayout
    private lateinit var statusDot: StatusDotView
    private lateinit var lblStatus: TextView
    private lateinit var lblTimer: TextView

    private lateinit var segCard: LinearLayout
    private lateinit var btnLocal: TextView
    private lateinit var btnOnline: TextView

    private lateinit var miniBar: LinearLayout
    private lateinit var lblStatLeft: TextView
    private lateinit var lblStatMid: TextView
    private lateinit var lblVerBtn: TextView

    private lateinit var logContainer: LinearLayout
    private lateinit var logScroll: ScrollView
    private lateinit var lblLogs: TextView
    private lateinit var btnCopyLog: TextView
    private lateinit var btnClearLog: TextView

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
            Toast.makeText(this, "Нужно разрешение Android VPN.", Toast.LENGTH_SHORT).show()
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

    private fun isDark(): Boolean = cfg.theme == BrasletConfig.THEME_DARK

    private fun dp(v: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics
    ).toInt()

    private fun roundedBg(fillHex: String, strokeHex: String?, radiusDp: Int, strokeDp: Int = 1): GradientDrawable {
        return GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            if (strokeHex != null && strokeDp > 0) {
                setStroke(dp(strokeDp), Color.parseColor(strokeHex))
            }
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun statSpan(label: String, value: String, mutedHex: String, strongHex: String): CharSequence {
        val sb = SpannableStringBuilder("$label $value")
        sb.setSpan(ForegroundColorSpan(Color.parseColor(mutedHex)), 0, label.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
        sb.setSpan(ForegroundColorSpan(Color.parseColor(strongHex)), label.length + 1, sb.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
        sb.setSpan(StyleSpan(Typeface.BOLD), label.length + 1, sb.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
        return sb
    }

    private fun buildRootView(): View {
        rootScroll = ScrollView(this).apply {
            isFillViewport = true
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(18), dp(20), dp(22))
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(dp(20) + bars.left, dp(16) + bars.top, dp(20) + bars.right, dp(20) + bars.bottom)
            insets
        }
        rootScroll.addView(root)

        // Header: Brand + DEV pill (optional) + Theme / Log / Settings icon buttons
        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        lblTitle = TextView(this).apply {
            text = "QUIC-Браслет"
            textSize = 20f
            setTypeface(null, Typeface.BOLD)
        }
        devBadge = TextView(this).apply {
            text = "DEV"
            textSize = 10f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(7), dp(2), dp(7), dp(2))
            visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(8) }
            setOnClickListener { openSettingsDialog() }
        }
        val spacer = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
        }
        btnTheme = SwissIconButtonView(this, "moon").apply {
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38)).apply { marginEnd = dp(8) }
            contentDescription = "Сменить тему"
            setOnClickListener { toggleTheme() }
        }
        btnLogToggle = SwissIconButtonView(this, "terminal").apply {
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38)).apply { marginEnd = dp(8) }
            contentDescription = "Журнал"
            setOnClickListener {
                logVisible = !logVisible
                logContainer.visibility = if (logVisible) View.VISIBLE else View.GONE
                refreshUi()
                if (logVisible) {
                    lblLogs.text = RuntimeStats.getLogsText()
                    logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
                }
            }
        }
        btnSettings = SwissIconButtonView(this, "sliders").apply {
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
            contentDescription = "Настройки"
            setOnClickListener { openSettingsDialog() }
        }
        hdrRow.addView(lblTitle)
        hdrRow.addView(devBadge)
        hdrRow.addView(spacer)
        hdrRow.addView(btnTheme)
        hdrRow.addView(btnLogToggle)
        hdrRow.addView(btnSettings)
        root.addView(hdrRow)

        // Compact Auto-Update Banner (hidden until new release)
        updateBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(9), dp(10), dp(9))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(12) }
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
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        updateBanner.addView(lblUpdateBanner)
        updateBanner.addView(btnBannerUpd)
        root.addView(updateBanner)

        // Center Hero: generous breathing space + Power ring + Status pill + Timer
        val heroWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            ).apply {
                topMargin = dp(18)
                bottomMargin = dp(18)
            }
            minimumHeight = dp(260)
        }
        btnPower = SwissPowerButtonView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(172), dp(172))
            setOnClickListener { toggleConnection() }
        }
        statusPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(13), dp(6), dp(14), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(14) }
        }
        statusDot = StatusDotView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(8), dp(8)).apply { marginEnd = dp(8) }
        }
        lblStatus = TextView(this).apply {
            text = "Отключён"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
        }
        statusPill.addView(statusDot)
        statusPill.addView(lblStatus)

        lblTimer = TextView(this).apply {
            text = "00:00:00"
            textSize = 13.5f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(8) }
        }
        heroWrap.addView(btnPower)
        heroWrap.addView(statusPill)
        heroWrap.addView(lblTimer)
        root.addView(heroWrap)

        // Bottom Card 1: Clean segmented mode selector (Local | Online)
        segCard = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(5), dp(5), dp(5), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        btnLocal = TextView(this).apply {
            text = "Локальный"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(3) }
            setOnClickListener { selectMode(BrasletConfig.MODE_LOCAL) }
        }
        btnOnline = TextView(this).apply {
            text = "Онлайн"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginStart = dp(3) }
            setOnClickListener { selectMode(BrasletConfig.MODE_ONLINE) }
        }
        segCard.addView(btnLocal)
        segCard.addView(btnOnline)
        root.addView(segCard)

        // Bottom Card 2: Single-line compact stats + clickable version
        miniBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(11), dp(14), dp(11))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        lblStatLeft = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
        }
        val sp1 = View(this).apply { layoutParams = LinearLayout.LayoutParams(0, 1, 1f) }
        lblStatMid = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
        }
        val sp2 = View(this).apply { layoutParams = LinearLayout.LayoutParams(0, 1, 1f) }
        lblVerBtn = TextView(this).apply {
            text = "v$currentVersion"
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setOnClickListener { checkUpdatesAsync(manual = true, forceDialog = true) }
        }
        miniBar.addView(lblStatLeft)
        miniBar.addView(sp1)
        miniBar.addView(lblStatMid)
        miniBar.addView(sp2)
        miniBar.addView(lblVerBtn)
        root.addView(miniBar)

        // Collapsible log drawer (hidden by default)
        logContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(10) }
        }
        lblLogs = TextView(this).apply {
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        logScroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(220))
            addView(lblLogs)
        }
        val logTools = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }
        }
        btnCopyLog = TextView(this).apply {
            text = "Копировать лог"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(36), 1f).apply { marginEnd = dp(4) }
            setOnClickListener {
                val txt = RuntimeStats.getLogsText()
                val cm = getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Log", txt))
                Toast.makeText(this@MainActivity, "Скопировано (${txt.lines().size} строк)", Toast.LENGTH_SHORT).show()
            }
        }
        btnClearLog = TextView(this).apply {
            text = "Очистить"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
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

        return rootScroll
    }

    private fun toggleTheme() {
        val next = if (isDark()) BrasletConfig.THEME_LIGHT else BrasletConfig.THEME_DARK
        cfg = cfg.copy(theme = next)
        BrasletConfig.save(this, cfg)
        refreshUi()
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

    private fun applyPalette() {
        val dark = isDark()
        val bgHex = if (dark) "#0E1015" else "#F7F8FA"
        val cardHex = if (dark) "#161922" else "#FFFFFF"
        val borderHex = if (dark) "#242936" else "#E5E7EB"
        val textHex = if (dark) "#F4F6FA" else "#111318"
        val mutedHex = if (dark) "#8B93A6" else "#6B7280"
        val iconHex = if (dark) "#D1D5DB" else "#374151"
        val activeBgHex = if (dark) "#F4F6FA" else "#111318"
        val activeTextHex = if (dark) "#111318" else "#FFFFFF"

        rootScroll.setBackgroundColor(Color.parseColor(bgHex))
        window.statusBarColor = Color.parseColor(bgHex)
        window.navigationBarColor = Color.parseColor(bgHex)
        val insetsCtrl = WindowInsetsControllerCompat(window, window.decorView)
        insetsCtrl.isAppearanceLightStatusBars = !dark
        insetsCtrl.isAppearanceLightNavigationBars = !dark

        lblTitle.setTextColor(Color.parseColor(textHex))
        devBadge.setTextColor(Color.parseColor(if (dark) "#FCD34D" else "#92400E"))
        devBadge.background = roundedBg(if (dark) "#261E0B" else "#FFFBEB", if (dark) "#92400E" else "#FDE68A", 8)

        btnTheme.setStyle(roundedBg(cardHex, borderHex, 10), iconHex, if (dark) "sun" else "moon")
        btnSettings.setStyle(roundedBg(cardHex, borderHex, 10), iconHex, "sliders")
        if (logVisible) {
            btnLogToggle.setStyle(roundedBg(activeBgHex, activeBgHex, 10), activeTextHex, "terminal")
        } else {
            btnLogToggle.setStyle(roundedBg(cardHex, borderHex, 10), iconHex, "terminal")
        }

        updateBanner.background = roundedBg(if (dark) "#0B2620" else "#ECFDF5", if (dark) "#10B981" else "#A7F3D0", 12)
        lblUpdateBanner.setTextColor(Color.parseColor(if (dark) "#6EE7B7" else "#065F46"))
        btnBannerUpd.background = roundedBg(activeBgHex, null, 8, 0)
        btnBannerUpd.setTextColor(Color.parseColor(activeTextHex))

        segCard.background = roundedBg(cardHex, borderHex, 14)
        miniBar.background = roundedBg(cardHex, borderHex, 12)
        lblTimer.setTextColor(Color.parseColor(mutedHex))
        lblVerBtn.setTextColor(Color.parseColor(mutedHex))

        logScroll.background = roundedBg(if (dark) "#0B0D12" else "#FFFFFF", borderHex, 12)
        lblLogs.setTextColor(Color.parseColor(if (dark) "#CBD5E1" else "#1F2937"))
        btnCopyLog.background = roundedBg(cardHex, borderHex, 9)
        btnCopyLog.setTextColor(Color.parseColor(textHex))
        btnClearLog.background = roundedBg(cardHex, borderHex, 9)
        btnClearLog.setTextColor(Color.parseColor(mutedHex))
    }

    private fun refreshUi() {
        applyPalette()
        val dark = isDark()
        devBadge.visibility = if (cfg.debugMode) View.VISIBLE else View.GONE

        val isOnlineMode = cfg.mode == BrasletConfig.MODE_ONLINE
        val activeBgHex = if (dark) "#F4F6FA" else "#111318"
        val activeTextHex = if (dark) "#111318" else "#FFFFFF"
        val mutedHex = if (dark) "#8B93A6" else "#6B7280"
        val strongHex = if (dark) "#F4F6FA" else "#111318"

        if (isOnlineMode) {
            btnOnline.background = roundedBg(activeBgHex, null, 10, 0)
            btnOnline.setTextColor(Color.parseColor(activeTextHex))
            btnLocal.background = null
            btnLocal.setTextColor(Color.parseColor(mutedHex))
        } else {
            btnLocal.background = roundedBg(activeBgHex, null, 10, 0)
            btnLocal.setTextColor(Color.parseColor(activeTextHex))
            btnOnline.background = null
            btnOnline.setTextColor(Color.parseColor(mutedHex))
        }

        val st = RuntimeStats.state
        val up = RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())
        btnPower.setVisualState(st, dark)

        when (st) {
            RuntimeStats.STATE_CONNECTING -> {
                btnPower.isEnabled = false
                statusDot.setDotColor("#F59E0B")
                statusPill.background = roundedBg(if (dark) "#261E0B" else "#FFFBEB", if (dark) "#92400E" else "#FDE68A", 99)
                lblStatus.setTextColor(Color.parseColor(if (dark) "#FCD34D" else "#92400E"))
                lblStatus.text = "Запуск..."
                lblTimer.text = "..."
            }
            RuntimeStats.STATE_ONLINE, RuntimeStats.STATE_LOCAL -> {
                btnPower.isEnabled = true
                statusDot.setDotColor("#10B981")
                statusPill.background = roundedBg(if (dark) "#0B2620" else "#ECFDF5", if (dark) "#065F46" else "#A7F3D0", 99)
                lblStatus.setTextColor(Color.parseColor(if (dark) "#6EE7B7" else "#065F46"))
                lblStatus.text = "Включён"
                lblTimer.text = up
            }
            else -> {
                btnPower.isEnabled = true
                statusDot.setDotColor("#9CA3AF")
                statusPill.background = roundedBg(if (dark) "#1B1F2A" else "#F3F4F6", if (dark) "#2A3040" else "#E5E7EB", 99)
                lblStatus.setTextColor(Color.parseColor(if (dark) "#9CA3AF" else "#4B5563"))
                lblStatus.text = "Отключён"
                lblTimer.text = RuntimeStats.lastError ?: "00:00:00"
            }
        }

        if (isOnlineMode) {
            val dB = RuntimeStats.directBytes.get()
            val rB = RuntimeStats.relayBytes.get()
            val splits = RuntimeStats.localTcpSplits.get()
            if (dB + rB > 0) {
                val pct = String.format(Locale.US, "%.0f%%", 100.0 * dB / (dB + rB))
                lblStatLeft.text = statSpan("Прямой", pct, mutedHex, strongHex)
            } else {
                lblStatLeft.text = statSpan("Обход", splits.toString(), mutedHex, strongHex)
            }
            lblStatMid.text = statSpan("Мост", RuntimeStats.formatKb(RuntimeStats.tcpBridgeBytes.get()), mutedHex, strongHex)
        } else {
            lblStatLeft.text = statSpan("Обход", RuntimeStats.localTcpSplits.get().toString(), mutedHex, strongHex)
            lblStatMid.text = statSpan("Голос", RuntimeStats.voiceBypassed.get().toString(), mutedHex, strongHex)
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
            lblUpdateBanner.text = "Доступна v${info.version}"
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
                    Toast.makeText(this, "Актуальная версия v$currentVersion", Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }

    private fun showUpdateDialog(info: UpdateInfo) {
        if (updateDialogOpen || isFinishing || isDestroyed) return
        updateDialogOpen = true
        val sizeStr = if (info.apkSize > 0) String.format(Locale.US, "%.1f МБ", info.apkSize / 1048576.0) else "APK"
        val msg = buildString {
            append("Новая версия v").append(info.version).append(" (").append(sizeStr).append(").")
            if (info.notes.isNotBlank()) {
                append("\n\n").append(info.notes)
            }
        }
        AlertDialog.Builder(this)
            .setTitle("Обновление v${info.version}")
            .setMessage(msg)
            .setOnDismissListener { updateDialogOpen = false }
            .setNegativeButton("Позже", null)
            .setPositiveButton("Обновить") { _, _ ->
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
            text = "Загрузка v${info.version}..."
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
                                "%.1f / %.1f МБ (%d%%)",
                                got / 1048576.0, total / 1048576.0, pct
                            )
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
        if (!packageManager.canRequestPackageInstalls()) {
            pendingInstallApk = apkFile
            AlertDialog.Builder(this)
                .setTitle("Разрешить установку")
                .setMessage("Включи разрешение на установку обновлений для QuicBraslet и вернись назад.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Настройки") { _, _ ->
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
        val dark = isDark()
        val bgHex = if (dark) "#0E1015" else "#F7F8FA"
        val cardHex = if (dark) "#161922" else "#FFFFFF"
        val borderHex = if (dark) "#2A3040" else "#D1D5DB"
        val textHex = if (dark) "#F4F6FA" else "#111318"
        val mutedHex = if (dark) "#8B93A6" else "#6B7280"

        val scroll = ScrollView(this)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(bgHex))
            setPadding(dp(18), dp(14), dp(18), dp(14))
        }
        scroll.addView(box)

        fun label(txt: String) = TextView(this).apply {
            text = txt
            setTextColor(Color.parseColor(mutedHex))
            textSize = 11.5f
            setTypeface(null, Typeface.BOLD)
            setPadding(0, dp(10), 0, dp(4))
        }

        fun input(value: String, hintTxt: String, password: Boolean = false) = EditText(this).apply {
            setText(value)
            hint = hintTxt
            setTextColor(Color.parseColor(textHex))
            setHintTextColor(Color.parseColor(mutedHex))
            textSize = 13f
            background = roundedBg(cardHex, borderHex, 8)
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
            setTextColor(Color.parseColor(textHex))
            textSize = 13f
        }

        box.addView(label("СЕРВЕР-ПОМОЩНИК (ОНЛАЙН)"))
        val inEu = input(cfg.euEndpoint, "helper.example.com:8443")
        box.addView(inEu)

        box.addView(label("ДОП. СЕРВЕР (ОПЦИОНАЛЬНО)"))
        val inMsk = input(cfg.mskEndpoint, "host:8443")
        box.addView(inMsk)

        box.addView(label("ТОКЕН (ОТ 8 СИМВОЛОВ)"))
        val inToken = input(cfg.token, "токен", password = true)
        box.addView(inToken)

        val chkTls = check("TLS", cfg.useTls)
        box.addView(chkTls)

        val pingRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        val btnPing = Button(this).apply {
            text = "Проверить"
            isAllCaps = false
            textSize = 12f
            setTextColor(Color.parseColor(textHex))
            background = roundedBg(cardHex, borderHex, 8)
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        val btnUsePublic = Button(this).apply {
            text = "Встроенный"
            isAllCaps = false
            textSize = 12f
            setTextColor(Color.parseColor(textHex))
            background = roundedBg(cardHex, borderHex, 8)
            setPadding(dp(12), dp(6), dp(12), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(8) }
        }
        val lblPing = TextView(this).apply {
            textSize = 11.5f
            setPadding(dp(8), 0, 0, 0)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnPing.setOnClickListener {
            val ep = DomainRouter.parseEndpoint(inEu.text.toString())
            val tok = inToken.text.toString().trim()
            if (ep == null) {
                lblPing.setTextColor(Color.parseColor("#EF4444"))
                lblPing.text = "Неверный адрес"
                return@setOnClickListener
            }
            if (tok.length < 8) {
                lblPing.setTextColor(Color.parseColor("#EF4444"))
                lblPing.text = "Токен < 8"
                return@setOnClickListener
            }
            btnPing.isEnabled = false
            lblPing.setTextColor(Color.parseColor("#F59E0B"))
            lblPing.text = "..."
            val tls = chkTls.isChecked
            Thread {
                val (ok, msg) = HelperRelayClient.testConnection(ep.first, ep.second, tok, tls)
                handler.post {
                    btnPing.isEnabled = true
                    lblPing.setTextColor(Color.parseColor(if (ok) "#10B981" else "#EF4444"))
                    lblPing.text = msg
                }
            }.start()
        }
        btnUsePublic.setOnClickListener {
            inEu.setText(BrasletConfig.PUBLIC_EU_ENDPOINT)
            inMsk.setText("")
            inToken.setText(BrasletConfig.PUBLIC_QUIC_TOKEN)
            chkTls.isChecked = true
            lblPing.setTextColor(Color.parseColor("#10B981"))
            lblPing.text = "Встроенный EU"
        }
        pingRow.addView(btnPing)
        pingRow.addView(btnUsePublic)
        pingRow.addView(lblPing)
        box.addView(pingRow)

        box.addView(label("СЕРВИСЫ"))
        val chkGpt = check("ChatGPT / OpenAI", cfg.enableChatGpt)
        val chkClaude = check("Claude / Anthropic", cfg.enableClaude)
        val chkIg = check("Instagram", cfg.enableInstagram)
        val chkTg = check("Telegram", cfg.enableTelegram)
        val chkDisc = check("Discord", cfg.enableDiscordTcp)
        val chkBooks = check("Flibusta / ntc.party", cfg.enableBooksForums)
        box.addView(chkGpt); box.addView(chkClaude); box.addView(chkIg); box.addView(chkTg); box.addView(chkDisc); box.addView(chkBooks)

        box.addView(label("СВОИ ДОМЕНЫ (ЧЕРЕЗ ЗАПЯТУЮ)"))
        val inExtra = input(cfg.extraDomains.joinToString(", "), "example.com")
        box.addView(inExtra)

        box.addView(label("ДИАГНОСТИКА"))
        val chkDebug = check("Режим разработки", cfg.debugMode)
        box.addView(chkDebug)

        val dlg = AlertDialog.Builder(this)
            .setTitle("Настройки")
            .setView(scroll)
            .setNeutralButton("Обновления") { _, _ ->
                checkUpdatesAsync(manual = true, forceDialog = true)
            }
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
            .create()
        dlg.show()
    }
}
