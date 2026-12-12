package com.quicbraslet.android.ui

import android.Manifest
import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.app.Activity
import android.app.Dialog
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
import android.graphics.drawable.ColorDrawable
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
import android.text.TextUtils
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.AccelerateInterpolator
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.view.animation.OvershootInterpolator
import android.widget.EditText
import android.widget.FrameLayout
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
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

private fun attachPressAnimation(view: View, downScale: Float = 0.94f) {
    view.setOnTouchListener { v, ev ->
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                v.animate().cancel()
                v.animate()
                    .scaleX(downScale)
                    .scaleY(downScale)
                    .setDuration(85L)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                v.animate().cancel()
                v.animate()
                    .scaleX(1f)
                    .scaleY(1f)
                    .setDuration(210L)
                    .setInterpolator(OvershootInterpolator(1.6f))
                    .start()
            }
        }
        false
    }
}

private class SwissPowerButtonView(context: Context) : View(context) {
    private var state: String = RuntimeStats.STATE_OFF
    private var isDark: Boolean = false
    private var initialized: Boolean = false

    private var curRingColor: Int = Color.parseColor("#D1D5DB")
    private var curGlyphColor: Int = Color.parseColor("#9CA3AF")
    private var curInnerColor: Int = Color.parseColor("#111318")
    private var curGlowAlpha: Float = 0f
    private var curGlowRgb: Int = Color.rgb(16, 185, 129)

    private var glowPulse: Float = 1f
    private var spinAngle: Float = 0f

    private var colorAnim: ValueAnimator? = null
    private var pulseAnim: ValueAnimator? = null
    private var spinAnim: ValueAnimator? = null
    private val argbEval = ArgbEvaluator()

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ringFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val ringStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val spinPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        color = Color.parseColor("#FBBF24")
    }
    private val innerFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val arcRect = RectF()
    private val spinRect = RectF()
    private val density = resources.displayMetrics.density

    init {
        isClickable = true
        isFocusable = true
    }

    private fun targetRingColor(): Int = when {
        state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE -> Color.parseColor("#10B981")
        state == RuntimeStats.STATE_CONNECTING -> Color.parseColor("#F59E0B")
        isDark -> Color.parseColor("#2A3040")
        else -> Color.parseColor("#D1D5DB")
    }

    private fun targetGlyphColor(): Int = when {
        state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE -> Color.parseColor("#10B981")
        state == RuntimeStats.STATE_CONNECTING -> Color.parseColor("#F59E0B")
        else -> Color.parseColor("#9CA3AF")
    }

    private fun targetInnerColor(): Int {
        val active = state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE
        return when {
            isDark && active -> Color.parseColor("#1D212C")
            isDark -> Color.parseColor("#12151C")
            else -> Color.parseColor("#111318")
        }
    }

    private fun targetGlowAlpha(): Float = when {
        state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE -> if (isDark) 66f else 50f
        state == RuntimeStats.STATE_CONNECTING -> 48f
        else -> 0f
    }

    private fun targetGlowRgb(): Int = when (state) {
        RuntimeStats.STATE_CONNECTING -> Color.rgb(245, 158, 11)
        else -> Color.rgb(16, 185, 129)
    }

    private fun syncLoops() {
        if (!isAttachedToWindow) {
            pulseAnim?.cancel()
            spinAnim?.cancel()
            return
        }
        val active = state == RuntimeStats.STATE_LOCAL || state == RuntimeStats.STATE_ONLINE
        val connecting = state == RuntimeStats.STATE_CONNECTING
        if (active) {
            spinAnim?.cancel()
            spinAnim = null
            if (pulseAnim == null || pulseAnim?.isRunning != true) {
                pulseAnim?.cancel()
                pulseAnim = ValueAnimator.ofFloat(0.76f, 1.0f).apply {
                    duration = 2000L
                    repeatMode = ValueAnimator.REVERSE
                    repeatCount = ValueAnimator.INFINITE
                    interpolator = AccelerateDecelerateInterpolator()
                    addUpdateListener {
                        glowPulse = it.animatedValue as Float
                        invalidate()
                    }
                    start()
                }
            }
        } else if (connecting) {
            pulseAnim?.cancel()
            pulseAnim = null
            glowPulse = 1f
            if (spinAnim == null || spinAnim?.isRunning != true) {
                spinAnim?.cancel()
                spinAnim = ValueAnimator.ofFloat(0f, 360f).apply {
                    duration = 1050L
                    repeatMode = ValueAnimator.RESTART
                    repeatCount = ValueAnimator.INFINITE
                    interpolator = LinearInterpolator()
                    addUpdateListener {
                        spinAngle = it.animatedValue as Float
                        invalidate()
                    }
                    start()
                }
            }
        } else {
            pulseAnim?.cancel()
            pulseAnim = null
            spinAnim?.cancel()
            spinAnim = null
            glowPulse = 1f
        }
    }

    fun setVisualState(newState: String, dark: Boolean, animate: Boolean = true) {
        if (initialized && state == newState && isDark == dark) return
        val wasInit = initialized
        initialized = true
        state = newState
        isDark = dark

        val dstRing = targetRingColor()
        val dstGlyph = targetGlyphColor()
        val dstInner = targetInnerColor()
        val dstGlowA = targetGlowAlpha()
        val dstGlowRgb = targetGlowRgb()

        if (animate && wasInit && isAttachedToWindow) {
            val srcRing = curRingColor
            val srcGlyph = curGlyphColor
            val srcInner = curInnerColor
            val srcGlowA = curGlowAlpha
            val srcGlowRgb = curGlowRgb
            colorAnim?.cancel()
            colorAnim = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 240L
                interpolator = DecelerateInterpolator(1.5f)
                addUpdateListener { anim ->
                    val t = anim.animatedValue as Float
                    curRingColor = argbEval.evaluate(t, srcRing, dstRing) as Int
                    curGlyphColor = argbEval.evaluate(t, srcGlyph, dstGlyph) as Int
                    curInnerColor = argbEval.evaluate(t, srcInner, dstInner) as Int
                    curGlowRgb = argbEval.evaluate(t, srcGlowRgb, dstGlowRgb) as Int
                    curGlowAlpha = srcGlowA + (dstGlowA - srcGlowA) * t
                    invalidate()
                }
                start()
            }
        } else {
            colorAnim?.cancel()
            curRingColor = dstRing
            curGlyphColor = dstGlyph
            curInnerColor = dstInner
            curGlowAlpha = dstGlowA
            curGlowRgb = dstGlowRgb
            invalidate()
        }
        syncLoops()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        syncLoops()
    }

    override fun onDetachedFromWindow() {
        colorAnim?.cancel()
        pulseAnim?.cancel()
        spinAnim?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val minDim = minOf(width, height).toFloat()
        if (minDim <= 0f) return

        val effectiveAlpha = (curGlowAlpha * glowPulse).toInt().coerceIn(0, 255)
        if (effectiveAlpha > 1) {
            val glowR = minDim * (0.47f + 0.03f * glowPulse)
            val glowColor = Color.argb(
                effectiveAlpha,
                Color.red(curGlowRgb),
                Color.green(curGlowRgb),
                Color.blue(curGlowRgb),
            )
            glowPaint.shader = RadialGradient(
                cx, cy, glowR,
                intArrayOf(glowColor, Color.TRANSPARENT),
                floatArrayOf(0.55f, 1.0f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(cx, cy, glowR, glowPaint)
        }

        val ringR = minDim * 0.425f
        ringFillPaint.color = Color.parseColor(if (isDark) "#171A22" else "#FFFFFF")
        ringStrokePaint.strokeWidth = 2.8f * density
        ringStrokePaint.color = curRingColor
        canvas.drawCircle(cx, cy, ringR, ringFillPaint)
        canvas.drawCircle(cx, cy, ringR, ringStrokePaint)

        if (state == RuntimeStats.STATE_CONNECTING) {
            spinPaint.strokeWidth = 3.4f * density
            spinRect.set(cx - ringR, cy - ringR, cx + ringR, cy + ringR)
            canvas.drawArc(spinRect, spinAngle - 90f, 95f, false, spinPaint)
        }

        val innerR = minDim * 0.354f
        innerFillPaint.color = curInnerColor
        canvas.drawCircle(cx, cy, innerR, innerFillPaint)

        glyphPaint.strokeWidth = 3.6f * density
        glyphPaint.color = curGlyphColor
        val arcR = minDim * 0.11f
        arcRect.set(cx - arcR, cy - arcR + 1.5f * density, cx + arcR, cy + arcR + 1.5f * density)
        canvas.drawArc(arcRect, -52f, 284f, false, glyphPaint)
        canvas.drawLine(cx, cy - arcR - 4.0f * density, cx, cy - 1.5f * density, glyphPaint)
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
        val s = minOf(w, h) * 0.46f
        val ox = (w - s) / 2f
        val oy = (h - s) / 2f
        paint.color = iconColor
        paint.strokeWidth = 1.85f * density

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
            "close" -> {
                canvas.drawLine(ox + s * 0.18f, oy + s * 0.18f, ox + s * 0.82f, oy + s * 0.82f, paint)
                canvas.drawLine(ox + s * 0.82f, oy + s * 0.18f, ox + s * 0.18f, oy + s * 0.82f, paint)
            }
        }
    }
}

private class SwissSwitchView(context: Context, initial: Boolean, private val dark: Boolean) : View(context) {
    private var _checked: Boolean = initial
    var checked: Boolean
        get() = _checked
        set(value) {
            setCheckedAnimated(value, animate = isAttachedToWindow)
        }

    private var thumbProgress: Float = if (initial) 1f else 0f
    private var slideAnim: ValueAnimator? = null
    private val argbEval = ArgbEvaluator()
    private val trackPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val knobPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = Color.WHITE
    }
    private val trackRect = RectF()
    private val knobRect = RectF()
    private val density = resources.displayMetrics.density

    fun setCheckedAnimated(value: Boolean, animate: Boolean) {
        val target = if (value) 1f else 0f
        if (_checked == value && thumbProgress == target) return
        _checked = value
        slideAnim?.cancel()
        if (animate && isAttachedToWindow) {
            slideAnim = ValueAnimator.ofFloat(thumbProgress, target).apply {
                duration = 190L
                interpolator = DecelerateInterpolator(1.5f)
                addUpdateListener {
                    thumbProgress = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
        } else {
            thumbProgress = target
            invalidate()
        }
    }

    fun toggle(): Boolean {
        performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        setCheckedAnimated(!_checked, animate = true)
        return _checked
    }

    override fun onDetachedFromWindow() {
        slideAnim?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val r = h / 2f
        trackRect.set(0f, 0f, w, h)
        val offCol = Color.parseColor(if (dark) "#2B3142" else "#D1D5DB")
        val onCol = Color.parseColor("#10B981")
        trackPaint.color = argbEval.evaluate(thumbProgress, offCol, onCol) as Int
        canvas.drawRoundRect(trackRect, r, r, trackPaint)

        val pad = 3f * density
        val kr = r - pad
        val stretch = (sin(thumbProgress * PI).toFloat() * 2.2f * density)
        val minCx = pad + kr
        val maxCx = w - pad - kr
        val kcx = minCx + (maxCx - minCx) * thumbProgress
        knobRect.set(kcx - kr - stretch * 0.5f, pad, kcx + kr + stretch * 0.5f, h - pad)
        canvas.drawRoundRect(knobRect, kr, kr, knobPaint)
    }
}

class MainActivity : AppCompatActivity() {

    private lateinit var cfg: BrasletConfig
    private val handler = Handler(Looper.getMainLooper())

    private lateinit var rootScroll: ScrollView
    private lateinit var rootContent: LinearLayout
    private lateinit var lblTitle: TextView
    private lateinit var devBadge: TextView
    private lateinit var btnTheme: SwissIconButtonView
    private lateinit var btnLogToggle: SwissIconButtonView
    private lateinit var btnSettings: SwissIconButtonView

    private lateinit var updateBanner: LinearLayout
    private lateinit var lblUpdateBanner: TextView
    private lateinit var btnBannerUpd: TextView

    private lateinit var btnPower: SwissPowerButtonView
    private lateinit var lblTimer: TextView

    private lateinit var segCard: FrameLayout
    private lateinit var segPill: View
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
    private var lastPaletteKey: String = ""
    private var lastAnimatedMode: String = ""
    private var lastLogRevision: Long = -1L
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
        refreshUi()

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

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
            setPadding(dp(16), dp(14), dp(16), dp(18))
        }
        rootContent = root
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(dp(16) + bars.left, dp(14) + bars.top, dp(16) + bars.right, dp(18) + bars.bottom)
            insets
        }
        rootScroll.addView(root)

        // Header: Left brand block takes remaining width (weight=1f) so right icons NEVER overflow on any DPI
        val hdrRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val titleWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        lblTitle = TextView(this).apply {
            text = "QUIC-Браслет"
            textSize = 17.5f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        devBadge = TextView(this).apply {
            text = "DEV"
            textSize = 9.5f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(5), dp(1), dp(5), dp(1))
            visibility = if (cfg.debugMode) View.VISIBLE else View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = dp(6) }
            setOnClickListener { openSettingsDialog() }
        }
        titleWrap.addView(lblTitle)
        titleWrap.addView(devBadge)

        btnTheme = SwissIconButtonView(this, "moon").apply {
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { marginEnd = dp(6) }
            contentDescription = "Сменить тему"
            attachPressAnimation(this, 0.88f)
            setOnClickListener { toggleTheme() }
        }
        btnLogToggle = SwissIconButtonView(this, "terminal").apply {
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { marginEnd = dp(6) }
            contentDescription = "Журнал"
            attachPressAnimation(this, 0.88f)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                TransitionManager.beginDelayedTransition(rootContent, AutoTransition().apply { duration = 220L })
                logVisible = !logVisible
                logContainer.visibility = if (logVisible) View.VISIBLE else View.GONE
                if (logVisible) lastLogRevision = -1L
                refreshUi()
                if (logVisible) {
                    logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
                }
            }
        }
        btnSettings = SwissIconButtonView(this, "sliders").apply {
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34))
            contentDescription = "Настройки"
            attachPressAnimation(this, 0.88f)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                openSettingsDialog()
            }
        }
        hdrRow.addView(titleWrap)
        hdrRow.addView(btnTheme)
        hdrRow.addView(btnLogToggle)
        hdrRow.addView(btnSettings)
        root.addView(hdrRow)

        // Compact Auto-Update Banner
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
            attachPressAnimation(this, 0.94f)
        }
        updateBanner.addView(lblUpdateBanner)
        updateBanner.addView(btnBannerUpd)
        root.addView(updateBanner)

        // Center Hero: Large power button + Timer only (zero status clutter)
        val heroWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            ).apply {
                topMargin = dp(12)
                bottomMargin = dp(12)
            }
            minimumHeight = dp(270)
        }
        btnPower = SwissPowerButtonView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(224), dp(224))
            attachPressAnimation(this, 0.92f)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                toggleConnection()
            }
        }
        lblTimer = TextView(this).apply {
            text = "00:00:00"
            textSize = 16.5f
            typeface = Typeface.MONOSPACE
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(14) }
        }
        heroWrap.addView(btnPower)
        heroWrap.addView(lblTimer)
        root.addView(heroWrap)

        // Bottom Card 1: Clean sliding-pill segmented mode selector (Local | Online)
        segCard = FrameLayout(this).apply {
            setPadding(dp(5), dp(5), dp(5), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(10) }
        }
        segPill = View(this).apply {
            layoutParams = FrameLayout.LayoutParams(0, dp(42), Gravity.START or Gravity.CENTER_VERTICAL)
        }
        val segRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                dp(42)
            )
        }
        btnLocal = TextView(this).apply {
            text = "Локальный"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginEnd = dp(2) }
            attachPressAnimation(this, 0.96f)
            setOnClickListener { selectMode(BrasletConfig.MODE_LOCAL) }
        }
        btnOnline = TextView(this).apply {
            text = "Онлайн"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, dp(42), 1f).apply { marginStart = dp(2) }
            attachPressAnimation(this, 0.96f)
            setOnClickListener { selectMode(BrasletConfig.MODE_ONLINE) }
        }
        segRow.addView(btnLocal)
        segRow.addView(btnOnline)
        segCard.addView(segPill)
        segCard.addView(segRow)
        segCard.addOnLayoutChangeListener { _, left, _, right, _, oldLeft, _, oldRight, _ ->
            if ((right - left) != (oldRight - oldLeft) || segPill.layoutParams.width <= 0) {
                updateSegPill(animate = false)
            }
        }
        root.addView(segCard)

        // Bottom Card 2: Compact single-line stats + version
        miniBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(11), dp(12), dp(11))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        lblStatLeft = TextView(this).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
        }
        val sp1 = View(this).apply { layoutParams = LinearLayout.LayoutParams(0, 1, 1f) }
        lblStatMid = TextView(this).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
        }
        val sp2 = View(this).apply { layoutParams = LinearLayout.LayoutParams(0, 1, 1f) }
        lblVerBtn = TextView(this).apply {
            text = "v$currentVersion"
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            attachPressAnimation(this, 0.92f)
            setOnClickListener { checkUpdatesAsync(manual = true, forceDialog = true) }
        }
        miniBar.addView(lblStatLeft)
        miniBar.addView(sp1)
        miniBar.addView(lblStatMid)
        miniBar.addView(sp2)
        miniBar.addView(lblVerBtn)
        root.addView(miniBar)

        // Collapsible log drawer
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
            attachPressAnimation(this, 0.95f)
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
            attachPressAnimation(this, 0.95f)
            setOnClickListener {
                RuntimeStats.clearLogs()
                lastLogRevision = RuntimeStats.logRevision.get()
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
        btnTheme.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        val next = if (isDark()) BrasletConfig.THEME_LIGHT else BrasletConfig.THEME_DARK
        cfg = cfg.copy(theme = next)
        BrasletConfig.save(this, cfg)
        lastPaletteKey = ""
        btnTheme.rotation = -45f
        btnTheme.animate().rotation(0f).setDuration(260L).setInterpolator(OvershootInterpolator(1.4f)).start()
        rootContent.alpha = 0.86f
        rootContent.animate().alpha(1f).setDuration(200L).setInterpolator(DecelerateInterpolator()).start()
        refreshUi()
    }

    private fun updateSegPill(animate: Boolean) {
        val innerW = segCard.width - segCard.paddingLeft - segCard.paddingRight
        if (innerW <= 0) return
        val gap = dp(4)
        val pillW = (innerW - gap) / 2
        if (segPill.layoutParams.width != pillW) {
            segPill.layoutParams = (segPill.layoutParams as FrameLayout.LayoutParams).apply {
                width = pillW
            }
        }
        val targetX = if (cfg.mode == BrasletConfig.MODE_ONLINE) (pillW + gap).toFloat() else 0f
        segPill.animate().cancel()
        if (animate) {
            segPill.animate()
                .translationX(targetX)
                .setDuration(220L)
                .setInterpolator(DecelerateInterpolator(1.6f))
                .start()
        } else {
            segPill.translationX = targetX
        }
        lastAnimatedMode = cfg.mode
    }

    private fun selectMode(mode: String) {
        if (cfg.mode == mode) return
        segCard.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        cfg = cfg.copy(mode = mode)
        BrasletConfig.save(this, cfg)
        updateSegPill(animate = true)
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
            RuntimeStats.STATE_CONNECTING, RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE -> stopVpnService()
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
        val key = "$dark:$logVisible"
        if (lastPaletteKey == key) return
        lastPaletteKey = key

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
        devBadge.background = roundedBg(if (dark) "#261E0B" else "#FFFBEB", if (dark) "#92400E" else "#FDE68A", 7)

        btnTheme.setStyle(roundedBg(cardHex, borderHex, 9), iconHex, if (dark) "sun" else "moon")
        btnSettings.setStyle(roundedBg(cardHex, borderHex, 9), iconHex, "sliders")
        if (logVisible) {
            btnLogToggle.setStyle(roundedBg(activeBgHex, activeBgHex, 9), activeTextHex, "terminal")
        } else {
            btnLogToggle.setStyle(roundedBg(cardHex, borderHex, 9), iconHex, "terminal")
        }

        updateBanner.background = roundedBg(if (dark) "#0B2620" else "#ECFDF5", if (dark) "#10B981" else "#A7F3D0", 12)
        lblUpdateBanner.setTextColor(Color.parseColor(if (dark) "#6EE7B7" else "#065F46"))
        btnBannerUpd.background = roundedBg(activeBgHex, null, 8, 0)
        btnBannerUpd.setTextColor(Color.parseColor(activeTextHex))

        segCard.background = roundedBg(cardHex, borderHex, 14)
        segPill.background = roundedBg(activeBgHex, null, 10, 0)
        miniBar.background = roundedBg(cardHex, borderHex, 12)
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
        val activeTextHex = if (dark) "#111318" else "#FFFFFF"
        val mutedHex = if (dark) "#8B93A6" else "#6B7280"
        val strongHex = if (dark) "#F4F6FA" else "#111318"

        if (lastAnimatedMode != cfg.mode) {
            updateSegPill(animate = lastAnimatedMode.isNotEmpty())
        }
        btnOnline.setTextColor(Color.parseColor(if (isOnlineMode) activeTextHex else mutedHex))
        btnLocal.setTextColor(Color.parseColor(if (isOnlineMode) mutedHex else activeTextHex))

        val st = RuntimeStats.state
        val up = RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())
        btnPower.setVisualState(st, dark)

        when (st) {
            RuntimeStats.STATE_CONNECTING -> {
                btnPower.isEnabled = true
                lblTimer.setTextColor(Color.parseColor(if (dark) "#FBBF24" else "#D97706"))
                lblTimer.text = "..."
            }
            RuntimeStats.STATE_ONLINE, RuntimeStats.STATE_LOCAL -> {
                btnPower.isEnabled = true
                lblTimer.setTextColor(Color.parseColor(if (dark) "#34D399" else "#059669"))
                lblTimer.text = up
            }
            else -> {
                btnPower.isEnabled = true
                lblTimer.setTextColor(Color.parseColor(mutedHex))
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
            val rev = RuntimeStats.logRevision.get()
            if (rev != lastLogRevision) {
                lastLogRevision = rev
                lblLogs.text = RuntimeStats.getLogsText()
                logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
            }
        }
        refreshUpdateBanner()
    }

    private fun refreshUpdateBanner() {
        val info = UpdateManager.latestAvailable
        val shouldShow = info != null && UpdateManager.compareVersions(info.version, currentVersion) > 0
        val newVis = if (shouldShow) View.VISIBLE else View.GONE
        if (shouldShow && info != null) {
            lblUpdateBanner.text = "Доступна v${info.version}"
        }
        if (updateBanner.visibility != newVis) {
            TransitionManager.beginDelayedTransition(rootContent, AutoTransition().apply { duration = 200L })
            updateBanner.visibility = newVis
        }
    }

    private fun checkUpdatesAsync(manual: Boolean, forceDialog: Boolean) {
        if (!updateCheckInFlight.compareAndSet(false, true)) {
            if (manual) {
                Toast.makeText(this, "Проверка обновлений уже выполняется...", Toast.LENGTH_SHORT).show()
            }
            return
        }
        if (manual) {
            Toast.makeText(this, "Проверяю обновления...", Toast.LENGTH_SHORT).show()
        }
        Thread {
            try {
                val res = UpdateManager.checkForUpdateDetailed(currentVersion)
                if (res.status != "error") {
                    UpdateManager.markCheckedNow(this)
                }
                val info = res.info
                handler.post {
                    if (isFinishing || isDestroyed) return@post
                    refreshUpdateBanner()
                    when (res.status) {
                        "available" -> if (info != null) {
                            val isNewNotification = !UpdateManager.wasVersionNotified(this, info.version)
                            if (isNewNotification) {
                                UpdateManager.showUpdateNotification(this, info)
                            }
                            if (forceDialog || manual || isNewNotification) {
                                showUpdateDialog(info)
                            }
                        }
                        "error" -> if (manual) {
                            Toast.makeText(this, "Ошибка проверки обновлений: ${res.error}", Toast.LENGTH_LONG).show()
                        }
                        else -> if (manual) {
                            Toast.makeText(this, "Актуальная версия v$currentVersion", Toast.LENGTH_SHORT).show()
                        }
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
        val pkgInfo = try {
            packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0)
        } catch (_: Exception) {
            null
        }
        if (pkgInfo == null || pkgInfo.packageName != packageName) {
            try { apkFile.delete() } catch (_: Exception) {}
            Toast.makeText(this, "Ошибка проверки APK: пакет не совпадает с QuicBraslet.", Toast.LENGTH_LONG).show()
            return
        }
        val curCode = try {
            packageManager.getPackageInfo(packageName, 0).longVersionCode
        } catch (_: Exception) {
            0L
        }
        val newCode = pkgInfo.longVersionCode
        if (curCode > 0L && newCode <= curCode) {
            try { apkFile.delete() } catch (_: Exception) {}
            Toast.makeText(this, "APK не новее текущей сборки.", Toast.LENGTH_LONG).show()
            return
        }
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
        val inputBgHex = if (dark) "#0E1015" else "#F3F4F6"
        val borderHex = if (dark) "#242936" else "#E5E7EB"
        val dividerHex = if (dark) "#202532" else "#F0F2F5"
        val textHex = if (dark) "#F4F6FA" else "#111318"
        val mutedHex = if (dark) "#8B93A6" else "#6B7280"
        val iconHex = if (dark) "#D1D5DB" else "#374151"
        val primaryBgHex = if (dark) "#F4F6FA" else "#111318"
        val primaryTextHex = if (dark) "#111318" else "#FFFFFF"

        val dialog = Dialog(this, android.R.style.Theme_NoTitleBar)
        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor(bgHex))
            alpha = 0f
            translationY = dp(48).toFloat()
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }
        ViewCompat.setOnApplyWindowInsetsListener(outer) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        var closing = false
        fun dismissAnimated(onEnd: (() -> Unit)? = null) {
            if (closing) return
            closing = true
            outer.animate().cancel()
            outer.animate()
                .alpha(0f)
                .translationY(dp(42).toFloat())
                .setDuration(165L)
                .setInterpolator(AccelerateInterpolator(1.4f))
                .withEndAction {
                    try { dialog.dismiss() } catch (_: Exception) {}
                    onEnd?.invoke()
                }
                .start()
        }

        dialog.setOnKeyListener { _, keyCode, event ->
            if (keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP) {
                dismissAnimated()
                true
            } else {
                false
            }
        }

        // Top Bar
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), dp(14), dp(16), dp(12))
        }
        val dlgTitle = TextView(this).apply {
            text = "Настройки"
            setTextColor(Color.parseColor(textHex))
            textSize = 19f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnClose = SwissIconButtonView(this, "close").apply {
            layoutParams = LinearLayout.LayoutParams(dp(34), dp(34))
            setStyle(roundedBg(cardHex, borderHex, 9), iconHex, "close")
            attachPressAnimation(this, 0.88f)
            setOnClickListener { dismissAnimated() }
        }
        topBar.addView(dlgTitle)
        topBar.addView(btnClose)
        outer.addView(topBar)

        // Scrollable content
        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(2), dp(16), dp(18))
        }
        scroll.addView(body)
        outer.addView(scroll)

        fun sectionHeader(txt: String) = TextView(this).apply {
            text = txt
            setTextColor(Color.parseColor(mutedHex))
            textSize = 11f
            setTypeface(null, Typeface.BOLD)
            setPadding(dp(4), dp(12), dp(4), dp(6))
        }

        fun makeCard() = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBg(cardHex, borderHex, 14)
            setPadding(dp(14), dp(6), dp(14), dp(6))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        fun divider() = View(this).apply {
            setBackgroundColor(Color.parseColor(dividerHex))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }

        fun fieldLabel(txt: String) = TextView(this).apply {
            text = txt
            setTextColor(Color.parseColor(mutedHex))
            textSize = 11.5f
            setPadding(0, dp(8), 0, dp(4))
        }

        fun makeInput(value: String, hintTxt: String, password: Boolean = false) = EditText(this).apply {
            setText(value)
            hint = hintTxt
            setTextColor(Color.parseColor(textHex))
            setHintTextColor(Color.parseColor(mutedHex))
            textSize = 13.5f
            background = roundedBg(inputBgHex, borderHex, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setSingleLine(true)
            inputType = if (password) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            }
        }

        fun makeSwitchRow(title: String, initial: Boolean): Pair<LinearLayout, SwissSwitchView> {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(11), 0, dp(11))
                isClickable = true
                attachPressAnimation(this, 0.985f)
            }
            val tv = TextView(this).apply {
                text = title
                setTextColor(Color.parseColor(textHex))
                textSize = 14f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(10)
                }
            }
            val sw = SwissSwitchView(this, initial, dark).apply {
                layoutParams = LinearLayout.LayoutParams(dp(44), dp(26))
            }
            row.setOnClickListener { sw.toggle() }
            row.addView(tv)
            row.addView(sw)
            return row to sw
        }

        // --- CARD 1: SERVER ---
        body.addView(sectionHeader("СЕРВЕР-ПОМОЩНИК (ОНЛАЙН)"))
        val srvCard = makeCard().apply { setPadding(dp(14), dp(8), dp(14), dp(12)) }
        srvCard.addView(fieldLabel("Адрес"))
        val inEu = makeInput(cfg.euEndpoint, "helper.example.com:8443")
        srvCard.addView(inEu)

        srvCard.addView(fieldLabel("Доп. сервер (опционально)"))
        val inMsk = makeInput(cfg.mskEndpoint, "host:8443")
        srvCard.addView(inMsk)

        srvCard.addView(fieldLabel("Токен"))
        val inToken = makeInput(cfg.token, "от 8 символов", password = true)
        srvCard.addView(inToken)

        val (tlsRow, swTls) = makeSwitchRow("Шифрование TLS", cfg.useTls)
        srvCard.addView(tlsRow)

        val pingRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4) }
        }
        val btnPing = TextView(this).apply {
            text = "Проверить"
            setTextColor(Color.parseColor(textHex))
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            background = roundedBg(inputBgHex, borderHex, 9)
            setPadding(dp(12), dp(9), dp(12), dp(9))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) }
            attachPressAnimation(this, 0.95f)
        }
        val btnUsePublic = TextView(this).apply {
            text = "Встроенный"
            setTextColor(Color.parseColor(textHex))
            textSize = 12.5f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            background = roundedBg(inputBgHex, borderHex, 9)
            setPadding(dp(12), dp(9), dp(12), dp(9))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(6) }
            attachPressAnimation(this, 0.95f)
        }
        pingRow.addView(btnPing)
        pingRow.addView(btnUsePublic)
        srvCard.addView(pingRow)

        val lblPing = TextView(this).apply {
            textSize = 12f
            visibility = View.GONE
            setPadding(dp(2), dp(8), dp(2), 0)
        }
        srvCard.addView(lblPing)

        btnPing.setOnClickListener {
            val ep = DomainRouter.parseEndpoint(inEu.text.toString())
            val tok = inToken.text.toString().trim()
            if (lblPing.visibility != View.VISIBLE) {
                TransitionManager.beginDelayedTransition(srvCard, AutoTransition().apply { duration = 180L })
                lblPing.visibility = View.VISIBLE
            }
            if (ep == null) {
                lblPing.setTextColor(Color.parseColor("#EF4444"))
                lblPing.text = "Неверный адрес"
                return@setOnClickListener
            }
            if (tok.length < 8 || tok.any { it.isWhitespace() }) {
                lblPing.setTextColor(Color.parseColor("#EF4444"))
                lblPing.text = "Токен: от 8 символов без пробелов"
                return@setOnClickListener
            }
            val isPub = (ep == DomainRouter.parseEndpoint(BrasletConfig.PUBLIC_EU_ENDPOINT) &&
                tok == BrasletConfig.PUBLIC_QUIC_TOKEN)
            val pins = if (isPub) BrasletConfig.PUBLIC_EU_SPKI_PINS else emptyList()
            val tls = if (isPub) true else swTls.checked
            if (isPub && !swTls.checked) swTls.checked = true
            btnPing.isEnabled = false
            lblPing.setTextColor(Color.parseColor("#F59E0B"))
            lblPing.text = "Проверка..."
            Thread {
                val (ok, msg) = HelperRelayClient.testConnection(ep.first, ep.second, tok, tls, spkiPins = pins)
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
            swTls.checked = true
            if (lblPing.visibility != View.VISIBLE) {
                TransitionManager.beginDelayedTransition(srvCard, AutoTransition().apply { duration = 180L })
                lblPing.visibility = View.VISIBLE
            }
            lblPing.setTextColor(Color.parseColor("#10B981"))
            lblPing.text = "Подставлен встроенный EU-сервер"
        }
        body.addView(srvCard)

        // --- CARD 2: SERVICES ---
        body.addView(sectionHeader("СЕРВИСЫ"))
        val svcCard = makeCard()
        val (rGpt, swGpt) = makeSwitchRow("ChatGPT / OpenAI", cfg.enableChatGpt)
        val (rClaude, swClaude) = makeSwitchRow("Claude / Anthropic", cfg.enableClaude)
        val (rIg, swIg) = makeSwitchRow("Instagram", cfg.enableInstagram)
        val (rTg, swTg) = makeSwitchRow("Telegram", cfg.enableTelegram)
        val (rDisc, swDisc) = makeSwitchRow("Discord", cfg.enableDiscordTcp)
        val (rBooks, swBooks) = makeSwitchRow("Flibusta / ntc.party", cfg.enableBooksForums)
        svcCard.addView(rGpt); svcCard.addView(divider())
        svcCard.addView(rClaude); svcCard.addView(divider())
        svcCard.addView(rIg); svcCard.addView(divider())
        svcCard.addView(rTg); svcCard.addView(divider())
        svcCard.addView(rDisc); svcCard.addView(divider())
        svcCard.addView(rBooks); svcCard.addView(divider())
        svcCard.addView(fieldLabel("Свои домены (через запятую)"))
        val inExtra = makeInput(cfg.extraDomains.joinToString(", "), "example.com").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(8) }
        }
        svcCard.addView(inExtra)
        body.addView(svcCard)

        // --- CARD 3: SYSTEM ---
        body.addView(sectionHeader("СИСТЕМА"))
        val sysCard = makeCard()
        val (rDbg, swDbg) = makeSwitchRow("Режим разработки", cfg.debugMode)
        sysCard.addView(rDbg)
        sysCard.addView(divider())
        val updRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(12), 0, dp(12))
            isClickable = true
            attachPressAnimation(this, 0.985f)
            setOnClickListener {
                dismissAnimated { checkUpdatesAsync(manual = true, forceDialog = true) }
            }
        }
        val updTitle = TextView(this).apply {
            text = "Проверить обновления"
            setTextColor(Color.parseColor(textHex))
            textSize = 14f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val updVer = TextView(this).apply {
            text = "v$currentVersion"
            setTextColor(Color.parseColor(mutedHex))
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
        }
        updRow.addView(updTitle)
        updRow.addView(updVer)
        sysCard.addView(updRow)
        body.addView(sysCard)

        // Bottom sticky action bar
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(16), dp(10), dp(16), dp(14))
            setBackgroundColor(Color.parseColor(bgHex))
        }
        val btnCancel = TextView(this).apply {
            text = "Отмена"
            setTextColor(Color.parseColor(textHex))
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            background = roundedBg(cardHex, borderHex, 12)
            layoutParams = LinearLayout.LayoutParams(0, dp(46), 1f).apply { marginEnd = dp(6) }
            attachPressAnimation(this, 0.95f)
            setOnClickListener { dismissAnimated() }
        }
        val btnSave = TextView(this).apply {
            text = "Сохранить"
            setTextColor(Color.parseColor(primaryTextHex))
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            background = roundedBg(primaryBgHex, null, 12, 0)
            layoutParams = LinearLayout.LayoutParams(0, dp(46), 1f).apply { marginStart = dp(6) }
            attachPressAnimation(this, 0.95f)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                val euRaw = inEu.text.toString().trim()
                val mskRaw = inMsk.text.toString().trim()
                val tok = inToken.text.toString().trim()
                if (euRaw.isNotEmpty() && DomainRouter.parseEndpoint(euRaw) == null) {
                    Toast.makeText(this@MainActivity, "Неверный адрес основного сервера.", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                if (mskRaw.isNotEmpty() && DomainRouter.parseEndpoint(mskRaw) == null) {
                    Toast.makeText(this@MainActivity, "Неверный адрес доп. сервера.", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                if (tok.isNotEmpty() && (tok.length < 8 || tok.any { it.isWhitespace() })) {
                    Toast.makeText(this@MainActivity, "Токен должен быть от 8 символов без пробелов.", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                val isPub = (DomainRouter.parseEndpoint(euRaw) == DomainRouter.parseEndpoint(BrasletConfig.PUBLIC_EU_ENDPOINT) &&
                    tok == BrasletConfig.PUBLIC_QUIC_TOKEN)
                val finalUseTls = if (isPub) true else swTls.checked
                val extra = inExtra.text.toString().split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }
                cfg = cfg.copy(
                    euEndpoint = euRaw,
                    mskEndpoint = mskRaw,
                    token = tok,
                    useTls = finalUseTls,
                    enableChatGpt = swGpt.checked,
                    enableClaude = swClaude.checked,
                    enableInstagram = swIg.checked,
                    enableTelegram = swTg.checked,
                    enableDiscordTcp = swDisc.checked,
                    enableBooksForums = swBooks.checked,
                    extraDomains = extra,
                    debugMode = swDbg.checked,
                )
                RuntimeStats.debugMode = cfg.debugMode
                BrasletConfig.save(this@MainActivity, cfg)
                dismissAnimated {
                    refreshUi()
                    if (RuntimeStats.state == RuntimeStats.STATE_ONLINE || RuntimeStats.state == RuntimeStats.STATE_LOCAL) {
                        stopVpnService()
                        handler.postDelayed({ startWithConsentCheck() }, 350L)
                    }
                }
            }
        }
        bottomBar.addView(btnCancel)
        bottomBar.addView(btnSave)
        outer.addView(bottomBar)

        dialog.setContentView(outer)
        dialog.window?.let { w ->
            w.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
            w.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            w.statusBarColor = Color.parseColor(bgHex)
            w.navigationBarColor = Color.parseColor(bgHex)
            val ctrl = WindowInsetsControllerCompat(w, w.decorView)
            ctrl.isAppearanceLightStatusBars = !dark
            ctrl.isAppearanceLightNavigationBars = !dark
        }
        dialog.show()
        outer.post {
            outer.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(230L)
                .setInterpolator(DecelerateInterpolator(1.8f))
                .start()
        }
    }
}
