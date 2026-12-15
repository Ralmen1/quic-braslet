package com.quicbraslet.android.ui

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ArgbEvaluator
import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.util.TypedValue
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.animation.Interpolator
import android.view.animation.PathInterpolator
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.RingPhaseController
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.TrafficSample
import kotlin.math.PI
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.sin

data class UiPalette(
    val dark: Boolean,
    val bg: String,
    val surface: String,
    val surfaceAlt: String,
    val inputBg: String,
    val border: String,
    val divider: String,
    val text: String,
    val muted: String,
    val accent: String,
    val accentName: String,
    val primaryBg: String,
    val primaryText: String,
    val danger: String,
    val warn: String,
    val info: String,
    val ringInner: String,
    val ringTrack: String,
)

fun uiPaletteFor(theme: String, ringColorKey: String): UiPalette {
    val dark = theme != BrasletConfig.THEME_LIGHT
    val spec = BrasletConfig.paletteFor(ringColorKey)
    return if (dark) {
        UiPalette(
            dark = true,
            bg = "#0E1015",
            surface = "#161922",
            surfaceAlt = "#1C202B",
            inputBg = "#10131A",
            border = "#292E3B",
            divider = "#222734",
            text = "#F7F9FC",
            muted = "#B6BCCB",
            accent = spec.darkHex,
            accentName = spec.labelRu,
            primaryBg = "#F7F9FC",
            primaryText = "#111318",
            danger = "#F87171",
            warn = "#FBBF24",
            info = "#60A5FA",
            ringInner = "#191D26",
            ringTrack = "#252A36",
        )
    } else {
        UiPalette(
            dark = false,
            bg = "#F7F9FC",
            surface = "#FFFFFF",
            surfaceAlt = "#EEF2F7",
            inputBg = "#F3F5F9",
            border = "#D9E0EC",
            divider = "#E6ECF5",
            text = "#131925",
            muted = "#5A657A",
            accent = spec.lightHex,
            accentName = spec.labelRu,
            primaryBg = "#131925",
            primaryText = "#FFFFFF",
            danger = "#DC2626",
            warn = "#D97706",
            info = "#2563EB",
            ringInner = "#FFFFFF",
            ringTrack = "#E2E8F0",
        )
    }
}

fun isReducedMotionEnabled(context: Context): Boolean {
    return try {
        val scale = Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        scale <= 0f
    } catch (_: Throwable) {
        false
    }
}

fun Context.dp(v: Int): Int = TypedValue.applyDimension(
    TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics
).toInt()

fun Context.roundedBg(fillHex: String, strokeHex: String?, radiusDp: Int, strokeDp: Int = 1): GradientDrawable {
    return GradientDrawable().apply {
        setColor(Color.parseColor(fillHex))
        if (strokeHex != null && strokeDp > 0) {
            setStroke(dp(strokeDp), Color.parseColor(strokeHex))
        }
        cornerRadius = dp(radiusDp).toFloat()
    }
}

/**
 * Unified Swiss Minimal 2.0 motion tokens and interrupt-safe helpers.
 * Uses dedicated property animators stored per-view so press feedback NEVER cancels
 * concurrent page/sheet alpha or translation transitions.
 */
object SwissMotion {
    const val TAG_PRESS_ANIM = 0x51420001
    const val TAG_TEXT_COLOR_ANIM = 0x51420002
    const val TAG_DETACH_ATTACHED = 0x51420003
    const val TAG_VIS_GEN = 0x51420004

    val EASE_OUT_EXPO: Interpolator = PathInterpolator(0.16f, 1f, 0.30f, 1f)
    val EASE_IN_OUT: Interpolator = PathInterpolator(0.40f, 0f, 0.20f, 1f)
    val EASE_OUT_BACK: Interpolator = PathInterpolator(0.34f, 1.32f, 0.64f, 1f)

    fun animateScale(view: View, target: Float, durationMs: Long, interp: Interpolator) {
        (view.getTag(TAG_PRESS_ANIM) as? ObjectAnimator)?.cancel()
        if (isReducedMotionEnabled(view.context) || !view.isAttachedToWindow) {
            view.scaleX = target
            view.scaleY = target
            view.setTag(TAG_PRESS_ANIM, null)
            return
        }
        val anim = ObjectAnimator.ofPropertyValuesHolder(
            view,
            PropertyValuesHolder.ofFloat(View.SCALE_X, view.scaleX, target),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, view.scaleY, target),
        ).apply {
            duration = durationMs
            interpolator = interp
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    if (view.getTag(TAG_PRESS_ANIM) === animation) {
                        view.setTag(TAG_PRESS_ANIM, null)
                    }
                }
            })
        }
        view.setTag(TAG_PRESS_ANIM, anim)
        anim.start()
    }

    fun animateTextColor(tv: TextView, targetColor: Int, durationMs: Long = 200L) {
        val current = tv.currentTextColor
        if (current == targetColor) return
        (tv.getTag(TAG_TEXT_COLOR_ANIM) as? ValueAnimator)?.cancel()
        if (isReducedMotionEnabled(tv.context) || !tv.isAttachedToWindow) {
            tv.setTextColor(targetColor)
            tv.setTag(TAG_TEXT_COLOR_ANIM, null)
            return
        }
        val eval = ArgbEvaluator()
        val anim = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = durationMs
            interpolator = EASE_OUT_EXPO
            addUpdateListener { a ->
                val t = a.animatedValue as Float
                tv.setTextColor(eval.evaluate(t, current, targetColor) as Int)
            }
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    if (tv.getTag(TAG_TEXT_COLOR_ANIM) === animation) {
                        tv.setTag(TAG_TEXT_COLOR_ANIM, null)
                    }
                }
            })
        }
        tv.setTag(TAG_TEXT_COLOR_ANIM, anim)
        anim.start()
    }

    fun animateDialogEntrance(dialog: AlertDialog) {
        val decor = dialog.window?.decorView ?: return
        if (isReducedMotionEnabled(dialog.context)) return
        decor.alpha = 0f
        decor.scaleX = 0.94f
        decor.scaleY = 0.94f
        decor.translationY = dialog.context.dp(10).toFloat()
        decor.animate().cancel()
        decor.animate()
            .alpha(1f)
            .scaleX(1f)
            .scaleY(1f)
            .translationY(0f)
            .setDuration(220L)
            .setInterpolator(EASE_OUT_EXPO)
            .start()
        for (which in intArrayOf(AlertDialog.BUTTON_POSITIVE, AlertDialog.BUTTON_NEGATIVE, AlertDialog.BUTTON_NEUTRAL)) {
            dialog.getButton(which)?.let { btn ->
                attachPressAnimation(btn, 0.94f)
            }
        }
    }

    fun showAnimated(builder: AlertDialog.Builder): AlertDialog {
        val dlg = builder.create()
        dlg.setOnShowListener { animateDialogEntrance(dlg) }
        dlg.show()
        return dlg
    }
}

fun attachPressAnimation(view: View, downScale: Float = 0.95f) {
    val slop = ViewConfiguration.get(view.context).scaledTouchSlop.toFloat()
    var pressed = false
    if (view.getTag(SwissMotion.TAG_DETACH_ATTACHED) != true) {
        view.setTag(SwissMotion.TAG_DETACH_ATTACHED, true)
        view.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) {}
            override fun onViewDetachedFromWindow(v: View) {
                (v.getTag(SwissMotion.TAG_PRESS_ANIM) as? ObjectAnimator)?.cancel()
                v.setTag(SwissMotion.TAG_PRESS_ANIM, null)
                v.scaleX = 1f
                v.scaleY = 1f
                v.foreground = null
                pressed = false
            }
        })
        // Visible D-pad / TV remote focus highlight (never shown in normal touch mode on phones)
        view.setOnFocusChangeListener { v, hasFocus ->
            if (hasFocus && !v.isInTouchMode) {
                if (v !is SwissRingButtonView) {
                    v.foreground = GradientDrawable().apply {
                        setColor(Color.TRANSPARENT)
                        setStroke(v.context.dp(2), Color.parseColor("#00DF9A"))
                        cornerRadius = v.context.dp(12).toFloat()
                    }
                }
                if (!pressed) {
                    SwissMotion.animateScale(v, 1.035f, 170L, SwissMotion.EASE_OUT_EXPO)
                }
            } else {
                if (v.foreground != null) v.foreground = null
                if (!pressed) {
                    SwissMotion.animateScale(v, 1f, 180L, SwissMotion.EASE_OUT_EXPO)
                }
            }
            if (v is SwissRingButtonView) v.invalidate()
        }
    }
    view.setOnTouchListener { v, ev ->
        if (!v.isEnabled) {
            if (pressed) {
                pressed = false
                SwissMotion.animateScale(v, 1f, 160L, SwissMotion.EASE_OUT_EXPO)
            }
            return@setOnTouchListener false
        }
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                pressed = true
                SwissMotion.animateScale(v, downScale, 90L, SwissMotion.EASE_OUT_EXPO)
            }
            MotionEvent.ACTION_MOVE -> {
                if (pressed) {
                    val inside = ev.x >= -slop && ev.x <= v.width + slop && ev.y >= -slop && ev.y <= v.height + slop
                    if (!inside) {
                        pressed = false
                        SwissMotion.animateScale(v, 1f, 200L, SwissMotion.EASE_OUT_EXPO)
                    }
                }
            }
            MotionEvent.ACTION_UP -> {
                if (pressed) {
                    pressed = false
                    SwissMotion.animateScale(v, 1f, 230L, SwissMotion.EASE_OUT_BACK)
                }
            }
            MotionEvent.ACTION_CANCEL -> {
                if (pressed || v.scaleX != 1f || v.scaleY != 1f) {
                    pressed = false
                    SwissMotion.animateScale(v, 1f, 180L, SwissMotion.EASE_OUT_EXPO)
                }
            }
        }
        false
    }
}

/**
 * Continuous monotonic-phase power ring (~174dp main / ~74dp preview) with smooth 280ms color transitions
 * and zero phase jumps on state, mode, theme, or speed changes.
 */
class SwissRingButtonView(
    context: Context,
    private val phaseCtrl: RingPhaseController,
    private val interactive: Boolean = true,
) : View(context) {

    private var state: String = RuntimeStats.STATE_OFF
    private var pal: UiPalette = uiPaletteFor(BrasletConfig.THEME_DARK, "emerald")
    private var ringWidthDp: Int = 3
    private var ringGlow: Boolean = true
    private var initialized: Boolean = false

    private var curRingCol: Int = Color.parseColor("#252A36")
    private var curGlyphCol: Int = Color.parseColor("#B6BCCB")
    private var curGlowAlpha: Float = 0f

    private var colorAnim: ValueAnimator? = null
    private val argbEval = ArgbEvaluator()
    private val density = resources.displayMetrics.density

    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val glyphPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val dotStrokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val dotFillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.FILL
        color = Color.WHITE
    }
    private val focusDashEffect = DashPathEffect(floatArrayOf(6f * density, 4f * density), 0f)
    private val arcRect = RectF()

    init {
        isClickable = interactive
        isFocusable = interactive
    }

    private fun targets(): Triple<Int, Int, Float> = when (state) {
        RuntimeStats.STATE_LOCAL, RuntimeStats.STATE_ONLINE ->
            Triple(Color.parseColor(pal.accent), Color.parseColor(pal.accent), if (pal.dark) 82f else 62f)
        RuntimeStats.STATE_CONNECTING, RuntimeStats.STATE_RECONNECTING ->
            Triple(Color.parseColor(pal.warn), Color.parseColor(pal.warn), 62f)
        RuntimeStats.STATE_ERROR ->
            Triple(Color.parseColor(pal.danger), Color.parseColor(pal.danger), 58f)
        else ->
            Triple(Color.parseColor(pal.ringTrack), Color.parseColor(pal.muted), 0f)
    }

    fun applyAppearance(
        newState: String,
        newPal: UiPalette,
        widthDp: Int,
        glow: Boolean,
        animateColor: Boolean = true,
    ) {
        val changed = !initialized || state != newState || pal != newPal || ringWidthDp != widthDp || ringGlow != glow
        state = newState
        pal = newPal
        ringWidthDp = widthDp.coerceIn(1, 6)
        ringGlow = glow
        val wasInit = initialized
        initialized = true
        if (!changed) return

        val (dstRing, dstGlyph, dstGlow) = targets()
        if (animateColor && wasInit && isAttachedToWindow && !isReducedMotionEnabled(context)) {
            val srcR = curRingCol
            val srcG = curGlyphCol
            val srcA = curGlowAlpha
            colorAnim?.cancel()
            colorAnim = ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 320L
                interpolator = SwissMotion.EASE_OUT_EXPO
                addUpdateListener { a ->
                    val t = a.animatedValue as Float
                    curRingCol = argbEval.evaluate(t, srcR, dstRing) as Int
                    curGlyphCol = argbEval.evaluate(t, srcG, dstGlyph) as Int
                    curGlowAlpha = srcA + (dstGlow - srcA) * t
                    invalidate()
                }
                start()
            }
        } else {
            colorAnim?.cancel()
            curRingCol = dstRing
            curGlyphCol = dstGlyph
            curGlowAlpha = dstGlow
            invalidate()
        }
    }

    override fun onDetachedFromWindow() {
        colorAnim?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val minDim = minOf(width, height).toFloat()
        if (minDim <= 0f) return
        val cx = width / 2f
        val cy = height / 2f
        val outerR = minDim * (if (interactive) 0.422f else 0.415f)
        val innerR = outerR * 0.855f

        if (ringGlow && curGlowAlpha > 1f) {
            val isConnecting = state == RuntimeStats.STATE_CONNECTING || state == RuntimeStats.STATE_RECONNECTING
            val breath = if (isConnecting) (0.76f + 0.24f * sin(Math.toRadians(phaseCtrl.angle * 3.0)).toFloat()) else 1f
            val glowR = outerR + (if (interactive) 16f else 8f) * density
            val cMid = Color.argb(
                (curGlowAlpha * 0.55f * breath).toInt().coerceIn(0, 255),
                Color.red(curRingCol), Color.green(curRingCol), Color.blue(curRingCol)
            )
            glowPaint.shader = RadialGradient(
                cx, cy, glowR,
                intArrayOf(cMid, Color.TRANSPARENT),
                floatArrayOf(0.70f, 1.0f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(cx, cy, glowR, glowPaint)
        }

        fillPaint.color = Color.parseColor(if (pal.dark) pal.bg else pal.surfaceAlt)
        canvas.drawCircle(cx, cy, outerR, fillPaint)

        fillPaint.color = Color.parseColor(pal.ringInner)
        canvas.drawCircle(cx, cy, innerR, fillPaint)

        val strokePx = (if (interactive) ringWidthDp.toFloat() else max(1.5f, ringWidthDp * 0.72f)) * density
        ringPaint.strokeWidth = strokePx
        ringPaint.color = curRingCol
        canvas.drawCircle(cx, cy, outerR, ringPaint)

        // Crisp focus halo for TV remote / D-pad / keyboard navigation
        if (interactive && isFocused && !isInTouchMode) {
            ringPaint.strokeWidth = 2.2f * density
            ringPaint.color = Color.parseColor(pal.accent)
            ringPaint.pathEffect = focusDashEffect
            canvas.drawCircle(cx, cy, outerR + 7f * density, ringPaint)
            ringPaint.pathEffect = null
        }

        val showDot = (state != RuntimeStats.STATE_OFF || !interactive)
        if (showDot) {
            val rad = Math.toRadians(phaseCtrl.angle - 90.0)
            val dx = cx + (cos(rad) * outerR).toFloat()
            val dy = cy + (sin(rad) * outerR).toFloat()
            val dotR = ((if (interactive) 4.6f else 3.1f) + max(0f, (ringWidthDp - 3) * 0.35f)) * density
            if (ringGlow) {
                val c1 = Color.argb(185, Color.red(curRingCol), Color.green(curRingCol), Color.blue(curRingCol))
                glowPaint.shader = RadialGradient(
                    dx, dy, dotR * 3f,
                    intArrayOf(c1, Color.TRANSPARENT),
                    floatArrayOf(0f, 1f),
                    Shader.TileMode.CLAMP,
                )
                canvas.drawCircle(dx, dy, dotR * 3f, glowPaint)
            }
            canvas.drawCircle(dx, dy, dotR, dotFillPaint)
            dotStrokePaint.strokeWidth = 2f * density
            dotStrokePaint.color = curRingCol
            canvas.drawCircle(dx, dy, dotR, dotStrokePaint)
        }

        val glyphR = outerR * (58f / 174f) * 0.72f
        glyphPaint.strokeWidth = (if (interactive) 3.2f else 2.2f) * density
        glyphPaint.color = curGlyphCol
        arcRect.set(cx - glyphR, cy - glyphR + 1.5f * density, cx + glyphR, cy + glyphR + 1.5f * density)
        canvas.drawArc(arcRect, -50f, 280f, false, glyphPaint)
        canvas.drawLine(cx, cy - glyphR - (if (interactive) 4.2f else 2.6f) * density, cx, cy - 1.5f * density, glyphPaint)
    }
}

class SwissIconView(context: Context, var iconKind: String) : View(context) {
    private var iconColor: Int = Color.parseColor("#B6BCCB")
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val path = Path()
    private val rect = RectF()
    private val density = resources.displayMetrics.density

    fun setIconStyle(bg: GradientDrawable?, colorHex: String, newKind: String? = null) {
        if (bg != null) background = bg
        iconColor = Color.parseColor(colorHex)
        if (newKind != null) iconKind = newKind
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val s = minOf(w, h) * (if (background != null) 0.47f else 0.78f)
        val ox = (w - s) / 2f
        val oy = (h - s) / 2f
        val cx = w / 2f
        val cy = h / 2f
        paint.color = iconColor
        paint.strokeWidth = 1.8f * density
        fillPaint.color = iconColor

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
                canvas.drawCircle(cx, cy, s * 0.19f, paint)
                for (deg in 0 until 360 step 45) {
                    val rad = Math.toRadians(deg.toDouble())
                    canvas.drawLine(
                        cx + (cos(rad) * s * 0.31f).toFloat(), cy + (sin(rad) * s * 0.31f).toFloat(),
                        cx + (cos(rad) * s * 0.46f).toFloat(), cy + (sin(rad) * s * 0.46f).toFloat(), paint
                    )
                }
            }
            "terminal" -> {
                canvas.drawLine(ox + s * 0.10f, oy + s * 0.24f, ox + s * 0.42f, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.42f, oy + s * 0.50f, ox + s * 0.10f, oy + s * 0.76f, paint)
                canvas.drawLine(ox + s * 0.50f, oy + s * 0.76f, ox + s * 0.90f, oy + s * 0.76f, paint)
            }
            "sliders" -> {
                val xs = floatArrayOf(ox + s * 0.20f, ox + s * 0.50f, ox + s * 0.80f)
                val ks = floatArrayOf(oy + s * 0.62f, oy + s * 0.34f, oy + s * 0.68f)
                for (i in 0..2) {
                    val x = xs[i]; val ky = ks[i]
                    canvas.drawLine(x, oy + s * 0.08f, x, ky - s * 0.11f, paint)
                    canvas.drawLine(x, ky + s * 0.11f, x, oy + s * 0.92f, paint)
                    canvas.drawLine(x - s * 0.11f, ky, x + s * 0.11f, ky, paint)
                }
            }
            "close" -> {
                canvas.drawLine(ox + s * 0.18f, oy + s * 0.18f, ox + s * 0.82f, oy + s * 0.82f, paint)
                canvas.drawLine(ox + s * 0.82f, oy + s * 0.18f, ox + s * 0.18f, oy + s * 0.82f, paint)
            }
            "back" -> {
                canvas.drawLine(ox + s * 0.62f, oy + s * 0.20f, ox + s * 0.32f, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.32f, oy + s * 0.50f, ox + s * 0.62f, oy + s * 0.80f, paint)
            }
            "chevron_right" -> {
                canvas.drawLine(ox + s * 0.36f, oy + s * 0.20f, ox + s * 0.66f, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.66f, oy + s * 0.50f, ox + s * 0.36f, oy + s * 0.80f, paint)
            }
            "chevron_down" -> {
                canvas.drawLine(ox + s * 0.20f, oy + s * 0.35f, ox + s * 0.50f, oy + s * 0.65f, paint)
                canvas.drawLine(ox + s * 0.50f, oy + s * 0.65f, ox + s * 0.80f, oy + s * 0.35f, paint)
            }
            "chevron_up" -> {
                canvas.drawLine(ox + s * 0.20f, oy + s * 0.65f, ox + s * 0.50f, oy + s * 0.35f, paint)
                canvas.drawLine(ox + s * 0.50f, oy + s * 0.35f, ox + s * 0.80f, oy + s * 0.65f, paint)
            }
            "plus" -> {
                canvas.drawLine(cx, oy + s * 0.16f, cx, oy + s * 0.84f, paint)
                canvas.drawLine(ox + s * 0.16f, cy, ox + s * 0.84f, cy, paint)
            }
            "edit" -> {
                canvas.drawLine(ox + s * 0.20f, oy + s * 0.80f, ox + s * 0.74f, oy + s * 0.26f, paint)
                canvas.drawLine(ox + s * 0.62f, oy + s * 0.16f, ox + s * 0.84f, oy + s * 0.38f, paint)
            }
            "trash" -> {
                canvas.drawLine(ox + s * 0.16f, oy + s * 0.26f, ox + s * 0.84f, oy + s * 0.26f, paint)
                canvas.drawLine(ox + s * 0.36f, oy + s * 0.14f, ox + s * 0.64f, oy + s * 0.14f, paint)
                rect.set(ox + s * 0.24f, oy + s * 0.26f, ox + s * 0.76f, oy + s * 0.86f)
                canvas.drawRoundRect(rect, 2.5f * density, 2.5f * density, paint)
            }
            "eye", "eye_off" -> {
                path.reset()
                path.moveTo(ox + s * 0.08f, cy)
                path.quadTo(cx, oy + s * 0.16f, ox + s * 0.92f, cy)
                path.quadTo(cx, oy + s * 0.84f, ox + s * 0.08f, cy)
                canvas.drawPath(path, paint)
                canvas.drawCircle(cx, cy, s * 0.14f, paint)
                if (iconKind == "eye_off") {
                    canvas.drawLine(ox + s * 0.16f, oy + s * 0.84f, ox + s * 0.84f, oy + s * 0.16f, paint)
                }
            }
            "server" -> {
                rect.set(ox + s * 0.10f, oy + s * 0.14f, ox + s * 0.90f, oy + s * 0.44f)
                canvas.drawRoundRect(rect, 2.5f * density, 2.5f * density, paint)
                rect.set(ox + s * 0.10f, oy + s * 0.56f, ox + s * 0.90f, oy + s * 0.86f)
                canvas.drawRoundRect(rect, 2.5f * density, 2.5f * density, paint)
                canvas.drawCircle(ox + s * 0.25f, oy + s * 0.29f, 1.4f * density, fillPaint)
                canvas.drawCircle(ox + s * 0.25f, oy + s * 0.71f, 1.4f * density, fillPaint)
            }
            "services" -> {
                rect.set(ox + s * 0.36f, oy + s * 0.10f, ox + s * 0.64f, oy + s * 0.34f)
                canvas.drawRoundRect(rect, 2f * density, 2f * density, paint)
                rect.set(ox + s * 0.10f, oy + s * 0.64f, ox + s * 0.36f, oy + s * 0.88f)
                canvas.drawRoundRect(rect, 2f * density, 2f * density, paint)
                rect.set(ox + s * 0.64f, oy + s * 0.64f, ox + s * 0.90f, oy + s * 0.88f)
                canvas.drawRoundRect(rect, 2f * density, 2f * density, paint)
                canvas.drawLine(cx, oy + s * 0.34f, cx, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.23f, oy + s * 0.50f, ox + s * 0.77f, oy + s * 0.50f, paint)
                canvas.drawLine(ox + s * 0.23f, oy + s * 0.50f, ox + s * 0.23f, oy + s * 0.64f, paint)
                canvas.drawLine(ox + s * 0.77f, oy + s * 0.50f, ox + s * 0.77f, oy + s * 0.64f, paint)
            }
            "ring" -> {
                canvas.drawCircle(cx, cy, s * 0.38f, paint)
                canvas.drawCircle(cx, cy, s * 0.08f, fillPaint)
            }
            "display" -> {
                rect.set(ox + s * 0.12f, oy + s * 0.16f, ox + s * 0.88f, oy + s * 0.84f)
                canvas.drawRoundRect(rect, 3f * density, 3f * density, paint)
                canvas.drawLine(ox + s * 0.12f, oy + s * 0.40f, ox + s * 0.88f, oy + s * 0.40f, paint)
                canvas.drawLine(ox + s * 0.42f, oy + s * 0.40f, ox + s * 0.42f, oy + s * 0.84f, paint)
            }
            "bell" -> {
                path.reset()
                path.moveTo(ox + s * 0.20f, oy + s * 0.68f)
                path.lineTo(ox + s * 0.26f, oy + s * 0.38f)
                path.quadTo(cx, oy + s * 0.10f, ox + s * 0.74f, oy + s * 0.38f)
                path.lineTo(ox + s * 0.80f, oy + s * 0.68f)
                path.close()
                canvas.drawPath(path, paint)
                canvas.drawLine(ox + s * 0.14f, oy + s * 0.68f, ox + s * 0.86f, oy + s * 0.68f, paint)
                canvas.drawLine(ox + s * 0.44f, oy + s * 0.82f, ox + s * 0.56f, oy + s * 0.82f, paint)
            }
            "info" -> {
                canvas.drawCircle(cx, cy, s * 0.40f, paint)
                canvas.drawLine(cx, oy + s * 0.46f, cx, oy + s * 0.70f, paint)
                canvas.drawCircle(cx, oy + s * 0.31f, 1.3f * density, fillPaint)
            }
            "bars" -> {
                val hs = floatArrayOf(0.28f, 0.46f, 0.64f, 0.82f)
                for (i in 0..3) {
                    val x = ox + s * (0.18f + i * 0.21f)
                    canvas.drawLine(x, oy + s * 0.86f, x, oy + s * (0.86f - hs[i]), paint)
                }
            }
        }
    }
}

class SwissSwitchView(
    context: Context,
    initial: Boolean,
    private var pal: UiPalette,
) : View(context) {
    private var _checked: Boolean = initial
    var onToggleChanged: ((Boolean) -> Unit)? = null

    var checked: Boolean
        get() = _checked
        set(value) = setCheckedAnimated(value, animate = isAttachedToWindow)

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

    fun updatePalette(newPal: UiPalette) {
        pal = newPal
        invalidate()
    }

    fun setCheckedAnimated(value: Boolean, animate: Boolean) {
        val target = if (value) 1f else 0f
        if (_checked == value && thumbProgress == target) return
        _checked = value
        slideAnim?.cancel()
        if (animate && isAttachedToWindow && !isReducedMotionEnabled(context)) {
            slideAnim = ValueAnimator.ofFloat(thumbProgress, target).apply {
                duration = 210L
                interpolator = SwissMotion.EASE_OUT_EXPO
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
        if (!isEnabled) return _checked
        performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
        setCheckedAnimated(!_checked, animate = true)
        onToggleChanged?.invoke(_checked)
        return _checked
    }

    override fun onDetachedFromWindow() {
        slideAnim?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val r = h / 2f
        trackRect.set(0f, 0f, w, h)
        val offCol = Color.parseColor(if (pal.dark) "#363D4E" else "#CBD5E1")
        val onCol = Color.parseColor(pal.accent)
        trackPaint.color = argbEval.evaluate(thumbProgress, offCol, onCol) as Int
        canvas.drawRoundRect(trackRect, r, r, trackPaint)

        val pad = 3f * density
        val kr = r - pad
        val stretch = (sin(thumbProgress * PI).toFloat() * 1.8f * density)
        val kcx = (pad + kr) + (w - 2f * (pad + kr)) * thumbProgress
        knobRect.set(kcx - kr - stretch * 0.5f, pad, kcx + kr + stretch * 0.5f, h - pad)
        canvas.drawRoundRect(knobRect, kr, kr, knobPaint)
    }
}

/**
 * Interactive 30-second dual-series traffic chart (speed MB/s + 30s cumulative volume MB)
 * with touch-scrubbing inspection that returns to "Сейчас" on release.
 */
class TrafficChartView(context: Context) : View(context) {
    private var pal: UiPalette = uiPaletteFor(BrasletConfig.THEME_DARK, "emerald")
    private var samples: List<TrafficSample> = emptyList()
    private var inspectIdx: Int? = null
    var onInspectChanged: ((TrafficSample?) -> Unit)? = null

    private val density = resources.displayMetrics.density
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val spdPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val volPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val txtPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 10f * density }
    private val spdPath = Path()
    private val volPath = Path()

    fun setStyle(newPal: UiPalette) {
        pal = newPal
        volPaint.pathEffect = DashPathEffect(floatArrayOf(5f * density, 4f * density), 0f)
        invalidate()
    }

    fun setSamples(newSamples: List<TrafficSample>) {
        samples = newSamples
        if (inspectIdx != null && inspectIdx!! >= samples.size) inspectIdx = null
        invalidate()
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN, MotionEvent.ACTION_MOVE -> {
                parent?.requestDisallowInterceptTouchEvent(true)
                if (samples.isNotEmpty()) {
                    val left = 32f * density
                    val right = width - 36f * density
                    if (right > left) {
                        val frac = ((event.x - left) / (right - left)).coerceIn(0f, 1f)
                        val idx = (frac * (samples.size - 1)).toInt().coerceIn(0, samples.size - 1)
                        if (inspectIdx != idx) {
                            inspectIdx = idx
                            onInspectChanged?.invoke(samples[idx])
                            invalidate()
                        }
                    }
                }
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                parent?.requestDisallowInterceptTouchEvent(false)
                inspectIdx = null
                onInspectChanged?.invoke(null)
                invalidate()
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val left = 32f * density
        val top = 12f * density
        val right = w - 36f * density
        val bottom = h - 22f * density
        val pw = max(10f, right - left)
        val ph = max(10f, bottom - top)

        gridPaint.color = Color.parseColor(pal.divider)
        gridPaint.strokeWidth = 1f * density
        canvas.drawLine(left, top, right, top, gridPaint)
        canvas.drawLine(left, top + ph * 0.5f, right, top + ph * 0.5f, gridPaint)
        canvas.drawLine(left, bottom, right, bottom, gridPaint)

        val validSpds = samples.mapNotNull { it.totalMbps }
        val validVols = samples.mapNotNull { it.windowBytes?.let { b -> b / 1_048_576.0 } }
        val maxSpdScale = max(1.0, ceil((validSpds.maxOrNull() ?: 0.0) * 1.25))
        val maxVolScale = max(1.0, ceil((validVols.maxOrNull() ?: 0.0) * 1.25))

        txtPaint.textAlign = Paint.Align.RIGHT
        txtPaint.color = Color.parseColor(pal.accent)
        canvas.drawText("${maxSpdScale.toInt()}", left - 4f * density, top + 4f * density, txtPaint)
        canvas.drawText("0", left - 4f * density, bottom + 3f * density, txtPaint)

        txtPaint.textAlign = Paint.Align.LEFT
        txtPaint.color = Color.parseColor(pal.info)
        canvas.drawText("${maxVolScale.toInt()}", right + 4f * density, top + 4f * density, txtPaint)
        canvas.drawText("0", right + 4f * density, bottom + 3f * density, txtPaint)

        txtPaint.color = Color.parseColor(pal.muted)
        txtPaint.textAlign = Paint.Align.LEFT
        canvas.drawText("-30 с", left, bottom + 15f * density, txtPaint)
        txtPaint.textAlign = Paint.Align.RIGHT
        canvas.drawText("Сейчас", right, bottom + 15f * density, txtPaint)

        if (validSpds.isEmpty()) {
            txtPaint.textAlign = Paint.Align.CENTER
            canvas.drawText("Нет данных за 30 с", left + pw * 0.5f, top + ph * 0.55f, txtPaint)
            return
        }

        val n = samples.size
        spdPath.reset()
        volPath.reset()
        var startedSpd = false
        var startedVol = false
        val idx = inspectIdx ?: (n - 1)
        var selX = left
        var selSpdY: Float? = null
        var selVolY: Float? = null

        for (i in 0 until n) {
            val s = samples[i]
            val x = left + pw * (i.toFloat() / max(1, n - 1).toFloat())
            val sp = s.totalMbps
            if (sp != null) {
                val ys = bottom - ph * minOf(1.0, sp / maxSpdScale).toFloat()
                if (!startedSpd) { spdPath.moveTo(x, ys); startedSpd = true } else spdPath.lineTo(x, ys)
                if (i == idx) { selX = x; selSpdY = ys }
            }
            val wb = s.windowBytes
            if (wb != null) {
                val yv = bottom - ph * minOf(1.0, (wb / 1_048_576.0) / maxVolScale).toFloat()
                if (!startedVol) { volPath.moveTo(x, yv); startedVol = true } else volPath.lineTo(x, yv)
                if (i == idx) { selX = x; selVolY = yv }
            }
        }

        volPaint.color = Color.parseColor(pal.info)
        volPaint.strokeWidth = 1.8f * density
        canvas.drawPath(volPath, volPaint)

        spdPaint.color = Color.parseColor(pal.accent)
        spdPaint.strokeWidth = 2.2f * density
        canvas.drawPath(spdPath, spdPaint)

        gridPaint.color = Color.parseColor(pal.muted)
        canvas.drawLine(selX, top, selX, bottom, gridPaint)
        selVolY?.let {
            dotPaint.color = Color.parseColor(pal.info)
            canvas.drawCircle(selX, it, 3.8f * density, dotPaint)
        }
        selSpdY?.let {
            dotPaint.color = Color.parseColor(pal.accent)
            canvas.drawCircle(selX, it, 4.3f * density, dotPaint)
        }
    }
}
