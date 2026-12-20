package com.quicbraslet.android.ui

import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ValueAnimator
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DiagnosticsRunner
import com.quicbraslet.android.core.DiagnosticsReport
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.EvoStrategyFinder
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.LogCategory
import com.quicbraslet.android.core.QrCodeEncoder
import com.quicbraslet.android.core.RingPhaseController
import com.quicbraslet.android.core.RuntimeStats
import com.quicbraslet.android.core.ServerProfile
import com.quicbraslet.android.core.TrafficSample
import com.quicbraslet.android.core.UiFormatters
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

interface SheetPage {
    val title: String
    val showBack: Boolean
    val view: View
    fun hasUnsavedChanges(): Boolean = false
    fun onLeaving() {}
    fun refreshLive() {}
}

class SheetHostController(
    private val context: Context,
    private val onClosed: () -> Unit,
    private val onOpenStateChanged: ((Boolean) -> Unit)? = null,
) {
    private enum class NavDir { OPEN, FORWARD, BACK, REPLACE }

    val overlayRoot: FrameLayout
    private val backdrop: View
    private val card: LinearLayout
    private val btnBack: SwissIconView
    private val lblTitle: TextView
    private val btnClose: SwissIconView
    private val pageStage: FrameLayout
    private var activeScroll: ScrollView? = null
    private val outgoingViews = ArrayList<View>()
    private val stack = ArrayList<SheetPage>()
    private var pal: UiPalette = uiPaletteFor(BrasletConfig.THEME_DARK, "emerald")
    private var maxScrollPx: Int = (context.resources.displayMetrics.heightPixels * 0.72f).toInt().coerceAtLeast(context.dp(220))
    private var sheetAnimGen: Int = 0
    private var pageAnimGen: Int = 0
    private var backAnimGen: Int = 0
    private var isClosing: Boolean = false
    private var heightAnim: ValueAnimator? = null
    private var lastNavDir: NavDir = NavDir.OPEN
    private var lastNavTimeMs: Long = 0L

    init {
        overlayRoot = FrameLayout(context).apply {
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }
        backdrop = View(context).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            setOnClickListener { requestClose() }
        }
        overlayRoot.addView(backdrop)

        val isWideScreen = context.resources.configuration.smallestScreenWidthDp >= 600 ||
            context.resources.configuration.screenWidthDp >= 640
        val cardWidthPx = if (isWideScreen) context.dp(540) else FrameLayout.LayoutParams.MATCH_PARENT
        card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(16), context.dp(14), context.dp(16), context.dp(16))
            isClickable = true
            clipChildren = true
            clipToPadding = true
            layoutParams = FrameLayout.LayoutParams(
                cardWidthPx,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL
            )
        }

        val hdr = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = context.dp(10) }
        }
        btnBack = SwissIconView(context, "back").apply {
            layoutParams = LinearLayout.LayoutParams(context.dp(34), context.dp(34)).apply { marginEnd = context.dp(10) }
            contentDescription = "Назад"
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.88f)
            setOnClickListener { requestBack() }
        }
        lblTitle = TextView(context).apply {
            textSize = 16.5f
            setTypeface(null, Typeface.BOLD)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        btnClose = SwissIconView(context, "close").apply {
            layoutParams = LinearLayout.LayoutParams(context.dp(34), context.dp(34))
            contentDescription = "Закрыть"
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.88f)
            setOnClickListener { requestClose() }
        }
        hdr.addView(btnBack)
        hdr.addView(lblTitle)
        hdr.addView(btnClose)
        card.addView(hdr)

        pageStage = FrameLayout(context).apply {
            clipChildren = true
            clipToPadding = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        card.addView(pageStage)
        overlayRoot.addView(card)
        applyPalette(pal)
    }

    fun isOpen(): Boolean = overlayRoot.visibility == View.VISIBLE && !isClosing && stack.isNotEmpty()

    fun currentPage(): SheetPage? = stack.lastOrNull()

    fun applyBottomInset(bottomPx: Int, maxHeightPx: Int) {
        card.setPadding(context.dp(16), context.dp(14), context.dp(16), context.dp(16) + bottomPx)
        maxScrollPx = (maxHeightPx * 0.72f).toInt().coerceAtLeast(context.dp(220))
        if (isOpen() && heightAnim?.isRunning != true) {
            settleStageHeight(animate = false)
        }
    }

    fun applyPalette(newPal: UiPalette) {
        pal = newPal
        backdrop.setBackgroundColor(if (pal.dark) Color.argb(170, 6, 8, 12) else Color.argb(110, 15, 23, 42))
        val topRadius = context.dp(18).toFloat()
        card.background = GradientDrawable().apply {
            setColor(Color.parseColor(pal.surface))
            setStroke(context.dp(1), Color.parseColor(pal.border))
            cornerRadii = floatArrayOf(topRadius, topRadius, topRadius, topRadius, 0f, 0f, 0f, 0f)
        }
        lblTitle.setTextColor(Color.parseColor(pal.text))
        btnBack.setIconStyle(context.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, "back")
        btnClose.setIconStyle(context.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, "close")
    }

    fun openRoot(page: SheetPage) {
        val wasVisible = overlayRoot.visibility == View.VISIBLE
        val wasClosing = isClosing
        sheetAnimGen++
        isClosing = false
        backdrop.animate().cancel()
        card.animate().cancel()
        clearStackViewsOnly()
        stack.add(page)
        onOpenStateChanged?.invoke(true)
        mountTop(if (wasVisible && !wasClosing) NavDir.REPLACE else NavDir.OPEN)

        if (isReducedMotionEnabled(context)) {
            overlayRoot.visibility = View.VISIBLE
            backdrop.alpha = 1f
            card.alpha = 1f
            card.translationY = 0f
            return
        }

        if (!wasVisible) {
            backdrop.alpha = 0f
            card.alpha = 0f
            card.translationY = context.dp(92).toFloat()
            overlayRoot.visibility = View.VISIBLE
        }
        val myGen = sheetAnimGen
        card.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        backdrop.animate()
            .alpha(1f)
            .setDuration(240L)
            .setInterpolator(SwissMotion.EASE_OUT_EXPO)
            .start()
        card.animate()
            .translationY(0f)
            .alpha(1f)
            .setDuration(280L)
            .setInterpolator(SwissMotion.EASE_OUT_EXPO)
            .withEndAction {
                if (sheetAnimGen == myGen) {
                    card.setLayerType(View.LAYER_TYPE_NONE, null)
                }
            }
            .start()
    }

    fun pushPage(page: SheetPage) {
        currentPage()?.onLeaving()
        stack.add(page)
        mountTop(NavDir.FORWARD)
    }

    fun replaceTop(page: SheetPage) {
        if (stack.isNotEmpty()) {
            stack.removeAt(stack.size - 1).onLeaving()
        }
        stack.add(page)
        val now = SystemClock.uptimeMillis()
        val dir = if (lastNavDir == NavDir.BACK && now - lastNavTimeMs < 90L) NavDir.BACK else NavDir.REPLACE
        mountTop(dir)
    }

    private fun cleanupOutgoing() {
        for (v in outgoingViews) {
            v.animate().cancel()
            v.setLayerType(View.LAYER_TYPE_NONE, null)
            pageStage.removeView(v)
        }
        outgoingViews.clear()
    }

    private fun updateBackButton(show: Boolean, animate: Boolean) {
        backAnimGen++
        val myGen = backAnimGen
        btnBack.animate().cancel()
        if (!animate || isReducedMotionEnabled(context)) {
            btnBack.alpha = 1f
            btnBack.scaleX = 1f
            btnBack.scaleY = 1f
            btnBack.translationX = 0f
            btnBack.visibility = if (show) View.VISIBLE else View.GONE
            return
        }
        if (show) {
            if (btnBack.visibility != View.VISIBLE) {
                btnBack.alpha = 0f
                btnBack.scaleX = 0.82f
                btnBack.scaleY = 0.82f
                btnBack.translationX = -context.dp(8).toFloat()
                btnBack.visibility = View.VISIBLE
            }
            btnBack.animate()
                .alpha(1f).scaleX(1f).scaleY(1f).translationX(0f)
                .setDuration(200L)
                .setInterpolator(SwissMotion.EASE_OUT_EXPO)
                .start()
        } else if (btnBack.visibility == View.VISIBLE) {
            btnBack.animate()
                .alpha(0f).scaleX(0.82f).scaleY(0.82f).translationX(-context.dp(6).toFloat())
                .setDuration(140L)
                .setInterpolator(SwissMotion.EASE_IN_OUT)
                .withEndAction {
                    if (backAnimGen == myGen) {
                        btnBack.visibility = View.GONE
                        btnBack.alpha = 1f
                        btnBack.scaleX = 1f
                        btnBack.scaleY = 1f
                        btnBack.translationX = 0f
                    }
                }
                .start()
        }
    }

    private fun updateTitleText(newTitle: String, dir: NavDir) {
        val prevTitle = lblTitle.text?.toString() ?: ""
        lblTitle.text = newTitle
        if (dir == NavDir.OPEN || prevTitle == newTitle || isReducedMotionEnabled(context)) {
            lblTitle.animate().cancel()
            lblTitle.alpha = 1f
            lblTitle.translationX = 0f
            return
        }
        lblTitle.animate().cancel()
        val dx = when (dir) {
            NavDir.FORWARD -> context.dp(12).toFloat()
            NavDir.BACK -> -context.dp(12).toFloat()
            else -> 0f
        }
        lblTitle.alpha = 0.25f
        lblTitle.translationX = dx
        lblTitle.animate()
            .alpha(1f).translationX(0f)
            .setDuration(200L)
            .setInterpolator(SwissMotion.EASE_OUT_EXPO)
            .start()
    }

    private fun settleStageHeight(animate: Boolean) {
        val sv = activeScroll ?: return
        val fallbackW = card.layoutParams.width.takeIf { it > 0 }
            ?: context.resources.displayMetrics.widthPixels
        val innerW = (card.width - card.paddingLeft - card.paddingRight)
            .takeIf { it > 0 }
            ?: (fallbackW - context.dp(32)).coerceAtLeast(context.dp(240))
        val wSpec = View.MeasureSpec.makeMeasureSpec(innerW, View.MeasureSpec.EXACTLY)
        val hSpec = View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED)
        val child = sv.getChildAt(0)
        child?.measure(wSpec, hSpec)
        val desired = (child?.measuredHeight ?: 0).coerceAtLeast(context.dp(60))
        val targetH = desired.coerceAtMost(maxScrollPx)
        val clamped = desired > maxScrollPx

        heightAnim?.cancel()
        val startH = pageStage.height
        if (!animate || startH <= 0 || startH == targetH || isReducedMotionEnabled(context)) {
            val lp = pageStage.layoutParams
            lp.height = if (clamped) maxScrollPx else ViewGroup.LayoutParams.WRAP_CONTENT
            pageStage.layoutParams = lp
            return
        }
        val myGen = pageAnimGen
        pageStage.layoutParams = pageStage.layoutParams.apply { height = startH }
        heightAnim = ValueAnimator.ofInt(startH, targetH).apply {
            duration = 230L
            interpolator = SwissMotion.EASE_OUT_EXPO
            addUpdateListener { a ->
                val lp = pageStage.layoutParams
                lp.height = a.animatedValue as Int
                pageStage.layoutParams = lp
            }
            addListener(object : AnimatorListenerAdapter() {
                override fun onAnimationEnd(animation: Animator) {
                    if (pageAnimGen == myGen && heightAnim === animation) {
                        val lp = pageStage.layoutParams
                        lp.height = if (clamped) maxScrollPx else ViewGroup.LayoutParams.WRAP_CONTENT
                        pageStage.layoutParams = lp
                        heightAnim = null
                    }
                }
            })
            start()
        }
    }

    private fun mountTop(dir: NavDir) {
        val top = currentPage()
        if (top == null) {
            forceClose(animate = true)
            return
        }
        lastNavDir = dir
        lastNavTimeMs = SystemClock.uptimeMillis()
        pageAnimGen++
        val myGen = pageAnimGen

        val wantBack = stack.size > 1 || top.showBack
        updateBackButton(wantBack, animate = dir != NavDir.OPEN)
        updateTitleText(top.title, dir)

        cleanupOutgoing()
        val prevScroll = activeScroll

        // Detach top.view safely if it was previously mounted (e.g. popping back to an existing stack page)
        (top.view.parent as? ViewGroup)?.removeView(top.view)
        val newScroll = ScrollView(context).apply {
            isFillViewport = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT
            )
            addView(top.view)
        }
        activeScroll = newScroll
        pageStage.addView(newScroll)
        newScroll.scrollTo(0, 0)

        val reduced = isReducedMotionEnabled(context)
        if (dir == NavDir.OPEN || prevScroll == null || reduced) {
            if (prevScroll != null) {
                prevScroll.animate().cancel()
                pageStage.removeView(prevScroll)
            }
            settleStageHeight(animate = false)
            return
        }

        outgoingViews.add(prevScroll)
        val slideInX = when (dir) {
            NavDir.FORWARD -> context.dp(34).toFloat()
            NavDir.BACK -> -context.dp(28).toFloat()
            else -> 0f
        }
        val slideOutX = when (dir) {
            NavDir.FORWARD -> -context.dp(22).toFloat()
            NavDir.BACK -> context.dp(34).toFloat()
            else -> 0f
        }

        prevScroll.animate().cancel()
        prevScroll.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        prevScroll.animate()
            .translationX(slideOutX)
            .alpha(0f)
            .setDuration(170L)
            .setInterpolator(SwissMotion.EASE_IN_OUT)
            .withEndAction {
                prevScroll.setLayerType(View.LAYER_TYPE_NONE, null)
                pageStage.removeView(prevScroll)
                outgoingViews.remove(prevScroll)
            }
            .start()

        newScroll.translationX = slideInX
        newScroll.alpha = if (dir == NavDir.REPLACE) 0.35f else 0f
        if (dir == NavDir.REPLACE) {
            newScroll.scaleX = 0.985f
            newScroll.scaleY = 0.985f
        }
        newScroll.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        newScroll.animate()
            .translationX(0f)
            .alpha(1f)
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(if (dir == NavDir.REPLACE) 185L else 240L)
            .setInterpolator(SwissMotion.EASE_OUT_EXPO)
            .withEndAction {
                if (pageAnimGen == myGen) {
                    newScroll.setLayerType(View.LAYER_TYPE_NONE, null)
                }
            }
            .start()

        settleStageHeight(animate = true)
        if (!card.isInTouchMode) {
            newScroll.post {
                if (activeScroll === newScroll) {
                    if (!newScroll.requestFocus()) btnClose.requestFocus()
                }
            }
        }
    }

    private fun confirmDiscardIfDirty(onProceed: () -> Unit) {
        val top = currentPage()
        if (top == null || !top.hasUnsavedChanges()) {
            onProceed()
            return
        }
        SwissMotion.showAnimated(
            AlertDialog.Builder(context)
                .setTitle("Несохранённые изменения")
                .setMessage("Есть несохранённые изменения. Закрыть без сохранения?")
                .setNegativeButton("Остаться", null)
                .setPositiveButton("Закрыть") { _, _ -> onProceed() }
        )
    }

    fun requestBack() {
        confirmDiscardIfDirty {
            if (stack.size > 1) {
                stack.removeAt(stack.size - 1).onLeaving()
                mountTop(NavDir.BACK)
            } else {
                forceClose(animate = true)
            }
        }
    }

    fun requestClose() {
        confirmDiscardIfDirty { forceClose(animate = true) }
    }

    fun forceClose(animate: Boolean = true) {
        if (overlayRoot.visibility != View.VISIBLE) {
            clearStackViewsOnly()
            return
        }
        if (!animate || isReducedMotionEnabled(context)) {
            sheetAnimGen++
            isClosing = false
            backdrop.animate().cancel()
            card.animate().cancel()
            card.setLayerType(View.LAYER_TYPE_NONE, null)
            clearStackViewsOnly()
            overlayRoot.visibility = View.GONE
            backdrop.alpha = 1f
            card.alpha = 1f
            card.translationY = 0f
            onOpenStateChanged?.invoke(false)
            onClosed()
            return
        }
        if (isClosing) return
        isClosing = true
        onOpenStateChanged?.invoke(false)
        sheetAnimGen++
        val myGen = sheetAnimGen
        backdrop.animate().cancel()
        card.animate().cancel()
        heightAnim?.cancel()
        card.setLayerType(View.LAYER_TYPE_HARDWARE, null)
        backdrop.animate()
            .alpha(0f)
            .setDuration(190L)
            .setInterpolator(SwissMotion.EASE_IN_OUT)
            .start()
        card.animate()
            .translationY(context.dp(76).toFloat())
            .alpha(0f)
            .setDuration(195L)
            .setInterpolator(SwissMotion.EASE_IN_OUT)
            .withEndAction {
                if (sheetAnimGen == myGen) {
                    card.setLayerType(View.LAYER_TYPE_NONE, null)
                    clearStackViewsOnly()
                    overlayRoot.visibility = View.GONE
                    backdrop.alpha = 1f
                    card.alpha = 1f
                    card.translationY = 0f
                    isClosing = false
                    onClosed()
                }
            }
            .start()
    }

    private fun clearStackViewsOnly() {
        heightAnim?.cancel()
        heightAnim = null
        cleanupOutgoing()
        activeScroll?.animate()?.cancel()
        activeScroll = null
        pageStage.removeAllViews()
        while (stack.isNotEmpty()) {
            stack.removeAt(stack.size - 1).onLeaving()
        }
    }
}

object SwissSheetFactory {

    private fun divider(ctx: Context, pal: UiPalette): View = View(ctx).apply {
        setBackgroundColor(Color.parseColor(pal.divider))
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ctx.dp(1))
    }

    private fun primaryBtn(ctx: Context, pal: UiPalette, label: String): TextView = TextView(ctx).apply {
        text = label
        textSize = 13.5f
        setTypeface(null, Typeface.BOLD)
        gravity = Gravity.CENTER
        setTextColor(Color.parseColor(pal.primaryText))
        background = ctx.roundedBg(pal.primaryBg, null, 11, 0)
        setPadding(ctx.dp(12), ctx.dp(11), ctx.dp(12), ctx.dp(11))
        isClickable = true
        isFocusable = true
        attachPressAnimation(this, 0.95f)
    }

    private fun secondaryBtn(ctx: Context, pal: UiPalette, label: String): TextView = TextView(ctx).apply {
        text = label
        textSize = 13f
        setTypeface(null, Typeface.BOLD)
        gravity = Gravity.CENTER
        setTextColor(Color.parseColor(pal.text))
        background = ctx.roundedBg(pal.surfaceAlt, pal.border, 11)
        setPadding(ctx.dp(12), ctx.dp(11), ctx.dp(12), ctx.dp(11))
        isClickable = true
        isFocusable = true
        attachPressAnimation(this, 0.95f)
    }

    private fun makeInput(ctx: Context, pal: UiPalette, initial: String, hintTxt: String, password: Boolean = false): EditText = EditText(ctx).apply {
        setText(initial)
        hint = hintTxt
        setTextColor(Color.parseColor(pal.text))
        setHintTextColor(Color.parseColor(pal.muted))
        textSize = 13.5f
        background = ctx.roundedBg(pal.inputBg, pal.border, 11)
        setPadding(ctx.dp(12), ctx.dp(10), ctx.dp(12), ctx.dp(10))
        setSingleLine(true)
        inputType = if (password) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        } else {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
    }

    private fun makeSwitchRow(ctx: Context, pal: UiPalette, title: String, initial: Boolean, onChanged: ((Boolean) -> Unit)? = null): Pair<LinearLayout, SwissSwitchView> {
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, ctx.dp(11), 0, ctx.dp(11))
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.985f)
        }
        val tv = TextView(ctx).apply {
            text = title
            setTextColor(Color.parseColor(pal.text))
            textSize = 14f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(10) }
        }
        val sw = SwissSwitchView(ctx, initial, pal).apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(44), ctx.dp(24))
            onToggleChanged = onChanged
        }
        row.setOnClickListener { sw.toggle() }
        row.addView(tv)
        row.addView(sw)
        return row to sw
    }

    fun buildSettingsMenu(
        ctx: Context,
        cfg: BrasletConfig,
        pal: UiPalette,
        currentVersion: String,
        onOpenSection: (String) -> Unit,
    ): SheetPage {
        val box = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val prof = cfg.activeProfile()
        val tlsLbl = if (prof.effectiveUseTls()) "TLS" else "TCP"
        val items = listOf(
            Triple("servers", "server", "Серверы" to "${prof.name} · $tlsLbl"),
            Triple("services", "services", "Сервисы и домены" to cfg.servicesSummaryText()),
            Triple("evo", "sliders", "Автоподбор Evo" to "Рецепты evo1, DNS-Ignition, Geo-Sticky"),
            Triple("ring", "ring", "Кольцо" to "Цвет, толщина, скорость"),
            Triple("display", "display", "Главный экран" to "Тема, таймер, плитка"),
            Triple("alerts", "bell", "Уведомления" to "Сеанс и смена режима"),
            Triple("about", "info", "О приложении" to "v$currentVersion · Проверка обновлений"),
        )
        items.forEachIndexed { idx, (key, icon, texts) ->
            if (idx > 0) box.addView(divider(ctx, pal))
            val row = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(ctx.dp(4), ctx.dp(11), ctx.dp(4), ctx.dp(11))
                isClickable = true
                isFocusable = true
                attachPressAnimation(this, 0.98f)
                setOnClickListener { onOpenSection(key) }
            }
            val ico = SwissIconView(ctx, icon).apply {
                layoutParams = LinearLayout.LayoutParams(ctx.dp(22), ctx.dp(22)).apply { marginEnd = ctx.dp(12) }
                setIconStyle(null, pal.accent, icon)
            }
            val col = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val t1 = TextView(ctx).apply {
                text = texts.first
                setTextColor(Color.parseColor(pal.text))
                textSize = 14f
                setTypeface(null, Typeface.BOLD)
            }
            val t2 = TextView(ctx).apply {
                text = texts.second
                setTextColor(Color.parseColor(pal.muted))
                textSize = 12f
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            col.addView(t1)
            col.addView(t2)
            val chev = SwissIconView(ctx, "chevron_right").apply {
                layoutParams = LinearLayout.LayoutParams(ctx.dp(16), ctx.dp(16))
                setIconStyle(null, pal.muted, "chevron_right")
            }
            row.addView(ico); row.addView(col); row.addView(chev)
            box.addView(row)
        }
        return object : SheetPage {
            override val title = "Настройки"
            override val showBack = false
            override val view = box
        }
    }

    fun renderQrBitmap(text: String, targetPx: Int = 640): Bitmap {
        val mat = QrCodeEncoder.encode(text)
        val n = mat.size
        val quiet = 4
        val total = n + quiet * 2
        val scale = (targetPx / total).coerceAtLeast(4)
        val bmpSize = total * scale
        val pixels = IntArray(bmpSize * bmpSize) { Color.WHITE }
        for (r in 0 until n) {
            val row = mat[r]
            for (c in 0 until n) {
                if (!row[c]) continue
                val y0 = (r + quiet) * scale
                val x0 = (c + quiet) * scale
                for (dy in 0 until scale) {
                    val off = (y0 + dy) * bmpSize + x0
                    for (dx in 0 until scale) {
                        pixels[off + dx] = Color.BLACK
                    }
                }
            }
        }
        return Bitmap.createBitmap(pixels, bmpSize, bmpSize, Bitmap.Config.ARGB_8888)
    }

    fun showProfileQrDialog(ctx: Context, pal: UiPalette, profile: ServerProfile) {
        val uri = try {
            profile.toShareUri()
        } catch (e: Exception) {
            Toast.makeText(ctx, e.message ?: "Не удалось собрать ссылку", Toast.LENGTH_SHORT).show()
            return
        }
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(ctx.dp(20), ctx.dp(16), ctx.dp(20), ctx.dp(8))
        }
        val qrBmp = try {
            renderQrBitmap(uri, ctx.dp(230))
        } catch (_: Exception) {
            null
        }
        if (qrBmp != null) {
            val iv = ImageView(ctx).apply {
                setImageBitmap(qrBmp)
                scaleType = ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(ctx.dp(228), ctx.dp(228)).apply {
                    bottomMargin = ctx.dp(12)
                }
            }
            box.addView(iv)
        }
        val hint = TextView(ctx).apply {
            text = "Отсканируй камерой телефона или скопируй ссылку для вставки на ПК / другом устройстве."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 12f
            gravity = Gravity.CENTER
        }
        box.addView(hint)
        SwissMotion.showAnimated(
            AlertDialog.Builder(ctx)
                .setTitle("QR-код · ${profile.name}")
                .setView(box)
                .setNegativeButton("Закрыть", null)
                .setPositiveButton("Копировать ссылку") { _, _ ->
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Profile", uri))
                    Toast.makeText(ctx, "Ссылка quicbraslet:// скопирована", Toast.LENGTH_SHORT).show()
                }
        )
    }

    fun buildServersPage(
        ctx: Context,
        handler: Handler,
        cfg: BrasletConfig,
        pal: UiPalette,
        showBackBtn: Boolean,
        runningProfileId: String?,
        onAdd: () -> Unit,
        onEdit: (String) -> Unit,
        onApply: (String) -> Unit,
        onQuickPaste: ((ServerProfile) -> Unit)? = null,
    ): SheetPage {
        var selectedId = cfg.activeProfileId
        val probeReqId = AtomicInteger(0)
        var activeCancel: AtomicBoolean? = null

        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val topRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(10) }
        }
        val lblHdr = TextView(ctx).apply {
            text = "Профили для «Онлайн»"
            setTextColor(Color.parseColor(pal.text))
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnPasteSub = TextView(ctx).apply {
            text = "Вставить"
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor(pal.text))
            background = ctx.roundedBg(pal.surfaceAlt, pal.border, 10)
            setPadding(ctx.dp(10), ctx.dp(7), ctx.dp(10), ctx.dp(7))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = ctx.dp(6) }
            visibility = if (onQuickPaste != null) View.VISIBLE else View.GONE
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.92f)
        }
        val btnAdd = SwissIconView(ctx, "plus").apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(34), ctx.dp(34))
            contentDescription = "Добавить сервер по ссылке"
            isClickable = true
            isFocusable = true
            setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.text, "plus")
            attachPressAnimation(this, 0.88f)
        }
        topRow.addView(lblHdr); topRow.addView(btnPasteSub); topRow.addView(btnAdd)
        root.addView(topRow)

        val listWrap = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listWrap)

        val lblStatus = TextView(ctx).apply {
            textSize = 12f
            setTextColor(Color.parseColor(pal.muted))
            setPadding(ctx.dp(2), ctx.dp(6), ctx.dp(2), ctx.dp(8))
            text = if (cfg.activeProfile().builtin) "Встроенный EU-профиль защищён SPKI-пиннингом TLS." else ""
        }
        root.addView(lblStatus)

        val btnRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val btnProbe = secondaryBtn(ctx, pal, "Проверить").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(6) }
        }
        val btnApply = primaryBtn(ctx, pal, "Применить").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ctx.dp(6) }
        }
        btnRow.addView(btnProbe); btnRow.addView(btnApply)
        root.addView(btnRow)

        fun cancelProbe() {
            probeReqId.incrementAndGet()
            activeCancel?.set(true)
            activeCancel = null
            btnProbe.text = "Проверить"
        }

        val cardViews = ArrayList<Triple<String, LinearLayout, View>>()

        fun updateSelectionUi(animate: Boolean = false) {
            for ((pid, card, dot) in cardViews) {
                val sel = pid == selectedId
                card.background = ctx.roundedBg(if (sel) pal.surfaceAlt else pal.inputBg, if (sel) pal.accent else pal.border, 13)
                dot.background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(if (sel) Color.parseColor(pal.accent) else Color.TRANSPARENT)
                    setStroke(ctx.dp(2), Color.parseColor(if (sel) pal.accent else pal.muted))
                }
                if (animate && sel && !isReducedMotionEnabled(ctx)) {
                    dot.scaleX = 0.72f
                    dot.scaleY = 0.72f
                    SwissMotion.animateScale(dot, 1f, 220L, SwissMotion.EASE_OUT_BACK)
                }
            }
            val prof = cfg.getProfile(selectedId)
            val sameSaved = selectedId == cfg.activeProfileId
            val sameRunning = runningProfileId == null || runningProfileId == selectedId
            val canApply = prof != null && prof.isValid() && !(sameSaved && sameRunning)
            btnApply.isEnabled = canApply
            val targetAlpha = if (canApply) 1f else 0.45f
            if (animate && !isReducedMotionEnabled(ctx)) {
                btnApply.animate().cancel()
                btnApply.animate().alpha(targetAlpha).setDuration(170L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
            } else {
                btnApply.alpha = targetAlpha
            }
            btnApply.text = if (sameSaved && sameRunning) "Выбран" else "Применить"
        }

        for (prof in cfg.profiles) {
            val card = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(ctx.dp(12), ctx.dp(11), ctx.dp(10), ctx.dp(11))
                isClickable = true
                isFocusable = true
                attachPressAnimation(this, 0.975f)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = ctx.dp(8) }
            }
            val dot = View(ctx).apply {
                layoutParams = LinearLayout.LayoutParams(ctx.dp(16), ctx.dp(16)).apply { marginEnd = ctx.dp(10) }
            }
            val infoCol = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val tName = TextView(ctx).apply {
                text = prof.name
                setTextColor(Color.parseColor(pal.text))
                textSize = 14f
                setTypeface(null, Typeface.BOLD)
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            val badges = buildList {
                if (runningProfileId == prof.id) add("В сеансе")
                else if (cfg.activeProfileId == prof.id) add("Сохранён")
                add(if (prof.effectiveUseTls()) "TLS" else "TCP")
                if (prof.builtin) add("Публичный") else add(prof.euEndpoint.ifBlank { "не задан" })
            }.joinToString(" · ")
            val tMeta = TextView(ctx).apply {
                text = badges
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11.5f
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            }
            infoCol.addView(tName); infoCol.addView(tMeta)
            card.addView(dot); card.addView(infoCol)
            if (!prof.builtin) {
                val btnEd = SwissIconView(ctx, "edit").apply {
                    layoutParams = LinearLayout.LayoutParams(ctx.dp(32), ctx.dp(32))
                    contentDescription = "Редактировать ${prof.name}"
                    isClickable = true
                    isFocusable = true
                    setIconStyle(ctx.roundedBg(pal.surface, pal.border, 9), pal.muted, "edit")
                    attachPressAnimation(this, 0.88f)
                    setOnClickListener {
                        cancelProbe()
                        onEdit(prof.id)
                    }
                }
                card.addView(btnEd)
            }
            card.setOnClickListener {
                if (selectedId != prof.id) {
                    cancelProbe()
                    selectedId = prof.id
                    lblStatus.text = if (prof.builtin) "Встроенный EU-профиль защищён SPKI-пиннингом TLS." else ""
                    lblStatus.setTextColor(Color.parseColor(pal.muted))
                    updateSelectionUi(animate = true)
                }
            }
            listWrap.addView(card)
            cardViews.add(Triple(prof.id, card, dot))
        }
        updateSelectionUi()

        btnPasteSub.setOnClickListener {
            cancelProbe()
            val cb = onQuickPaste ?: return@setOnClickListener
            val clipTxt = try {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim() ?: ""
            } catch (_: Throwable) {
                ""
            }
            if (clipTxt.isEmpty()) {
                lblStatus.setTextColor(Color.parseColor(pal.warn))
                lblStatus.text = "Буфер обмена пуст. Скопируй ссылку quicbraslet:// или нажми +."
                return@setOnClickListener
            }
            val (prof, err) = BrasletConfig.parseProfileUri(clipTxt)
            if (prof == null) {
                lblStatus.setTextColor(Color.parseColor(pal.danger))
                lblStatus.text = err
                return@setOnClickListener
            }
            cb(prof)
        }
        btnAdd.setOnClickListener {
            cancelProbe()
            onAdd()
        }
        btnApply.setOnClickListener {
            cancelProbe()
            onApply(selectedId)
        }
        btnProbe.setOnClickListener {
            if (activeCancel != null) {
                cancelProbe()
                lblStatus.setTextColor(Color.parseColor(pal.muted))
                lblStatus.text = "Проверка отменена."
                return@setOnClickListener
            }
            val prof = cfg.getProfile(selectedId) ?: return@setOnClickListener
            val ep = DomainRouter.parseEndpoint(prof.euEndpoint)
            if (ep == null || !prof.isValid()) {
                lblStatus.setTextColor(Color.parseColor(pal.danger))
                lblStatus.text = "Профиль заполнен некорректно: открой редактирование."
                return@setOnClickListener
            }
            val myId = probeReqId.incrementAndGet()
            val cf = AtomicBoolean(false)
            activeCancel = cf
            btnProbe.text = "Отмена"
            lblStatus.setTextColor(Color.parseColor(pal.warn))
            lblStatus.text = "Проверяю ${prof.name}..."
            Thread {
                val res = HelperRelayClient.testConnectionDetailed(
                    ep.first, ep.second, prof.token.trim(), prof.effectiveUseTls(),
                    spkiPins = prof.effectiveSpkiPins(), cancelFlag = cf
                )
                handler.post {
                    if (probeReqId.get() != myId) return@post
                    activeCancel = null
                    btnProbe.text = "Проверить"
                    lblStatus.setTextColor(Color.parseColor(if (res.ok) pal.accent else if (res.category == "cancelled") pal.muted else pal.danger))
                    lblStatus.text = res.message
                }
            }.start()
        }

        return object : SheetPage {
            override val title = "Серверы"
            override val showBack = showBackBtn
            override val view = root
            override fun onLeaving() { cancelProbe() }
        }
    }

    fun buildProfileEditorPage(
        ctx: Context,
        handler: Handler,
        cfg: BrasletConfig,
        pal: UiPalette,
        editing: ServerProfile?,
        onSaved: (ServerProfile) -> Unit,
        onDeleted: (String) -> Unit,
    ): SheetPage {
        val initName = editing?.name ?: ""
        var uriVisible = false
        var savedClean = false
        val probeReqId = AtomicInteger(0)
        var activeCancel: AtomicBoolean? = null

        var clipInitial = ""
        if (editing == null) {
            try {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clipTxt = cm?.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim() ?: ""
                if (clipTxt.startsWith("${BrasletConfig.PROFILE_URI_SCHEME}://", ignoreCase = true)) {
                    clipInitial = clipTxt
                }
            } catch (_: Throwable) {}
        }

        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val errViews = LinkedHashMap<String, TextView>()

        fun addField(label: String, key: String, inputView: View) {
            val lbl = TextView(ctx).apply {
                text = label
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11.5f
                setPadding(0, ctx.dp(7), 0, ctx.dp(4))
            }
            val err = TextView(ctx).apply {
                setTextColor(Color.parseColor(pal.danger))
                textSize = 11f
                visibility = View.GONE
                setPadding(ctx.dp(2), ctx.dp(3), 0, 0)
            }
            errViews[key] = err
            root.addView(lbl); root.addView(inputView); root.addView(err)
        }

        val lblSummary = TextView(ctx).apply {
            textSize = 12f
            setTextColor(Color.parseColor(pal.muted))
            background = ctx.roundedBg(pal.inputBg, pal.border, 11)
            setPadding(ctx.dp(12), ctx.dp(10), ctx.dp(12), ctx.dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(4) }
        }
        fun formatSummary(p: ServerProfile): String {
            val sec = buildString {
                append(if (p.effectiveUseTls()) "TLS" else "TCP")
                if (p.serverSpkiPin.isNotEmpty()) append(" + SPKI-пин")
            }
            val mskPart = if (p.mskEndpoint.isNotBlank()) "\nДоп. сервер: ${p.mskEndpoint}" else ""
            return "Адрес: ${p.euEndpoint}$mskPart\nЗащита: $sec"
        }
        if (editing != null) {
            lblSummary.text = formatSummary(editing)
            lblSummary.visibility = View.VISIBLE
        } else {
            lblSummary.visibility = View.GONE
        }
        root.addView(lblSummary)

        val inUri = makeInput(
            ctx, pal, clipInitial,
            if (editing != null) "Оставь пустым, чтобы сохранить текущую" else "quicbraslet://v1?eu=...&token=...",
            password = true
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(6) }
        }
        val btnPaste = TextView(ctx).apply {
            text = "Вставить"
            textSize = 11.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor(pal.text))
            background = ctx.roundedBg(pal.surfaceAlt, pal.border, 10)
            setPadding(ctx.dp(9), ctx.dp(9), ctx.dp(9), ctx.dp(9))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = ctx.dp(6) }
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.92f)
        }
        val btnEye = SwissIconView(ctx, "eye").apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(38), ctx.dp(38))
            contentDescription = "Показать или скрыть ссылку"
            isClickable = true
            isFocusable = true
            setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, "eye")
            attachPressAnimation(this, 0.90f)
        }
        val uriWrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(inUri); addView(btnPaste); addView(btnEye)
        }

        val inName = makeInput(
            ctx, pal, initName,
            if (editing != null) "Название сервера" else "Из ссылки (можно изменить)"
        )

        addField(if (editing != null) "Обновить ссылку-подписку" else "Ссылка-подписка от сервера", "uri", uriWrap)
        addField("Название профиля", "name", inName)

        val lblHint = TextView(ctx).apply {
            text = "Ссылку выдаёт сервер (helper_server.py --print-uri). Можно также отсканировать QR-код камерой телефона."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(ctx.dp(2), ctx.dp(6), ctx.dp(2), ctx.dp(4))
        }
        root.addView(lblHint)

        val lblProbe = TextView(ctx).apply {
            textSize = 12f
            setPadding(ctx.dp(2), ctx.dp(4), ctx.dp(2), ctx.dp(8))
        }
        root.addView(lblProbe)

        val btnRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        if (editing != null && !editing.builtin) {
            val btnDel = SwissIconView(ctx, "trash").apply {
                layoutParams = LinearLayout.LayoutParams(ctx.dp(42), ctx.dp(42)).apply { marginEnd = ctx.dp(8) }
                contentDescription = "Удалить профиль"
                isClickable = true
                isFocusable = true
                setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 11), pal.danger, "trash")
                attachPressAnimation(this, 0.90f)
                setOnClickListener {
                    val extra = if (cfg.activeProfileId == editing.id) "\nАктивный профиль переключится на «Встроенный EU»." else ""
                    SwissMotion.showAnimated(
                        AlertDialog.Builder(ctx)
                            .setTitle("Удалить профиль")
                            .setMessage("Удалить профиль «${editing.name}»?$extra")
                            .setNegativeButton("Отмена", null)
                            .setPositiveButton("Удалить") { _, _ ->
                                savedClean = true
                                probeReqId.incrementAndGet()
                                activeCancel?.set(true)
                                onDeleted(editing.id)
                            }
                    )
                }
            }
            btnRow.addView(btnDel)
        }
        val btnProbe = secondaryBtn(ctx, pal, "Проверить").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(6) }
        }
        val btnSave = primaryBtn(ctx, pal, "Сохранить").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ctx.dp(6) }
        }
        btnRow.addView(btnProbe); btnRow.addView(btnSave)
        root.addView(btnRow)

        if (editing != null && !editing.builtin && editing.isValid()) {
            val btnQr = secondaryBtn(ctx, pal, "Поделиться: QR-код / ссылка").apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = ctx.dp(8) }
                setOnClickListener { showProfileQrDialog(ctx, pal, editing) }
            }
            root.addView(btnQr)
        }

        fun cancelProbe() {
            probeReqId.incrementAndGet()
            activeCancel?.set(true)
            activeCancel = null
            btnProbe.text = "Проверить"
        }

        fun refreshPreviewFromUri() {
            val raw = inUri.text.toString().trim()
            if (raw.isEmpty()) {
                if (editing != null) {
                    lblSummary.text = formatSummary(editing)
                    lblSummary.visibility = View.VISIBLE
                } else {
                    lblSummary.visibility = View.GONE
                }
                return
            }
            val (parsed, _) = BrasletConfig.parseProfileUri(raw)
            if (parsed != null) {
                lblSummary.text = formatSummary(parsed)
                lblSummary.visibility = View.VISIBLE
                if (inName.text.toString().trim().isEmpty()) {
                    inName.setText(parsed.name)
                }
            } else if (editing == null) {
                lblSummary.visibility = View.GONE
            }
        }
        refreshPreviewFromUri()

        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                cancelProbe()
                lblProbe.text = ""
                refreshPreviewFromUri()
            }
            override fun afterTextChanged(s: Editable?) {}
        }
        inUri.addTextChangedListener(watcher)
        inName.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                cancelProbe()
                lblProbe.text = ""
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        btnPaste.setOnClickListener {
            try {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clipTxt = cm?.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim() ?: ""
                if (clipTxt.isNotEmpty()) {
                    inUri.setText(clipTxt)
                    inUri.setSelection(clipTxt.length)
                } else {
                    Toast.makeText(ctx, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                }
            } catch (_: Throwable) {}
        }

        btnEye.setOnClickListener {
            uriVisible = !uriVisible
            inUri.inputType = if (uriVisible) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            inUri.setSelection(inUri.text?.length ?: 0)
            btnEye.setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, if (uriVisible) "eye_off" else "eye")
        }

        fun resolveDraftProfile(): Pair<ServerProfile?, Map<String, String>> {
            val errs = LinkedHashMap<String, String>()
            val rawUri = inUri.text.toString().trim()
            val base: ServerProfile? = if (rawUri.isNotEmpty()) {
                val (parsed, perr) = BrasletConfig.parseProfileUri(rawUri)
                if (parsed == null) {
                    errs["uri"] = perr
                    null
                } else {
                    parsed
                }
            } else if (editing != null) {
                editing
            } else {
                errs["uri"] = "Вставь ссылку-подписку вида quicbraslet://v1?..."
                null
            }

            val finalName = inName.text.toString().trim().ifEmpty { base?.name ?: "" }
            if (finalName.isEmpty()) {
                errs["name"] = "Укажи название профиля."
            } else if (finalName.length > 40) {
                errs["name"] = "Максимум 40 символов."
            } else if (finalName.equals(BrasletConfig.BUILTIN_EU_PROFILE_NAME, ignoreCase = true)) {
                errs["name"] = "Имя «${BrasletConfig.BUILTIN_EU_PROFILE_NAME}» зарезервировано."
            } else if (cfg.profiles.any { it.id != editing?.id && it.name.equals(finalName, ignoreCase = true) }) {
                errs["name"] = "Профиль с таким названием уже есть."
            }

            for ((k, tv) in errViews) {
                val msg = errs[k]
                tv.text = msg ?: ""
                tv.visibility = if (msg != null) View.VISIBLE else View.GONE
            }
            inUri.background = ctx.roundedBg(pal.inputBg, if ("uri" in errs) pal.danger else pal.border, 11)
            inName.background = ctx.roundedBg(pal.inputBg, if ("name" in errs) pal.danger else pal.border, 11)

            if (errs.isNotEmpty() || base == null) return null to errs
            val merged = base.copy(
                id = editing?.id ?: base.id,
                name = finalName,
                builtin = false,
                routeAllApps = if (rawUri.isNotEmpty()) base.routeAllApps else (editing?.routeAllApps ?: false),
                enableChatGpt = editing?.enableChatGpt ?: true,
                enableClaude = editing?.enableClaude ?: true,
                enableInstagram = editing?.enableInstagram ?: true,
                enableTelegram = editing?.enableTelegram ?: true,
                enableDiscordTcp = editing?.enableDiscordTcp ?: true,
                enableBooksForums = editing?.enableBooksForums ?: true,
                enableSupercell = editing?.enableSupercell ?: true,
                extraDomains = editing?.extraDomains ?: emptyList(),
            )
            return merged to errs
        }

        btnProbe.setOnClickListener {
            if (activeCancel != null) {
                cancelProbe()
                lblProbe.setTextColor(Color.parseColor(pal.muted))
                lblProbe.text = "Проверка отменена."
                return@setOnClickListener
            }
            val (draft, errs) = resolveDraftProfile()
            if (draft == null || "uri" in errs) return@setOnClickListener
            val ep = DomainRouter.parseEndpoint(draft.euEndpoint) ?: return@setOnClickListener
            val myId = probeReqId.incrementAndGet()
            val cf = AtomicBoolean(false)
            activeCancel = cf
            btnProbe.text = "Отмена"
            lblProbe.setTextColor(Color.parseColor(pal.warn))
            lblProbe.text = "Проверяю соединение..."
            Thread {
                val res = HelperRelayClient.testConnectionDetailed(
                    ep.first, ep.second, draft.token.trim(), draft.effectiveUseTls(),
                    spkiPins = draft.effectiveSpkiPins(), cancelFlag = cf
                )
                handler.post {
                    if (probeReqId.get() != myId) return@post
                    activeCancel = null
                    btnProbe.text = "Проверить"
                    lblProbe.setTextColor(Color.parseColor(if (res.ok) pal.accent else if (res.category == "cancelled") pal.muted else pal.danger))
                    lblProbe.text = res.message
                }
            }.start()
        }

        btnSave.setOnClickListener {
            val (prof, errs) = resolveDraftProfile()
            if (prof == null || errs.isNotEmpty()) return@setOnClickListener
            savedClean = true
            cancelProbe()
            onSaved(prof)
        }

        return object : SheetPage {
            override val title = if (editing == null) "Добавить сервер" else "Профиль"
            override val showBack = true
            override val view = root
            override fun hasUnsavedChanges(): Boolean {
                if (savedClean) return false
                return inName.text.toString().trim() != initName || inUri.text.toString().trim() != clipInitial
            }
            override fun onLeaving() {
                cancelProbe()
                uriVisible = false
                inUri.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
        }
    }

    fun buildServicesPage(
        ctx: Context,
        cfg: BrasletConfig,
        pal: UiPalette,
        onSaved: (BrasletConfig) -> Unit,
    ): SheetPage {
        val prof = cfg.activeProfile()
        val isReadOnly = prof.builtin || cfg.isUsingPublicHelper()
        var savedClean = false
        val initAllApps = if (isReadOnly) false else prof.routeAllApps
        val initExtra = if (isReadOnly) "" else prof.extraDomains.joinToString(", ")
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }

        // Active profile banner
        val banner = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = ctx.roundedBg(pal.surfaceAlt, pal.border, 10)
            setPadding(ctx.dp(12), ctx.dp(9), ctx.dp(12), ctx.dp(9))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(8) }
        }
        banner.addView(TextView(ctx).apply {
            text = "Профиль: ${prof.name}"
            setTextColor(Color.parseColor(pal.text))
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
        })
        banner.addView(TextView(ctx).apply {
            text = if (isReadOnly) "Встроенный сервер · только просмотр" else "Личный сервер · отдельные настройки"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, ctx.dp(2), 0, 0)
        })
        root.addView(banner)

        val manualBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }

        var swAllApps: SwissSwitchView? = null
        if (!isReadOnly) {
            val (rAll, swAll) = makeSwitchRow(ctx, pal, "Все сайты и приложения", initAllApps) { on ->
                if (!isReducedMotionEnabled(ctx)) {
                    TransitionManager.beginDelayedTransition(
                        root,
                        AutoTransition().apply {
                            duration = 220L
                            interpolator = SwissMotion.EASE_OUT_EXPO
                        }
                    )
                }
                manualBox.visibility = if (on) View.GONE else View.VISIBLE
            }
            swAllApps = swAll
            root.addView(rAll)
            root.addView(TextView(ctx).apply {
                text = "Зарубежные сайты и приложения идут через ваш сервер автоматически. РФ-сайты, банки и игры работают напрямую."
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11.5f
                setPadding(0, 0, 0, ctx.dp(8))
            })
            root.addView(divider(ctx, pal))
        }

        val (rGpt, swGpt) = makeSwitchRow(ctx, pal, "ChatGPT / OpenAI", if (isReadOnly) true else prof.enableChatGpt)
        val (rClaude, swClaude) = makeSwitchRow(ctx, pal, "Claude / Anthropic", if (isReadOnly) true else prof.enableClaude)
        val (rIg, swIg) = makeSwitchRow(ctx, pal, "Instagram", if (isReadOnly) true else prof.enableInstagram)
        val (rTg, swTg) = makeSwitchRow(ctx, pal, "Telegram", if (isReadOnly) true else prof.enableTelegram)
        val (rDisc, swDisc) = makeSwitchRow(ctx, pal, "Discord", if (isReadOnly) true else prof.enableDiscordTcp)
        val (rBooks, swBooks) = makeSwitchRow(ctx, pal, "Книги и форумы", if (isReadOnly) true else prof.enableBooksForums)
        var swSupercell: SwissSwitchView? = null
        val groupRows = mutableListOf(rGpt to swGpt, rClaude to swClaude, rIg to swIg, rTg to swTg, rDisc to swDisc, rBooks to swBooks)
        if (!isReadOnly) {
            val (rSc, swSc) = makeSwitchRow(ctx, pal, "Игры Supercell (Brawl Stars)", prof.enableSupercell)
            swSupercell = swSc
            groupRows.add(rSc to swSc)
        }
        groupRows.forEachIndexed { idx, (row, sw) ->
            if (idx > 0) manualBox.addView(divider(ctx, pal))
            if (isReadOnly) {
                sw.isEnabled = false
                sw.alpha = 0.55f
                row.isEnabled = false
                row.isClickable = false
                row.isFocusable = false
                row.setOnClickListener(null)
            }
            manualBox.addView(row)
        }

        val lblDom = TextView(ctx).apply {
            text = "Свои домены (запятая, пробел или с новой строки)"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, ctx.dp(10), 0, ctx.dp(4))
        }
        val inExtra = makeInput(ctx, pal, initExtra, "example.org, news.example.org")
        val lblErr = TextView(ctx).apply {
            setTextColor(Color.parseColor(pal.danger))
            textSize = 11f
            visibility = View.GONE
            setPadding(ctx.dp(2), ctx.dp(4), 0, 0)
        }
        if (!isReadOnly) {
            manualBox.addView(lblDom)
            manualBox.addView(inExtra)
            manualBox.addView(lblErr)
        }
        manualBox.visibility = if (!isReadOnly && initAllApps) View.GONE else View.VISIBLE
        root.addView(manualBox)

        val lblHint = TextView(ctx).apply {
            text = if (isReadOnly) {
                "Настройки встроенного EU-сервера фиксированы (только просмотр). Чтобы включить режим «Все сайты» или свои домены, выберите свой сервер."
            } else {
                "Настройки сохраняются отдельно для этого сервера и применяются в режиме «Онлайн»."
            }
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, ctx.dp(8), 0, ctx.dp(10))
        }
        root.addView(lblHint)

        if (!isReadOnly) {
            val btnSave = primaryBtn(ctx, pal, "Сохранить").apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                )
                setOnClickListener {
                    val allOn = swAllApps?.checked ?: false
                    val (valid, invalid) = BrasletConfig.normalizeCustomDomains(inExtra.text.toString())
                    if (!allOn && invalid.isNotEmpty()) {
                        lblErr.text = "Некорректные домены: ${invalid.take(4).joinToString(", ")}"
                        lblErr.visibility = View.VISIBLE
                        inExtra.background = ctx.roundedBg(pal.inputBg, pal.danger, 11)
                        return@setOnClickListener
                    }
                    lblErr.visibility = View.GONE
                    savedClean = true
                    onSaved(
                        cfg.withUpdatedActiveProfileServices(
                            routeAllApps = allOn,
                            enableChatGpt = swGpt.checked,
                            enableClaude = swClaude.checked,
                            enableInstagram = swIg.checked,
                            enableTelegram = swTg.checked,
                            enableDiscordTcp = swDisc.checked,
                            enableBooksForums = swBooks.checked,
                            enableSupercell = swSupercell?.checked ?: prof.enableSupercell,
                            extraDomains = if (invalid.isEmpty()) valid else prof.extraDomains,
                        )
                    )
                }
            }
            root.addView(btnSave)
        }

        return object : SheetPage {
            override val title = "Сервисы"
            override val showBack = true
            override val view = root
            override fun hasUnsavedChanges(): Boolean {
                if (savedClean || isReadOnly) return false
                return (swAllApps?.checked ?: false) != initAllApps ||
                    inExtra.text.toString().trim() != initExtra ||
                    swGpt.checked != prof.enableChatGpt ||
                    swClaude.checked != prof.enableClaude ||
                    swIg.checked != prof.enableInstagram ||
                    swTg.checked != prof.enableTelegram ||
                    swDisc.checked != prof.enableDiscordTcp ||
                    swBooks.checked != prof.enableBooksForums ||
                    (swSupercell != null && swSupercell.checked != prof.enableSupercell)
            }
        }
    }

    fun buildRingPage(
        ctx: Context,
        cfgProvider: () -> BrasletConfig,
        palProvider: () -> UiPalette,
        phaseCtrl: RingPhaseController,
        onConfigPatched: ((BrasletConfig) -> BrasletConfig) -> Unit,
        onPreviewCreated: (SwissRingButtonView?) -> Unit,
    ): SheetPage {
        val cfg0 = cfgProvider()
        val pal0 = palProvider()
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }

        val prevRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, ctx.dp(4), 0, ctx.dp(12))
        }
        val preview = SwissRingButtonView(ctx, phaseCtrl, interactive = false).apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(92), ctx.dp(92)).apply { marginEnd = ctx.dp(14) }
        }
        val txtCol = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val lblColorName = TextView(ctx).apply {
            text = pal0.accentName
            setTextColor(Color.parseColor(pal0.text))
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
        }
        val lblColorSub = TextView(ctx).apply {
            text = "Цвет кольца"
            setTextColor(Color.parseColor(pal0.muted))
            textSize = 12f
        }
        txtCol.addView(lblColorName); txtCol.addView(lblColorSub)
        prevRow.addView(preview); prevRow.addView(txtCol)
        root.addView(prevRow)

        val swRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(12) }
        }
        val swatchViews = ArrayList<Pair<String, View>>()

        fun syncPreview(animate: Boolean = false) {
            val c = cfgProvider()
            val p = palProvider()
            lblColorName.text = p.accentName
            preview.applyAppearance(RuntimeStats.STATE_ONLINE, p, c.ringWidth, c.ringGlow, animateColor = animate)
            for ((k, v) in swatchViews) {
                val spec = BrasletConfig.paletteFor(k)
                val hex = if (p.dark) spec.darkHex else spec.lightHex
                val isSel = k == c.ringColor
                v.background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor(hex))
                    if (isSel) setStroke(ctx.dp(3), Color.parseColor(p.text))
                }
                val targetScale = if (isSel) 1.12f else 1.0f
                if (animate && !isReducedMotionEnabled(ctx)) {
                    SwissMotion.animateScale(v, targetScale, 210L, SwissMotion.EASE_OUT_BACK)
                } else {
                    v.scaleX = targetScale
                    v.scaleY = targetScale
                }
            }
        }

        for (spec in BrasletConfig.RING_PALETTES) {
            val v = View(ctx).apply {
                layoutParams = LinearLayout.LayoutParams(ctx.dp(34), ctx.dp(34)).apply {
                    marginStart = ctx.dp(8); marginEnd = ctx.dp(8)
                }
                contentDescription = "Цвет ${spec.labelRu}"
                isClickable = true
                isFocusable = true
                attachPressAnimation(this, 0.88f)
                setOnClickListener {
                    onConfigPatched { it.copy(ringColor = spec.key) }
                    syncPreview(animate = true)
                }
            }
            swRow.addView(v)
            swatchViews.add(spec.key to v)
        }
        root.addView(swRow)

        val wHdr = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val lblWT = TextView(ctx).apply {
            text = "Толщина"; setTextColor(Color.parseColor(pal0.muted)); textSize = 12.5f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lblWV = TextView(ctx).apply {
            text = "${cfg0.ringWidth} px"; setTextColor(Color.parseColor(pal0.text)); textSize = 12.5f
            typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        wHdr.addView(lblWT); wHdr.addView(lblWV)
        val sbW = SeekBar(ctx).apply {
            max = 5
            progress = (cfg0.ringWidth - 1).coerceIn(0, 5)
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(s: SeekBar?, p: Int, fromUser: Boolean) {
                    val v = p + 1
                    lblWV.text = "$v px"
                    if (fromUser) {
                        onConfigPatched { it.copy(ringWidth = v) }
                        syncPreview()
                    }
                }
                override fun onStartTrackingTouch(s: SeekBar?) {}
                override fun onStopTrackingTouch(s: SeekBar?) {}
            })
        }
        root.addView(wHdr); root.addView(sbW)

        val sHdr = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, ctx.dp(6), 0, 0)
        }
        val lblST = TextView(ctx).apply {
            text = "Скорость"; setTextColor(Color.parseColor(pal0.muted)); textSize = 12.5f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lblSV = TextView(ctx).apply {
            text = "Оборот за ${cfg0.ringPeriodSec} с"; setTextColor(Color.parseColor(pal0.text)); textSize = 12.5f
            typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        sHdr.addView(lblST); sHdr.addView(lblSV)
        val sbS = SeekBar(ctx).apply {
            max = 90
            progress = (cfg0.ringPeriodSec - 10).coerceIn(0, 90)
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(s: SeekBar?, p: Int, fromUser: Boolean) {
                    val v = p + 10
                    lblSV.text = "Оборот за $v с"
                    if (fromUser) {
                        phaseCtrl.setPeriod(v.toDouble())
                        onConfigPatched { it.copy(ringPeriodSec = v) }
                        syncPreview()
                    }
                }
                override fun onStartTrackingTouch(s: SeekBar?) {}
                override fun onStopTrackingTouch(s: SeekBar?) {}
            })
        }
        root.addView(sHdr); root.addView(sbS)
        root.addView(divider(ctx, pal0).apply { (layoutParams as LinearLayout.LayoutParams).topMargin = ctx.dp(6) })

        val (rAnim, _) = makeSwitchRow(ctx, pal0, "Анимация кольца", cfg0.ringAnimate) { on ->
            onConfigPatched { it.copy(ringAnimate = on) }
        }
        val (rGlow, _) = makeSwitchRow(ctx, pal0, "Свечение кольца", cfg0.ringGlow) { on ->
            onConfigPatched { it.copy(ringGlow = on) }
            syncPreview()
        }
        root.addView(rAnim); root.addView(divider(ctx, pal0)); root.addView(rGlow)

        syncPreview()
        onPreviewCreated(preview)

        return object : SheetPage {
            override val title = "Кольцо"
            override val showBack = true
            override val view = root
            override fun onLeaving() { onPreviewCreated(null) }
        }
    }

    fun buildDisplayPage(
        ctx: Context,
        cfg: BrasletConfig,
        pal: UiPalette,
        onConfigPatched: ((BrasletConfig) -> BrasletConfig) -> Unit,
        onAddQuickTile: (() -> Unit)? = null,
    ): SheetPage {
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val (rTheme, _) = makeSwitchRow(ctx, pal, "Светлая тема", cfg.theme == BrasletConfig.THEME_LIGHT) { light ->
            onConfigPatched { it.copy(theme = if (light) BrasletConfig.THEME_LIGHT else BrasletConfig.THEME_DARK) }
        }
        val (rTimer, _) = makeSwitchRow(ctx, pal, "Таймер сеанса", cfg.showTimer) { on ->
            onConfigPatched { it.copy(showTimer = on) }
        }
        val (rMet, _) = makeSwitchRow(ctx, pal, "Скорость и задержка", cfg.showMetrics) { on ->
            onConfigPatched { it.copy(showMetrics = on) }
        }
        root.addView(rTheme); root.addView(divider(ctx, pal))
        root.addView(rTimer); root.addView(divider(ctx, pal))
        root.addView(rMet)
        if (onAddQuickTile != null) {
            root.addView(divider(ctx, pal))
            val btnTile = secondaryBtn(ctx, pal, "Добавить плитку в шторку").apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = ctx.dp(12) }
                setOnClickListener { onAddQuickTile() }
            }
            val hintTile = TextView(ctx).apply {
                text = "Включение и выключение одним нажатием из шторки быстрых настроек"
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11.5f
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = ctx.dp(6) }
            }
            root.addView(btnTile)
            root.addView(hintTile)
        }
        return object : SheetPage {
            override val title = "Главный экран"
            override val showBack = true
            override val view = root
        }
    }

    fun buildAlertsPage(
        ctx: Context,
        cfg: BrasletConfig,
        pal: UiPalette,
        onConfigPatched: ((BrasletConfig) -> BrasletConfig) -> Unit,
        onTestToast: () -> Unit,
    ): SheetPage {
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val (rConn, _) = makeSwitchRow(ctx, pal, "Подключение", cfg.notifyConnect) { on ->
            onConfigPatched { it.copy(notifyConnect = on) }
        }
        val (rDisc, _) = makeSwitchRow(ctx, pal, "Отключение и отмена", cfg.notifyDisconnect) { on ->
            onConfigPatched { it.copy(notifyDisconnect = on) }
        }
        val (rMode, _) = makeSwitchRow(ctx, pal, "Смена режима", cfg.notifyModeChange) { on ->
            onConfigPatched { it.copy(notifyModeChange = on) }
        }
        val btnTest = primaryBtn(ctx, pal, "Проверить уведомление").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = ctx.dp(10) }
            setOnClickListener { onTestToast() }
        }
        root.addView(rConn); root.addView(divider(ctx, pal))
        root.addView(rDisc); root.addView(divider(ctx, pal))
        root.addView(rMode); root.addView(btnTest)
        return object : SheetPage {
            override val title = "Уведомления"
            override val showBack = true
            override val view = root
        }
    }

    fun buildAboutPage(
        ctx: Context,
        cfg: BrasletConfig,
        pal: UiPalette,
        currentVersion: String,
        onCheckUpdates: () -> Unit,
        onBetaChanged: (Boolean) -> Unit,
        onDebugChanged: (Boolean) -> Unit,
    ): SheetPage {
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val top = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, ctx.dp(4), 0, ctx.dp(8))
        }
        val tApp = TextView(ctx).apply {
            text = "QUIC-Браслет"
            setTextColor(Color.parseColor(pal.text))
            textSize = 14f
            setTypeface(null, Typeface.BOLD)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val tVer = TextView(ctx).apply {
            text = "v$currentVersion · GitHub Releases"
            setTextColor(Color.parseColor(pal.text))
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        top.addView(tApp); top.addView(tVer)
        val desc = TextView(ctx).apply {
            text = "Обновление проверяет SHA-256 по SHA256SUMS.txt, имя пакета и подпись сборки перед установкой."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 12f
            setPadding(0, 0, 0, ctx.dp(8))
        }
        val btnUpd = primaryBtn(
            ctx,
            pal,
            if (cfg.betaUpdates) "Проверить тестовые обновления" else "Проверить обновления"
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = ctx.dp(8) }
            setOnClickListener { onCheckUpdates() }
        }
        val (rBeta, _) = makeSwitchRow(ctx, pal, "Тестовые обновления (Beta)", cfg.betaUpdates) { on ->
            btnUpd.text = if (on) "Проверить тестовые обновления" else "Проверить обновления"
            onBetaChanged(on)
        }
        val betaHint = TextView(ctx).apply {
            text = "Ранний доступ к тестовым сборкам перед общим релизом."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, 0, 0, ctx.dp(8))
        }
        val (rDev, _) = makeSwitchRow(ctx, pal, "Режим разработки (DEV)", cfg.debugMode, onDebugChanged)
        root.addView(top); root.addView(desc); root.addView(divider(ctx, pal))
        root.addView(rBeta); root.addView(betaHint); root.addView(divider(ctx, pal))
        root.addView(rDev); root.addView(btnUpd)
        return object : SheetPage {
            override val title = "О приложении"
            override val showBack = true
            override val view = root
        }
    }

    fun buildConsolePage(
        ctx: Context,
        pal: UiPalette,
        onToast: (String) -> Unit,
    ): SheetPage {
        var activeCat = "all"
        var lastRev = -1L
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }

        val inSearch = makeInput(ctx, pal, "", "Поиск по журналу").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(8) }
        }
        root.addView(inSearch)

        val filterRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(8) }
        }
        val filterBtns = LinkedHashMap<String, TextView>()
        val cats = listOf("all" to "Все", "info" to "Инфо", "success" to "Успех", "warn" to "Вним.", "error" to "Ошибки")

        val listScroll = ScrollView(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ctx.dp(240))
        }
        val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        listScroll.addView(listBox)

        val lblCount = TextView(ctx).apply {
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11f
            typeface = Typeface.MONOSPACE
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        fun styleFilters() {
            for ((k, tv) in filterBtns) {
                val sel = k == activeCat
                tv.background = if (sel) ctx.roundedBg(pal.primaryBg, null, 9, 0) else null
                tv.setTextColor(Color.parseColor(if (sel) pal.primaryText else pal.muted))
            }
        }

        fun reload(preserveScroll: Boolean) {
            val prevY = listScroll.scrollY
            val entries = RuntimeStats.getFilteredEntries(activeCat, inSearch.text.toString())
            val visible = entries.takeLast(120).reversed()
            listBox.removeAllViews()
            if (visible.isEmpty()) {
                listBox.addView(TextView(ctx).apply {
                    text = "Событий нет"
                    gravity = Gravity.CENTER
                    setTextColor(Color.parseColor(pal.muted))
                    setPadding(0, ctx.dp(24), 0, ctx.dp(24))
                })
            } else {
                visible.forEachIndexed { idx, e ->
                    if (idx > 0) listBox.addView(divider(ctx, pal))
                    val item = LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(ctx.dp(2), ctx.dp(7), ctx.dp(2), ctx.dp(7))
                    }
                    val r1 = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
                    val tTs = TextView(ctx).apply {
                        text = e.ts
                        textSize = 11f
                        typeface = Typeface.MONOSPACE
                        setTextColor(Color.parseColor(pal.muted))
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    }
                    val catHex = when (e.category) {
                        LogCategory.SUCCESS -> pal.accent
                        LogCategory.WARN -> pal.warn
                        LogCategory.ERROR -> pal.danger
                        LogCategory.INFO -> pal.info
                    }
                    val tCat = TextView(ctx).apply {
                        text = e.category.labelRu
                        textSize = 11f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(Color.parseColor(catHex))
                    }
                    r1.addView(tTs); r1.addView(tCat)
                    val tMsg = TextView(ctx).apply {
                        text = e.text
                        textSize = 12.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(Color.parseColor(pal.text))
                    }
                    item.addView(r1); item.addView(tMsg)
                    listBox.addView(item)
                }
            }
            lblCount.text = "Показано ${visible.size} из ${entries.size}"
            lastRev = RuntimeStats.logRevision.get()
            if (preserveScroll && prevY > 0) {
                listScroll.post { listScroll.scrollTo(0, prevY) }
            }
        }

        for ((k, label) in cats) {
            val tv = TextView(ctx).apply {
                text = label
                textSize = 11.5f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                setPadding(ctx.dp(6), ctx.dp(7), ctx.dp(6), ctx.dp(7))
                isClickable = true
                isFocusable = true
                attachPressAnimation(this, 0.92f)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    if (activeCat != k) {
                        activeCat = k
                        styleFilters()
                        reload(preserveScroll = false)
                        if (!isReducedMotionEnabled(ctx)) {
                            listBox.animate().cancel()
                            listBox.alpha = 0.45f
                            listBox.animate().alpha(1f).setDuration(160L).setInterpolator(SwissMotion.EASE_OUT_EXPO).start()
                        }
                    }
                }
            }
            filterBtns[k] = tv
            filterRow.addView(tv)
        }
        root.addView(filterRow)
        root.addView(listScroll)

        inSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                reload(preserveScroll = false)
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        val foot = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, ctx.dp(8), 0, 0)
        }
        val btnCopy = secondaryBtn(ctx, pal, "Копировать").apply {
            setPadding(ctx.dp(10), ctx.dp(7), ctx.dp(10), ctx.dp(7))
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { marginEnd = ctx.dp(6) }
            setOnClickListener {
                val txt = RuntimeStats.getFilteredEntries(activeCat, inSearch.text.toString())
                    .joinToString("\n") { "[${it.ts}] [${it.category.labelRu}] ${it.text}" }
                val cm = ctx.getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Log", txt))
                onToast("Скопировано строк: ${if (txt.isEmpty()) 0 else txt.lines().size}")
            }
        }
        val btnClear = secondaryBtn(ctx, pal, "Очистить").apply {
            setPadding(ctx.dp(10), ctx.dp(7), ctx.dp(10), ctx.dp(7))
            textSize = 12f
            setOnClickListener {
                RuntimeStats.clearLogs()
                reload(preserveScroll = false)
            }
        }
        foot.addView(lblCount); foot.addView(btnCopy); foot.addView(btnClear)
        root.addView(foot)

        styleFilters()
        reload(preserveScroll = false)

        return object : SheetPage {
            override val title = "Консоль"
            override val showBack = false
            override val view = root
            override fun refreshLive() {
                if (RuntimeStats.logRevision.get() != lastRev) {
                    reload(preserveScroll = true)
                }
            }
        }
    }

    fun buildStatsPage(
        ctx: Context,
        cfgProvider: () -> BrasletConfig,
        pal: UiPalette,
        currentVersion: String,
        onCheckUpdates: () -> Unit,
    ): SheetPage {
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val mainHandler = Handler(Looper.getMainLooper())
        val inFlight = AtomicBoolean(false)
        var expanded = false

        val statusCard = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = ctx.roundedBg(pal.inputBg, pal.border, 14)
            setPadding(ctx.dp(12), ctx.dp(8), ctx.dp(12), ctx.dp(8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(10) }
        }

        fun kvRow(parent: LinearLayout, label: String): TextView {
            val r = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, ctx.dp(5), 0, ctx.dp(5))
            }
            val k = TextView(ctx).apply {
                text = label
                setTextColor(Color.parseColor(pal.muted))
                textSize = 12.5f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val v = TextView(ctx).apply {
                text = "-"
                setTextColor(Color.parseColor(pal.text))
                textSize = 12.5f
                typeface = Typeface.MONOSPACE
                setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }
            r.addView(k); r.addView(v)
            parent.addView(r)
            return v
        }

        val vMode = kvRow(statusCard, "Состояние")
        statusCard.addView(divider(ctx, pal))
        val vEngine = kvRow(statusCard, "Движок")
        statusCard.addView(divider(ctx, pal))
        val vBypass = kvRow(statusCard, "Обход (TCP / QUIC-откат)")
        statusCard.addView(divider(ctx, pal))
        val vTime = kvRow(statusCard, "Сеанс / Задержка")
        root.addView(statusCard)

        val btnRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(10) }
        }
        val btnRun = primaryBtn(ctx, pal, "Запустить диагностику").apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnCopy = secondaryBtn(ctx, pal, "Копировать").apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginStart = ctx.dp(8) }
        }
        btnRow.addView(btnRun); btnRow.addView(btnCopy)
        root.addView(btnRow)

        val resultsBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val adviceBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        root.addView(resultsBox)
        root.addView(adviceBox)

        root.addView(divider(ctx, pal))
        val vRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(ctx.dp(2), ctx.dp(10), ctx.dp(2), 0)
        }
        val lblVer = TextView(ctx).apply {
            text = "Версия v$currentVersion"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 12f
            typeface = Typeface.MONOSPACE
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val btnUpd = TextView(ctx).apply {
            text = "Проверить обновления"
            setTextColor(Color.parseColor(pal.accent))
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setPadding(ctx.dp(6), ctx.dp(4), ctx.dp(2), ctx.dp(4))
            isClickable = true
            isFocusable = true
            attachPressAnimation(this, 0.94f)
            setOnClickListener { onCheckUpdates() }
        }
        vRow.addView(lblVer); vRow.addView(btnUpd)
        root.addView(vRow)

        fun colorForLevel(lvl: String): Int = when (lvl) {
            "ok" -> Color.parseColor(pal.accent)
            "fail" -> Color.parseColor(pal.danger)
            else -> Color.parseColor("#E5A93C")
        }

        fun renderReport(rep: DiagnosticsReport?) {
            resultsBox.removeAllViews()
            adviceBox.removeAllViews()
            if (rep == null) {
                btnCopy.visibility = View.GONE
                resultsBox.addView(TextView(ctx).apply {
                    text = "Нажмите «Запустить диагностику», чтобы проверить DNS, YouTube, Discord, Telegram, Instagram и системные конфликты (прокси, Частный DNS)."
                    setTextColor(Color.parseColor(pal.muted))
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setPadding(ctx.dp(4), ctx.dp(8), ctx.dp(4), ctx.dp(12))
                })
                return
            }
            btnCopy.visibility = View.VISIBLE
            val card = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                background = ctx.roundedBg(pal.inputBg, pal.border, 14)
                setPadding(ctx.dp(12), ctx.dp(8), ctx.dp(12), ctx.dp(8))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = ctx.dp(8) }
            }
            val head = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, 0, 0, ctx.dp(4))
            }
            head.addView(TextView(ctx).apply {
                text = "ПРОВЕРКА СЕРВИСОВ"
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11f
                setTypeface(null, Typeface.BOLD)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            head.addView(TextView(ctx).apply {
                text = rep.checkedAt
                setTextColor(Color.parseColor(pal.muted))
                textSize = 11f
                typeface = Typeface.MONOSPACE
            })
            card.addView(head)

            val primaryCount = 6
            val shownItems = if (expanded) rep.items else rep.items.take(primaryCount)
            val hiddenItems = if (rep.items.size > primaryCount) rep.items.drop(primaryCount) else emptyList()
            val hiddenFails = hiddenItems.count { it.status == "fail" }

            shownItems.forEachIndexed { idx, it ->
                if (idx > 0) card.addView(divider(ctx, pal))
                val r = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, ctx.dp(5), 0, ctx.dp(5))
                }
                r.addView(TextView(ctx).apply {
                    text = it.label
                    setTextColor(Color.parseColor(pal.text))
                    textSize = 12.5f
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
                r.addView(TextView(ctx).apply {
                    text = it.detail
                    setTextColor(colorForLevel(it.status))
                    textSize = 12f
                    typeface = Typeface.MONOSPACE
                    setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
                })
                card.addView(r)
            }
            if (hiddenItems.isNotEmpty()) {
                card.addView(divider(ctx, pal))
                val moreText = when {
                    expanded -> "Скрыть дополнительные"
                    hiddenFails > 0 -> "Ещё сервисы (${hiddenItems.size}, ошибок: $hiddenFails)"
                    else -> "Ещё сервисы (${hiddenItems.size})"
                }
                val btnMore = TextView(ctx).apply {
                    text = moreText
                    setTextColor(Color.parseColor(pal.accent))
                    textSize = 12.5f
                    setTypeface(null, Typeface.BOLD)
                    gravity = Gravity.CENTER
                    setPadding(0, ctx.dp(8), 0, ctx.dp(4))
                    isClickable = true
                    isFocusable = true
                    attachPressAnimation(this, 0.96f)
                    setOnClickListener {
                        expanded = !expanded
                        renderReport(rep)
                    }
                }
                card.addView(btnMore)
            }
            resultsBox.addView(card)

            for (adv in rep.advice) {
                val tv = TextView(ctx).apply {
                    text = adv.text
                    setTextColor(Color.parseColor(pal.text))
                    textSize = 12f
                    background = ctx.roundedBg(pal.inputBg, pal.border, 10)
                    setPadding(ctx.dp(10), ctx.dp(8), ctx.dp(10), ctx.dp(8))
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = ctx.dp(6) }
                }
                adviceBox.addView(tv)
            }
        }

        btnRun.setOnClickListener {
            if (!inFlight.compareAndSet(false, true)) return@setOnClickListener
            btnRun.isEnabled = false
            btnRun.text = "Проверяю провайдера..."
            val cfgNow = cfgProvider()
            Thread {
                val rep = try {
                    DiagnosticsRunner.run(ctx.applicationContext, cfgNow, currentVersion)
                } finally {
                    inFlight.set(false)
                }
                mainHandler.post {
                    btnRun.isEnabled = true
                    btnRun.text = "Запустить диагностику"
                    renderReport(rep)
                }
            }.start()
        }

        btnCopy.setOnClickListener {
            val txt = DiagnosticsRunner.lastReport?.copyText ?: return@setOnClickListener
            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Diagnostics", txt))
            Toast.makeText(ctx, "Отчёт диагностики скопирован", Toast.LENGTH_SHORT).show()
        }

        fun refresh() {
            val cfg = cfgProvider()
            val isAct = RuntimeStats.isActiveState()
            val modeIsOnline = if (isAct) RuntimeStats.state == RuntimeStats.STATE_ONLINE else cfg.mode == BrasletConfig.MODE_ONLINE
            vMode.text = if (isAct) (if (modeIsOnline) "Онлайн (активно)" else "Локальный (активно)") else "Не подключено"
            vMode.setTextColor(Color.parseColor(if (isAct) pal.accent else pal.muted))
            val evoCnt = cfg.evoRecipes.size
            vEngine.text = if (isAct) {
                if (evoCnt > 0) "VpnService + Evo ($evoCnt)" else "VpnService + SPLIT_0300_0304"
            } else {
                "Остановлен"
            }
            vBypass.text = "${RuntimeStats.localTcpSplits.get()} / ${RuntimeStats.quicFallbacks.get()}"
            val lat = RuntimeStats.lastLatencyMs.get().let { if (isAct && it >= 0L) it else null }
            vTime.text = "${RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())} | ${UiFormatters.formatLatencyMs(lat)}"
        }

        renderReport(DiagnosticsRunner.lastReport)
        refresh()
        return object : SheetPage {
            override val title = "Диагностика"
            override val showBack = false
            override val view = root
            override fun refreshLive() { refresh() }
        }
    }

    fun buildEvoPage(
        ctx: Context,
        handler: Handler,
        cfgProvider: () -> BrasletConfig,
        pal: UiPalette,
        onConfigPatched: ((BrasletConfig) -> BrasletConfig) -> Unit,
        onToast: (String) -> Unit,
    ): SheetPage {
        val cfg0 = cfgProvider()
        val root = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        var selectedFamily = EvoStrategyFinder.TARGET_FAMILIES[0].id
        val runReqId = AtomicInteger(0)
        var activeCancel: AtomicBoolean? = null

        val desc = TextView(ctx).apply {
            text = "Автоподбор обхода DPI за 2-5 с без перезапуска VPN. Рецепты evo1 сохраняются по семействам."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 12f
            setPadding(0, 0, 0, ctx.dp(6))
        }
        root.addView(desc)

        val (rDnsIgn, _) = makeSwitchRow(ctx, pal, "Аварийный DNS-Ignition", cfg0.dnsIgnitionEnabled) { on ->
            onConfigPatched { it.copy(dnsIgnitionEnabled = on) }
        }
        val (rGeoSticky, _) = makeSwitchRow(ctx, pal, "Cloudflare Geo-Sticky и Anycast", cfg0.cfGeoStickyEnabled) { on ->
            onConfigPatched { it.copy(cfGeoStickyEnabled = on) }
        }
        root.addView(rDnsIgn)
        root.addView(divider(ctx, pal))
        root.addView(rGeoSticky)
        root.addView(TextView(ctx).apply {
            text = "DNS-Ignition запускает QUIC через DNS TXT при блокировке сервера. Geo-Sticky включает HTTP/3 для claude.ai и OpenAI."
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, 0, 0, ctx.dp(8))
        })
        root.addView(divider(ctx, pal))

        val lblFam = TextView(ctx).apply {
            text = "Семейство для подбора и рецепта"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, ctx.dp(10), 0, ctx.dp(6))
        }
        root.addView(lblFam)

        val famRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(10) }
        }
        val famBtns = LinkedHashMap<String, TextView>()
        val inRecipe = makeInput(
            ctx,
            pal,
            cfg0.resolveEvoRecipe(selectedFamily) ?: "",
            "evo1:0300/0304:tls_1w:sni_mid:0ms:none",
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(8) }
        }

        val lblStatus = TextView(ctx).apply {
            textSize = 12f
            setTextColor(Color.parseColor(pal.muted))
            setPadding(ctx.dp(2), ctx.dp(4), ctx.dp(2), ctx.dp(8))
            text = "Готово к проверке. Для точного подбора отключите сторонние прокси."
        }
        val lblSavedSummary = TextView(ctx).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor(pal.muted))
            background = ctx.roundedBg(pal.inputBg, pal.border, 11)
            setPadding(ctx.dp(10), ctx.dp(8), ctx.dp(10), ctx.dp(8))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = ctx.dp(10) }
        }

        fun refreshSavedSummary() {
            val recipes = cfgProvider().evoRecipes
            if (recipes.isEmpty()) {
                lblSavedSummary.text = "Сохраненные рецепты: нет"
            } else {
                lblSavedSummary.text = recipes.entries.joinToString("\n") { (k, v) -> "$k: $v" }
            }
        }

        fun styleFamilyButtons() {
            for ((fid, tv) in famBtns) {
                val sel = fid == selectedFamily
                tv.background = ctx.roundedBg(
                    if (sel) pal.primaryBg else pal.surfaceAlt,
                    if (sel) null else pal.border,
                    9,
                    if (sel) 0 else 1,
                )
                tv.setTextColor(Color.parseColor(if (sel) pal.primaryText else pal.text))
            }
        }

        for (fam in EvoStrategyFinder.TARGET_FAMILIES) {
            val shortLabel = when (fam.id) {
                "youtube" -> "YouTube"
                "meta" -> "Meta"
                "discord" -> "Discord"
                else -> "ECH"
            }
            val tv = TextView(ctx).apply {
                text = shortLabel
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                gravity = Gravity.CENTER
                setPadding(ctx.dp(6), ctx.dp(8), ctx.dp(6), ctx.dp(8))
                isClickable = true
                isFocusable = true
                attachPressAnimation(this, 0.94f)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = ctx.dp(4)
                }
                setOnClickListener {
                    if (selectedFamily != fam.id) {
                        selectedFamily = fam.id
                        styleFamilyButtons()
                        inRecipe.setText(cfgProvider().resolveEvoRecipe(selectedFamily) ?: "")
                        inRecipe.setSelection(inRecipe.text?.length ?: 0)
                        inRecipe.background = ctx.roundedBg(pal.inputBg, pal.border, 11)
                    }
                }
            }
            famBtns[fam.id] = tv
            famRow.addView(tv)
        }
        root.addView(famRow)
        styleFamilyButtons()

        val btnTune = primaryBtn(ctx, pal, "Запустить автоподбор").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(4) }
        }
        root.addView(btnTune)
        root.addView(lblStatus)

        fun cancelTune() {
            runReqId.incrementAndGet()
            activeCancel?.set(true)
            activeCancel = null
            btnTune.text = "Запустить автоподбор"
        }

        btnTune.setOnClickListener {
            if (activeCancel != null) {
                cancelTune()
                lblStatus.setTextColor(Color.parseColor(pal.muted))
                lblStatus.text = "Подбор отменен."
                return@setOnClickListener
            }
            val famId = selectedFamily
            val myId = runReqId.incrementAndGet()
            val cf = AtomicBoolean(false)
            activeCancel = cf
            btnTune.text = "Отмена"
            lblStatus.setTextColor(Color.parseColor(pal.warn))
            lblStatus.text = "Запуск подбора для $famId..."
            Thread({
                val res = EvoStrategyFinder.discover(
                    familyId = famId,
                    cancelFlag = cf,
                    onProgress = { msg ->
                        handler.post {
                            if (runReqId.get() == myId) {
                                lblStatus.text = msg
                            }
                        }
                    },
                )
                handler.post {
                    if (runReqId.get() != myId) return@post
                    activeCancel = null
                    btnTune.text = "Запустить автоподбор"
                    when (res.status) {
                        "NOT_BLOCKED" -> {
                            lblStatus.setTextColor(Color.parseColor(pal.accent))
                            lblStatus.text = "NOT_BLOCKED: ${res.host} открыт напрямую (${res.bodyBytes / 1024} КБ за ${res.ms} мс)"
                            inRecipe.setText(res.bestCode)
                            if (res.canAutoSave()) {
                                onConfigPatched { it.withEvoRecipe(famId, res.bestCode) }
                                refreshSavedSummary()
                            }
                        }
                        "IP_BLOCKED" -> {
                            lblStatus.setTextColor(Color.parseColor(pal.danger))
                            lblStatus.text = "IP_BLOCKED: ${res.host} (${res.resolvedIp}) недоступен. Переключитесь в Онлайн."
                        }
                        "PASS" -> {
                            val vTxt = if (res.verified2Of2) "2/2 OK" else "1/2"
                            lblStatus.setTextColor(Color.parseColor(pal.accent))
                            lblStatus.text = "PASS ($vTxt, ${res.score} б., ${res.bodyBytes / 1024} КБ, ${res.ms} мс): ${res.bestCode}"
                            if (res.bestCode.isNotEmpty()) {
                                inRecipe.setText(res.bestCode)
                                if (res.canAutoSave()) {
                                    onConfigPatched { it.withEvoRecipe(famId, res.bestCode) }
                                    refreshSavedSummary()
                                    onToast("Рецепт $famId сохранен")
                                }
                            }
                        }
                        "UNVERIFIED" -> {
                            lblStatus.setTextColor(Color.parseColor(pal.warn))
                            lblStatus.text = "1/2: стратегия не прошла контрольную проверку (${res.bestCode})"
                            if (res.bestCode.isNotEmpty()) {
                                inRecipe.setText(res.bestCode)
                            }
                        }
                        "THROTTLE_16KB" -> {
                            lblStatus.setTextColor(Color.parseColor(pal.warn))
                            lblStatus.text = "THROTTLE_16KB: обнаружено ограничение 16 КБ (${res.ms} мс). Используйте Онлайн."
                        }
                        "CANCELLED" -> {
                            lblStatus.setTextColor(Color.parseColor(pal.muted))
                            lblStatus.text = "Подбор отменен."
                        }
                        else -> {
                            lblStatus.setTextColor(Color.parseColor(pal.danger))
                            lblStatus.text = "Не удалось подобрать рабочую стратегию (${res.details})."
                        }
                    }
                }
            }, "evo-discover-$famId").apply { isDaemon = true }.start()
        }

        root.addView(divider(ctx, pal))
        root.addView(TextView(ctx).apply {
            text = "Код рецепта evo1:... (импорт и экспорт)"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 11.5f
            setPadding(0, ctx.dp(10), 0, ctx.dp(4))
        })
        root.addView(inRecipe)

        val actRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val btnCopy = secondaryBtn(ctx, pal, "Копировать").apply {
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(4) }
            setOnClickListener {
                val code = inRecipe.text.toString().trim()
                if (code.isEmpty()) {
                    onToast("Поле рецепта пустое")
                    return@setOnClickListener
                }
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("QuicBraslet Evo Recipe", code))
                onToast("Рецепт скопирован")
            }
        }
        val btnPaste = secondaryBtn(ctx, pal, "Вставить").apply {
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = ctx.dp(2); marginEnd = ctx.dp(4)
            }
            setOnClickListener {
                val clip = try {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim() ?: ""
                } catch (_: Throwable) {
                    ""
                }
                if (clip.isEmpty()) {
                    onToast("Буфер обмена пуст")
                } else {
                    inRecipe.setText(clip)
                    inRecipe.setSelection(clip.length)
                }
            }
        }
        val btnSaveRecipe = primaryBtn(ctx, pal, "Применить").apply {
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = ctx.dp(2) }
            setOnClickListener {
                val raw = inRecipe.text.toString().trim()
                if (raw.isEmpty()) {
                    inRecipe.background = ctx.roundedBg(pal.inputBg, pal.border, 11)
                    onConfigPatched { it.withEvoRecipe(selectedFamily, "") }
                    refreshSavedSummary()
                    onToast("Рецепт $selectedFamily очищен")
                    return@setOnClickListener
                }
                val parsed = EvoStrategyFinder.parseEvoCode(raw)
                if (parsed == null) {
                    inRecipe.background = ctx.roundedBg(pal.inputBg, pal.danger, 11)
                    lblStatus.setTextColor(Color.parseColor(pal.danger))
                    lblStatus.text = "Неверный формат рецепта evo1:..."
                    return@setOnClickListener
                }
                val canonical = parsed.code()
                inRecipe.background = ctx.roundedBg(pal.inputBg, pal.border, 11)
                inRecipe.setText(canonical)
                inRecipe.setSelection(canonical.length)
                onConfigPatched { it.withEvoRecipe(selectedFamily, canonical) }
                refreshSavedSummary()
                lblStatus.setTextColor(Color.parseColor(pal.accent))
                lblStatus.text = "Применен рецепт: $canonical"
                onToast("Рецепт сохранен")
            }
        }
        actRow.addView(btnCopy); actRow.addView(btnPaste); actRow.addView(btnSaveRecipe)
        root.addView(actRow)
        root.addView(lblSavedSummary)
        refreshSavedSummary()

        return object : SheetPage {
            override val title = "Автоподбор Evo"
            override val showBack = true
            override val view = root
            override fun onLeaving() { cancelTune() }
        }
    }
}
