package com.quicbraslet.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.quicbraslet.android.core.BrasletConfig
import com.quicbraslet.android.core.DomainRouter
import com.quicbraslet.android.core.HelperRelayClient
import com.quicbraslet.android.core.LogCategory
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
) {
    val overlayRoot: FrameLayout
    private val backdrop: View
    private val card: LinearLayout
    private val btnBack: SwissIconView
    private val lblTitle: TextView
    private val btnClose: SwissIconView
    private val scroll: ScrollView
    private val stack = ArrayList<SheetPage>()
    private var pal: UiPalette = uiPaletteFor(BrasletConfig.THEME_DARK, "emerald")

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

        card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(16), context.dp(14), context.dp(16), context.dp(16))
            isClickable = true
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM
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
            attachPressAnimation(this, 0.88f)
            setOnClickListener { requestClose() }
        }
        hdr.addView(btnBack)
        hdr.addView(lblTitle)
        hdr.addView(btnClose)
        card.addView(hdr)

        scroll = ScrollView(context).apply {
            isFillViewport = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        card.addView(scroll)
        overlayRoot.addView(card)
        applyPalette(pal)
    }

    fun isOpen(): Boolean = overlayRoot.visibility == View.VISIBLE && stack.isNotEmpty()

    fun currentPage(): SheetPage? = stack.lastOrNull()

    fun applyBottomInset(bottomPx: Int, maxHeightPx: Int) {
        card.setPadding(context.dp(16), context.dp(14), context.dp(16), context.dp(16) + bottomPx)
        val lp = scroll.layoutParams
        val maxScroll = (maxHeightPx * 0.72f).toInt().coerceAtLeast(context.dp(220))
        if (lp.height != ViewGroup.LayoutParams.WRAP_CONTENT) {
            lp.height = ViewGroup.LayoutParams.WRAP_CONTENT
            scroll.layoutParams = lp
        }
        scroll.post {
            if (scroll.height > maxScroll) {
                scroll.layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, maxScroll
                )
            }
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
        clearStack()
        pushPage(page)
        overlayRoot.visibility = View.VISIBLE
        card.translationY = context.dp(40).toFloat()
        card.alpha = 0f
        card.animate().translationY(0f).alpha(1f).setDuration(190L).start()
    }

    fun pushPage(page: SheetPage) {
        currentPage()?.onLeaving()
        stack.add(page)
        mountTop()
    }

    fun replaceTop(page: SheetPage) {
        if (stack.isNotEmpty()) {
            stack.removeAt(stack.size - 1).onLeaving()
        }
        stack.add(page)
        mountTop()
    }

    private fun mountTop() {
        val top = currentPage()
        if (top == null) {
            forceClose()
            return
        }
        lblTitle.text = top.title
        btnBack.visibility = if (stack.size > 1 || top.showBack) View.VISIBLE else View.GONE
        scroll.removeAllViews()
        scroll.layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )
        scroll.addView(top.view)
        scroll.scrollTo(0, 0)
    }

    private fun confirmDiscardIfDirty(onProceed: () -> Unit) {
        val top = currentPage()
        if (top == null || !top.hasUnsavedChanges()) {
            onProceed()
            return
        }
        AlertDialog.Builder(context)
            .setTitle("Несохранённые изменения")
            .setMessage("Есть несохранённые изменения. Закрыть без сохранения?")
            .setNegativeButton("Остаться", null)
            .setPositiveButton("Закрыть") { _, _ -> onProceed() }
            .show()
    }

    fun requestBack() {
        confirmDiscardIfDirty {
            if (stack.size > 1) {
                stack.removeAt(stack.size - 1).onLeaving()
                mountTop()
            } else {
                forceClose()
            }
        }
    }

    fun requestClose() {
        confirmDiscardIfDirty { forceClose() }
    }

    fun forceClose() {
        clearStack()
        overlayRoot.visibility = View.GONE
        onClosed()
    }

    private fun clearStack() {
        scroll.removeAllViews()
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
            Triple("ring", "ring", "Кольцо" to "Цвет, толщина, скорость"),
            Triple("display", "display", "Главный экран" to "Тема, таймер, показатели"),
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
        val btnAdd = SwissIconView(ctx, "plus").apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(34), ctx.dp(34))
            contentDescription = "Добавить профиль"
            isClickable = true
            setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.text, "plus")
            attachPressAnimation(this, 0.88f)
        }
        topRow.addView(lblHdr); topRow.addView(btnAdd)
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

        fun updateSelectionUi() {
            for ((pid, card, dot) in cardViews) {
                val sel = pid == selectedId
                card.background = ctx.roundedBg(if (sel) pal.surfaceAlt else pal.inputBg, if (sel) pal.accent else pal.border, 13)
                dot.background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(if (sel) Color.parseColor(pal.accent) else Color.TRANSPARENT)
                    setStroke(ctx.dp(2), Color.parseColor(if (sel) pal.accent else pal.muted))
                }
            }
            val prof = cfg.getProfile(selectedId)
            val sameSaved = selectedId == cfg.activeProfileId
            val sameRunning = runningProfileId == null || runningProfileId == selectedId
            val canApply = prof != null && prof.isValid() && !(sameSaved && sameRunning)
            btnApply.isEnabled = canApply
            btnApply.alpha = if (canApply) 1f else 0.45f
            btnApply.text = if (sameSaved && sameRunning) "Выбран" else "Применить"
        }

        for (prof in cfg.profiles) {
            val card = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(ctx.dp(12), ctx.dp(11), ctx.dp(10), ctx.dp(11))
                isClickable = true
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
                    updateSelectionUi()
                }
            }
            listWrap.addView(card)
            cardViews.add(Triple(prof.id, card, dot))
        }
        updateSelectionUi()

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
                lblStatus.text = "Профиль заполнен некорректно — открой редактирование."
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
        val initEu = editing?.euEndpoint ?: ""
        val initMsk = editing?.mskEndpoint ?: ""
        val initTls = editing?.useTls ?: true
        val existingTok = editing?.token ?: ""
        var tokenVisible = false
        var savedClean = false
        val probeReqId = AtomicInteger(0)
        var activeCancel: AtomicBoolean? = null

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

        val inName = makeInput(ctx, pal, initName, "Например, Дом или Берлин")
        val inEu = makeInput(ctx, pal, initEu, "helper.example.org:8443")
        val inMsk = makeInput(ctx, pal, initMsk, "anycast.example.org:8443 (опционально)")
        val inTok = makeInput(
            ctx, pal, "",
            if (editing != null) "Оставь пустым, чтобы сохранить текущий" else "От 8 символов без пробелов",
            password = true
        ).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = ctx.dp(6) }
        }
        val btnEye = SwissIconView(ctx, "eye").apply {
            layoutParams = LinearLayout.LayoutParams(ctx.dp(38), ctx.dp(38))
            contentDescription = "Показать или скрыть токен"
            isClickable = true
            setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, "eye")
            attachPressAnimation(this, 0.90f)
        }
        val tokWrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(inTok); addView(btnEye)
        }

        addField("Название профиля", "name", inName)
        addField("Основной сервер", "euEndpoint", inEu)
        addField("Доп. сервер (Google Anycast, опционально)", "mskEndpoint", inMsk)
        addField("Токен доступа", "token", tokWrap)

        root.addView(divider(ctx, pal).apply {
            (layoutParams as LinearLayout.LayoutParams).topMargin = ctx.dp(8)
        })
        val (tlsRow, swTls) = makeSwitchRow(ctx, pal, "Шифрование TLS", initTls)
        root.addView(tlsRow)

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
                setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 11), pal.danger, "trash")
                attachPressAnimation(this, 0.90f)
                setOnClickListener {
                    val extra = if (cfg.activeProfileId == editing.id) "\nАктивный профиль переключится на «Встроенный EU»." else ""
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
                        .show()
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

        fun cancelProbe() {
            probeReqId.incrementAndGet()
            activeCancel?.set(true)
            activeCancel = null
            btnProbe.text = "Проверить"
        }

        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                cancelProbe()
                lblProbe.text = ""
            }
            override fun afterTextChanged(s: Editable?) {}
        }
        inName.addTextChangedListener(watcher)
        inEu.addTextChangedListener(watcher)
        inMsk.addTextChangedListener(watcher)
        inTok.addTextChangedListener(watcher)

        btnEye.setOnClickListener {
            tokenVisible = !tokenVisible
            inTok.inputType = if (tokenVisible) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            inTok.setSelection(inTok.text?.length ?: 0)
            btnEye.setIconStyle(ctx.roundedBg(pal.surfaceAlt, pal.border, 10), pal.muted, if (tokenVisible) "eye_off" else "eye")
        }

        fun validate(): Map<String, String> {
            val errs = BrasletConfig.validateProfileDraft(
                name = inName.text.toString(),
                euRaw = inEu.text.toString(),
                mskRaw = inMsk.text.toString(),
                tokenInput = inTok.text.toString(),
                existingProfiles = cfg.profiles,
                editingId = editing?.id,
                existingToken = existingTok,
                builtin = editing?.builtin == true,
            )
            for ((k, tv) in errViews) {
                val msg = errs[k]
                tv.text = msg ?: ""
                tv.visibility = if (msg != null) View.VISIBLE else View.GONE
            }
            inName.background = ctx.roundedBg(pal.inputBg, if ("name" in errs) pal.danger else pal.border, 11)
            inEu.background = ctx.roundedBg(pal.inputBg, if ("euEndpoint" in errs) pal.danger else pal.border, 11)
            inMsk.background = ctx.roundedBg(pal.inputBg, if ("mskEndpoint" in errs) pal.danger else pal.border, 11)
            inTok.background = ctx.roundedBg(pal.inputBg, if ("token" in errs) pal.danger else pal.border, 11)
            return errs
        }

        btnProbe.setOnClickListener {
            if (activeCancel != null) {
                cancelProbe()
                lblProbe.setTextColor(Color.parseColor(pal.muted))
                lblProbe.text = "Проверка отменена."
                return@setOnClickListener
            }
            val errs = validate()
            if ("euEndpoint" in errs || "token" in errs) return@setOnClickListener
            val ep = DomainRouter.parseEndpoint(inEu.text.toString()) ?: return@setOnClickListener
            val tok = inTok.text.toString().trim().ifEmpty { existingTok }
            val isPub = BrasletConfig.isPublicEndpointAndToken(inEu.text.toString(), tok)
            val useTls = if (isPub) true else swTls.checked
            val pins = if (isPub) BrasletConfig.PUBLIC_EU_SPKI_PINS else emptyList()
            val myId = probeReqId.incrementAndGet()
            val cf = AtomicBoolean(false)
            activeCancel = cf
            btnProbe.text = "Отмена"
            lblProbe.setTextColor(Color.parseColor(pal.warn))
            lblProbe.text = "Проверяю соединение..."
            Thread {
                val res = HelperRelayClient.testConnectionDetailed(
                    ep.first, ep.second, tok, useTls, spkiPins = pins, cancelFlag = cf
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
            if (validate().isNotEmpty()) return@setOnClickListener
            val tok = inTok.text.toString().trim().ifEmpty { existingTok }
            val euRaw = inEu.text.toString().trim()
            val isPub = BrasletConfig.isPublicEndpointAndToken(euRaw, tok)
            val prof = ServerProfile(
                id = editing?.id ?: "srv_${UUID.randomUUID().toString().take(8)}",
                name = inName.text.toString().trim(),
                euEndpoint = euRaw,
                mskEndpoint = inMsk.text.toString().trim(),
                token = tok,
                useTls = if (isPub) true else swTls.checked,
                builtin = false,
                routeAllApps = editing?.routeAllApps ?: true,
                enableChatGpt = editing?.enableChatGpt ?: true,
                enableClaude = editing?.enableClaude ?: true,
                enableInstagram = editing?.enableInstagram ?: true,
                enableTelegram = editing?.enableTelegram ?: true,
                enableDiscordTcp = editing?.enableDiscordTcp ?: true,
                enableBooksForums = editing?.enableBooksForums ?: true,
                extraDomains = editing?.extraDomains ?: emptyList(),
            )
            savedClean = true
            cancelProbe()
            onSaved(prof)
        }

        return object : SheetPage {
            override val title = "Профиль"
            override val showBack = true
            override val view = root
            override fun hasUnsavedChanges(): Boolean {
                if (savedClean) return false
                return inName.text.toString().trim() != initName ||
                    inEu.text.toString().trim() != initEu ||
                    inMsk.text.toString().trim() != initMsk ||
                    inTok.text.toString().isNotEmpty() ||
                    swTls.checked != initTls
            }
            override fun onLeaving() {
                cancelProbe()
                tokenVisible = false
                inTok.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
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
        val groupRows = listOf(rGpt to swGpt, rClaude to swClaude, rIg to swIg, rTg to swTg, rDisc to swDisc, rBooks to swBooks)
        groupRows.forEachIndexed { idx, (row, sw) ->
            if (idx > 0) manualBox.addView(divider(ctx, pal))
            if (isReadOnly) {
                sw.isEnabled = false
                sw.alpha = 0.55f
                row.isClickable = false
                row.setOnClickListener(null)
            }
            manualBox.addView(row)
        }

        val lblDom = TextView(ctx).apply {
            text = "Свои домены через запятую"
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
                    val allOn = swAllApps?.checked ?: true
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
                    swBooks.checked != prof.enableBooksForums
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

        fun syncPreview() {
            val c = cfgProvider()
            val p = palProvider()
            lblColorName.text = p.accentName
            preview.applyAppearance(RuntimeStats.STATE_ONLINE, p, c.ringWidth, c.ringGlow, animateColor = false)
            for ((k, v) in swatchViews) {
                val spec = BrasletConfig.paletteFor(k)
                val hex = if (p.dark) spec.darkHex else spec.lightHex
                v.background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(Color.parseColor(hex))
                    if (k == c.ringColor) setStroke(ctx.dp(3), Color.parseColor(p.text))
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
                attachPressAnimation(this, 0.88f)
                setOnClickListener {
                    onConfigPatched { it.copy(ringColor = spec.key) }
                    syncPreview()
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
        val (rDev, _) = makeSwitchRow(ctx, pal, "Режим разработки (DEV)", cfg.debugMode, onDebugChanged)
        val btnUpd = primaryBtn(ctx, pal, "Проверить обновления").apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = ctx.dp(8) }
            setOnClickListener { onCheckUpdates() }
        }
        root.addView(top); root.addView(desc); root.addView(divider(ctx, pal)); root.addView(rDev); root.addView(btnUpd)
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
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                setOnClickListener {
                    activeCat = k
                    styleFilters()
                    reload(preserveScroll = false)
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
        var inspected: TrafficSample? = null

        val chartCard = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = ctx.roundedBg(pal.inputBg, pal.border, 14)
            setPadding(ctx.dp(12), ctx.dp(10), ctx.dp(12), ctx.dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = ctx.dp(10) }
        }
        val hRow = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val lCol = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lblSpdH = TextView(ctx).apply { text = "— Скорость"; setTextColor(Color.parseColor(pal.accent)); textSize = 11.5f; setTypeface(null, Typeface.BOLD) }
        val lblSpdV = TextView(ctx).apply { text = "—"; setTextColor(Color.parseColor(pal.text)); textSize = 15.5f; typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD) }
        lCol.addView(lblSpdH); lCol.addView(lblSpdV)

        val rCol = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.END
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lblVolH = TextView(ctx).apply { text = "— Трафик за 30 с"; setTextColor(Color.parseColor(pal.info)); textSize = 11.5f; setTypeface(null, Typeface.BOLD) }
        val lblVolV = TextView(ctx).apply { text = "—"; setTextColor(Color.parseColor(pal.text)); textSize = 15.5f; typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD) }
        rCol.addView(lblVolH); rCol.addView(lblVolV)
        hRow.addView(lCol); hRow.addView(rCol)
        chartCard.addView(hRow)

        val chart = TrafficChartView(ctx).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, ctx.dp(145))
            setStyle(pal)
        }
        chartCard.addView(chart)
        chartCard.addView(divider(ctx, pal))

        val totRow = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, ctx.dp(8), 0, 0)
        }
        val lblScope = TextView(ctx).apply {
            text = "За весь сеанс (трафик туннеля)"
            setTextColor(Color.parseColor(pal.muted))
            textSize = 12f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val lblSessTot = TextView(ctx).apply {
            text = "—"
            setTextColor(Color.parseColor(pal.text))
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
        }
        totRow.addView(lblScope); totRow.addView(lblSessTot)
        chartCard.addView(totRow)
        root.addView(chartCard)

        fun statRow(label: String): Pair<TextView, TextView> {
            val r = LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(ctx.dp(2), ctx.dp(8), ctx.dp(2), ctx.dp(8))
            }
            val k = TextView(ctx).apply {
                text = label; setTextColor(Color.parseColor(pal.muted)); textSize = 13f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val v = TextView(ctx).apply {
                text = "—"; setTextColor(Color.parseColor(pal.text)); textSize = 13f
                typeface = Typeface.MONOSPACE; setTypeface(Typeface.MONOSPACE, Typeface.BOLD)
            }
            r.addView(k); r.addView(v)
            root.addView(r)
            return k to v
        }

        val (_, vMode) = statRow("Режим")
        root.addView(divider(ctx, pal))
        val (_, vTime) = statRow("Время сеанса")
        root.addView(divider(ctx, pal))
        val (_, vBypass) = statRow("Обход")
        root.addView(divider(ctx, pal))
        val (kBridge, vBridge) = statRow("EU-мост")
        root.addView(divider(ctx, pal))
        val (_, vLat) = statRow("Задержка")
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
            setOnClickListener { onCheckUpdates() }
        }
        vRow.addView(lblVer); vRow.addView(btnUpd)
        root.addView(vRow)

        fun renderHeadline(snap: List<TrafficSample>) {
            val s = inspected ?: snap.lastOrNull()
            if (s == null || s.totalMbps == null) {
                lblSpdV.text = "—"
                lblVolV.text = "—"
                lblSessTot.text = "—"
            } else {
                lblSpdV.text = UiFormatters.formatSpeedMbps(s.totalMbps)
                lblVolV.text = UiFormatters.formatBytesRu(s.windowBytes)
                lblSessTot.text = UiFormatters.formatBytesRu(s.sessionBytes)
            }
        }

        chart.onInspectChanged = { s ->
            inspected = s
            renderHeadline(RuntimeStats.trafficSnapshot())
        }

        fun refresh() {
            val cfg = cfgProvider()
            val snap = RuntimeStats.trafficSnapshot()
            chart.setSamples(snap)
            renderHeadline(snap)
            val isAct = RuntimeStats.isActiveState()
            val modeIsOnline = if (isAct) RuntimeStats.state == RuntimeStats.STATE_ONLINE else cfg.mode == BrasletConfig.MODE_ONLINE
            vMode.text = if (modeIsOnline) "Онлайн" else "Локальный"
            vTime.text = RuntimeStats.formatUptime(RuntimeStats.uptimeSeconds())
            vBypass.text = RuntimeStats.localTcpSplits.get().toString()
            kBridge.text = if (cfg.isUsingPublicHelper()) "EU-мост" else "Мост"
            vBridge.text = if (isAct && modeIsOnline) UiFormatters.formatBytesRu(RuntimeStats.tcpBridgeBytes.get() + RuntimeStats.relayBytes.get()) else "—"
            val lat = RuntimeStats.lastLatencyMs.get().let { if (isAct && it >= 0L) it else null }
            vLat.text = UiFormatters.formatLatencyMs(lat)
        }

        refresh()
        return object : SheetPage {
            override val title = "Статистика сеанса"
            override val showBack = false
            override val view = root
            override fun refreshLive() { refresh() }
        }
    }
}
