"""Swiss Minimal 2.0 overlay panels (6 Settings sections, Console, Session Stats, and Tray Popup)."""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any, Callable

from PyQt6.QtCore import QEasingCurve, QEvent, QObject, QPoint, QRect, Qt, QTimer, QVariantAnimation, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from . import APP_TITLE, APP_VERSION
from .config import (
    BUILTIN_EU_PROFILE_ID,
    PROFILE_URI_SCHEME,
    PUBLIC_EU_SPKI_PINS,
    PUBLIC_QUIC_TOKEN,
    RING_PALETTES,
    AppConfig,
    ServerProfile,
    build_profile_uri,
    is_public_endpoint_and_token,
    normalize_custom_domains,
    parse_endpoint,
    parse_profile_uri,
    validate_profile_draft,
)
from .qr_code import encode_qr_matrix
from .gui_widgets import (
    IconBoxButton,
    SwissRingButton,
    SwissToggleSwitch,
    ThemePalette,
    TrafficChartWidget,
    animate_dialog_fade_in,
    attach_smooth_motion,
    draw_vector_glyph,
    is_reduced_motion_enabled,
)
from .relay_client import HelperProbeResult, test_helper_connection_detailed
from .ui_state import (
    CATEGORY_LABELS_RU,
    LogStore,
    RingPhaseController,
    TrafficSample,
    format_bytes_ru,
    format_latency_ms,
    format_speed_mbps,
)


def _icon_pixmap(kind: str, size: int, hex_color: str, stroke: float = 1.8) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    draw_vector_glyph(p, kind, size * 0.5, size * 0.5, size * 0.84, QColor(hex_color), stroke=stroke)
    p.end()
    return pm


def _make_divider(pal: ThemePalette) -> QFrame:
    d = QFrame()
    d.setFixedHeight(1)
    d.setStyleSheet(f"background-color: {pal.divider}; border: none;")
    return d


def _btn_primary_style(pal: ThemePalette) -> str:
    return (
        f"QPushButton {{ background-color: {pal.primary_bg}; color: {pal.primary_text}; "
        f"border: none; border-radius: 11px; padding: 10px 14px; font-size: 13px; font-weight: 700; }}"
        f"QPushButton:disabled {{ opacity: 0.45; background-color: {pal.surface_alt}; color: {pal.muted}; }}"
    )


def _btn_secondary_style(pal: ThemePalette) -> str:
    return (
        f"QPushButton {{ background-color: {pal.surface_alt}; color: {pal.text}; "
        f"border: 1px solid {pal.border}; border-radius: 11px; padding: 10px 14px; font-size: 13px; font-weight: 600; }}"
        f"QPushButton:hover {{ border-color: {pal.muted}; }}"
        f"QPushButton:disabled {{ color: {pal.muted}; }}"
    )


def _input_style(pal: ThemePalette, has_error: bool = False) -> str:
    bcol = pal.danger if has_error else pal.border
    fcol = pal.danger if has_error else pal.accent
    return (
        f"QLineEdit {{ background-color: {pal.input_bg}; color: {pal.text}; border: 1px solid {bcol}; "
        f"border-radius: 11px; padding: 9px 12px; font-size: 13px; }}"
        f"QLineEdit:focus {{ border-color: {fcol}; }}"
    )


def _slider_style(pal: ThemePalette) -> str:
    return (
        f"QSlider::groove:horizontal {{ height: 4px; background: {pal.border}; border-radius: 2px; }}"
        f"QSlider::sub-page:horizontal {{ height: 4px; background: {pal.accent}; border-radius: 2px; }}"
        f"QSlider::handle:horizontal {{ width: 16px; height: 16px; margin: -6px 0; "
        f"border-radius: 8px; background: {pal.accent}; border: 2px solid #FFFFFF; }}"
    )


class _ProbeBridge(QObject):
    done = pyqtSignal(int, object)  # req_id, HelperProbeResult


class BaseSheetPage(QWidget):
    """Base page hosted inside SheetOverlay."""

    title: str = ""
    show_back: bool = True

    def has_unsaved_changes(self) -> bool:
        return False

    def on_leaving(self) -> None:
        pass

    def refresh_palette(self, pal: ThemePalette) -> None:
        pass


def _scroll_style(pal: ThemePalette) -> str:
    return (
        "QScrollArea { background: transparent; border: none; }"
        "QScrollArea > QWidget > QWidget { background: transparent; }"
        "QScrollBar:vertical { width: 5px; background: transparent; margin: 2px 0px; }"
        f"QScrollBar::handle:vertical {{ background: {pal.border}; border-radius: 2px; min-height: 24px; }}"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; background: none; }"
        "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }"
        "QScrollBar:horizontal { height: 0px; background: transparent; }"
    )


def _allow_qt_motion() -> bool:
    if is_reduced_motion_enabled():
        return False
    app = QApplication.instance()
    if app is not None and app.platformName().lower() == "offscreen":
        return False
    return True


class _PageTransitionOverlay(QWidget):
    """GPU-friendly QPainter cross-slide + fade stage drawn over QScrollArea during page transitions."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self._old_pm: QPixmap | None = None
        self._new_pm: QPixmap | None = None
        self._dir: str = "replace"  # "forward" | "back" | "replace"
        self._t: float = 1.0
        self._bg: QColor = QColor("#161922")
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.hide()

        self._anim = QVariantAnimation(self)
        self._anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._anim.valueChanged.connect(self._on_t)
        self._anim.finished.connect(self._on_done)

    def _on_t(self, v: object) -> None:
        self._t = float(v)
        self.update()

    def _on_done(self) -> None:
        self._old_pm = None
        self._new_pm = None
        self.hide()

    def cancel(self) -> None:
        self._anim.stop()
        self._old_pm = None
        self._new_pm = None
        self.hide()

    def start_transition(self, old_pm: QPixmap | None, new_pm: QPixmap | None, direction: str, bg_hex: str) -> None:
        self._anim.stop()
        if old_pm is None and new_pm is None:
            self.hide()
            return
        self._old_pm = old_pm
        self._new_pm = new_pm
        self._dir = direction
        self._bg = QColor(bg_hex)
        self._t = 0.0
        self._anim.setDuration(185 if direction == "replace" else 220)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self.raise_()
        self.show()
        self._anim.start()

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.fillRect(self.rect(), self._bg)
        t = max(0.0, min(1.0, self._t))
        if self._dir == "forward":
            out_dx = -24.0 * t
            in_dx = 34.0 * (1.0 - t)
        elif self._dir == "back":
            out_dx = 32.0 * t
            in_dx = -26.0 * (1.0 - t)
        else:
            out_dx = 0.0
            in_dx = 0.0
        if self._old_pm is not None and not self._old_pm.isNull() and t < 0.99:
            p.setOpacity(max(0.0, 1.0 - t * 1.15))
            p.drawPixmap(int(round(out_dx)), 0, self._old_pm)
        if self._new_pm is not None and not self._new_pm.isNull():
            p.setOpacity(min(1.0, 0.25 + 0.75 * t if self._dir == "replace" else t))
            p.drawPixmap(int(round(in_dx)), 0, self._new_pm)


class SheetOverlay(QWidget):
    """Dimmed modal bottom-sheet host with interrupt-safe open/close/page slide+fade transitions."""

    closed = pyqtSignal()
    page_changed = pyqtSignal()

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self._palette = get_palette_fallback()
        self._stack: list[BaseSheetPage] = []
        self._syncing_geo = False
        self._sheet_gen = 0
        self._closing = False
        self._backdrop_t = 0.0
        self._card_offset_y = 0
        self._last_nav_dir = "open"
        self._last_nav_ts = 0.0
        self._last_outgoing_pm: QPixmap | None = None
        self.hide()

        self._card = QFrame(self)
        self._card.setObjectName("SheetCard")
        self._card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        card_lay = QVBoxLayout(self._card)
        card_lay.setContentsMargins(16, 14, 16, 16)
        card_lay.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        self._btn_back = IconBoxButton("back", size=34)
        self._btn_back.setAccessibleName("Назад")
        self._btn_back.clicked.connect(self.request_back)
        self._lbl_title = QLabel("")
        self._lbl_title.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._btn_close = IconBoxButton("close", size=34)
        self._btn_close.setAccessibleName("Закрыть")
        self._btn_close.clicked.connect(self.request_close)
        hdr.addWidget(self._btn_back)
        hdr.addWidget(self._lbl_title, 1)
        hdr.addWidget(self._btn_close)
        card_lay.addLayout(hdr)

        self._scroll = QScrollArea()
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._scroll.setStyleSheet(_scroll_style(self._palette))
        card_lay.addWidget(self._scroll, 1)

        self._page_fx = _PageTransitionOverlay(self._card)

        self._sheet_anim = QVariantAnimation(self)
        self._sheet_anim.valueChanged.connect(self._on_sheet_anim)
        self._sheet_anim.finished.connect(self._on_sheet_anim_done)

        self._height_anim = QVariantAnimation(self)
        self._height_anim.setDuration(210)
        self._height_anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._height_anim.valueChanged.connect(self._on_height_anim)

    def current_page(self) -> BaseSheetPage | None:
        return self._stack[-1] if self._stack else None

    def set_palette(self, pal: ThemePalette) -> None:
        self._palette = pal
        self._card.setStyleSheet(
            f"QFrame#SheetCard {{ background-color: {pal.surface}; border-top: 1px solid {pal.border}; "
            f"border-left: 1px solid {pal.border}; border-right: 1px solid {pal.border}; "
            f"border-top-left-radius: 18px; border-top-right-radius: 18px; }}"
        )
        self._lbl_title.setStyleSheet(f"color: {pal.text}; font-size: 16px; font-weight: 800; background: transparent;")
        self._scroll.setStyleSheet(_scroll_style(pal))
        self._btn_back.set_palette(pal)
        self._btn_close.set_palette(pal)
        for p in self._stack:
            p.refresh_palette(pal)
        self.update()

    def mousePressEvent(self, event: object) -> None:
        if event is not None and not self._closing:
            pos = event.position().toPoint()  # type: ignore[attr-defined]
            if not self._card.geometry().contains(pos):
                self.request_close()
                return
        super().mousePressEvent(event)  # type: ignore[arg-type]

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        base_a = 168 if self._palette.dark else 110
        a = int(round(base_a * max(0.0, min(1.0, self._backdrop_t))))
        if a > 0:
            col = QColor(6, 8, 12, a) if self._palette.dark else QColor(15, 23, 42, a)
            p.fillRect(self.rect(), col)

    def _position_card(self) -> None:
        w = self.width()
        h = self.height()
        if w <= 0 or h <= 0:
            return
        max_card_h = max(240, int(h * 0.88))
        card_h = min(max_card_h, self._scroll.height() + 74)
        y = h - card_h + self._card_offset_y
        self._card.setGeometry(0, y, w, card_h)
        if self._page_fx.isVisible():
            self._page_fx.setGeometry(self._scroll.geometry())

    def _on_sheet_anim(self, v: object) -> None:
        t = max(0.0, min(1.0, float(v)))
        self._backdrop_t = t
        self._card_offset_y = int(round((1.0 - t) * 76.0))
        self._position_card()
        self.update()

    def _on_sheet_anim_done(self) -> None:
        if self._closing:
            self._closing = False
            self._backdrop_t = 0.0
            self._card_offset_y = 0
            self._page_fx.cancel()
            self._clear_stack()
            self.hide()
            self.closed.emit()
        else:
            self._backdrop_t = 1.0
            self._card_offset_y = 0
            self._position_card()
            self.update()

    def _on_height_anim(self, v: object) -> None:
        self._scroll.setFixedHeight(max(60, int(v)))
        self._position_card()

    def sync_geometry(self, animate_height: bool = False) -> None:
        if self._syncing_geo:
            return
        par = self.parentWidget()
        if par is None:
            return
        self._syncing_geo = True
        try:
            self.setGeometry(0, 0, par.width(), par.height())
            max_card_h = max(240, int(par.height() * 0.88))
            self._card.setMaximumHeight(max_card_h)
            top = self.current_page()
            if top is not None:
                inner_w = max(240, par.width() - 40)
                top.setMinimumWidth(inner_w)
                top.setMaximumWidth(inner_w)
                if top.layout() is not None:
                    top.layout().activate()
                pref_h = top.heightForWidth(inner_w) if top.hasHeightForWidth() else top.sizeHint().height()
                if pref_h <= 0:
                    pref_h = top.sizeHint().height()
                max_scroll_h = max(160, max_card_h - 76)
                target_h = min(pref_h + 8, max_scroll_h)
                cur_h = self._scroll.height()
                if animate_height and _allow_qt_motion() and self.isVisible() and cur_h > 0 and abs(cur_h - target_h) > 4:
                    self._height_anim.stop()
                    self._height_anim.setStartValue(cur_h)
                    self._height_anim.setEndValue(target_h)
                    self._height_anim.start()
                else:
                    self._height_anim.stop()
                    self._scroll.setFixedHeight(target_h)
            self._position_card()
        finally:
            self._syncing_geo = False

    def eventFilter(self, obj: object, event: object) -> bool:
        if obj is self.current_page() and event is not None and event.type() == QEvent.Type.LayoutRequest:  # type: ignore[attr-defined]
            self.sync_geometry(animate_height=self.isVisible() and not self._closing)
        return super().eventFilter(obj, event)  # type: ignore[arg-type]

    def open_root(self, page: BaseSheetPage) -> None:
        was_visible = self.isVisible()
        was_closing = self._closing
        self._sheet_gen += 1
        self._closing = False
        self._sheet_anim.stop()
        self._page_fx.cancel()
        self._clear_stack()
        self._stack.append(page)
        self._mount_top(direction="replace" if (was_visible and not was_closing) else "open")
        self.raise_()

        if not _allow_qt_motion():
            self._backdrop_t = 1.0
            self._card_offset_y = 0
            self.show()
            self.sync_geometry(animate_height=False)
            return

        start_t = self._backdrop_t if was_visible else 0.0
        self._backdrop_t = start_t
        self._card_offset_y = int(round((1.0 - start_t) * 76.0))
        self.show()
        self.sync_geometry(animate_height=False)
        self._sheet_anim.setDuration(245)
        self._sheet_anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._sheet_anim.setStartValue(start_t)
        self._sheet_anim.setEndValue(1.0)
        self._sheet_anim.start()

    def push_page(self, page: BaseSheetPage) -> None:
        cur = self.current_page()
        if cur is not None:
            cur.on_leaving()
        self._stack.append(page)
        self._mount_top(direction="forward")

    def replace_top(self, page: BaseSheetPage) -> None:
        now = time.monotonic()
        reuse_back = (self._last_nav_dir == "back" and (now - self._last_nav_ts) < 0.09)
        if self._stack:
            self._scroll.takeWidget()
            old = self._stack.pop()
            old.on_leaving()
            old.hide()
            old.setParent(None)
            old.deleteLater()
        self._stack.append(page)
        self._mount_top(direction="back" if reuse_back else "replace", reuse_old_pm=reuse_back)

    def _grab_scroll_pixmap(self) -> QPixmap | None:
        if not _allow_qt_motion() or not self.isVisible():
            return None
        if self._scroll.width() <= 0 or self._scroll.height() <= 0:
            return None
        try:
            return self._scroll.grab()
        except Exception:
            return None

    def _mount_top(self, direction: str = "replace", reuse_old_pm: bool = False) -> None:
        top = self.current_page()
        if top is None:
            self.force_close(animate=True)
            return

        old_pm: QPixmap | None = None
        if direction != "open" and _allow_qt_motion() and self.isVisible():
            old_pm = self._last_outgoing_pm if (reuse_old_pm and self._last_outgoing_pm is not None) else self._grab_scroll_pixmap()
            self._last_outgoing_pm = old_pm

        self._last_nav_dir = direction
        self._last_nav_ts = time.monotonic()
        self._page_fx.cancel()

        top.refresh_palette(self._palette)
        self._lbl_title.setText(top.title)
        self._btn_back.setVisible(len(self._stack) > 1 or top.show_back)
        old_w = self._scroll.takeWidget()
        if old_w is not None and old_w not in self._stack:
            old_w.hide()
            old_w.setParent(None)
            old_w.deleteLater()
        self._scroll.setWidget(top)
        top.installEventFilter(self)
        top.show()
        self.sync_geometry(animate_height=(direction != "open"))

        if direction != "open" and old_pm is not None and _allow_qt_motion() and self.isVisible():
            new_pm = self._grab_scroll_pixmap()
            self._page_fx.setGeometry(self._scroll.geometry())
            self._page_fx.start_transition(old_pm, new_pm, direction, self._palette.surface)

        self.page_changed.emit()

    def _confirm_discard_if_dirty(self) -> bool:
        top = self.current_page()
        if top is None or not top.has_unsaved_changes():
            return True
        ans = QMessageBox.question(
            self,
            "Несохранённые изменения",
            "Есть несохранённые изменения. Закрыть без сохранения?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return ans == QMessageBox.StandardButton.Yes

    def request_back(self) -> None:
        if self._closing:
            return
        if not self._confirm_discard_if_dirty():
            return
        if len(self._stack) > 1:
            old_pm = self._grab_scroll_pixmap()
            self._last_outgoing_pm = old_pm
            self._scroll.takeWidget()
            old = self._stack.pop()
            old.on_leaving()
            old.hide()
            old.setParent(None)
            old.deleteLater()
            self._mount_top(direction="back", reuse_old_pm=True)
        else:
            self.force_close(animate=True)

    def request_close(self) -> None:
        if self._closing:
            return
        if not self._confirm_discard_if_dirty():
            return
        self.force_close(animate=True)

    def force_close(self, animate: bool = False) -> None:
        if not self.isVisible():
            self._closing = False
            self._clear_stack()
            return
        if not animate or not _allow_qt_motion():
            self._sheet_gen += 1
            self._closing = False
            self._sheet_anim.stop()
            self._height_anim.stop()
            self._page_fx.cancel()
            self._backdrop_t = 0.0
            self._card_offset_y = 0
            self._clear_stack()
            self.hide()
            self.closed.emit()
            return
        if self._closing:
            return
        self._sheet_gen += 1
        self._closing = True
        self._page_fx.cancel()
        self._height_anim.stop()
        self._sheet_anim.stop()
        self._sheet_anim.setDuration(180)
        self._sheet_anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self._sheet_anim.setStartValue(self._backdrop_t if self._backdrop_t > 0.0 else 1.0)
        self._sheet_anim.setEndValue(0.0)
        self._sheet_anim.start()

    def _clear_stack(self) -> None:
        self._last_outgoing_pm = None
        self._scroll.takeWidget()
        while self._stack:
            pg = self._stack.pop()
            pg.on_leaving()
            pg.setParent(None)
            pg.deleteLater()


def get_palette_fallback() -> ThemePalette:
    from .gui_widgets import get_palette
    return get_palette("dark")


class SettingsMenuPanel(BaseSheetPage):
    """6-section Swiss Minimal 2.0 Settings menu matching windows-02-menu.png."""

    title = "Настройки"
    show_back = False

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        on_select: Callable[[str], None],
    ) -> None:
        super().__init__()
        self._cfg = cfg
        self._on_select = on_select
        self._rows: list[tuple[QPushButton, QLabel, QLabel, QLabel, QLabel, str]] = []
        self._dividers: list[QFrame] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(0)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        prof = cfg.active_profile()
        tls_lbl = "TLS" if prof.effective_use_tls() else "TCP"
        items = [
            ("servers", "server", "Серверы", f"{prof.name} · {tls_lbl}"),
            ("services", "services", "Сервисы и домены", cfg.services_summary_text()),
            ("ring", "ring", "Кольцо", "Цвет, толщина, скорость"),
            ("display", "display", "Главный экран", "Тема, таймер, запуск"),
            ("alerts", "bell", "Уведомления", "Сеанс и смена режима"),
            ("about", "info", "О приложении", f"v{APP_VERSION} · Проверка обновлений"),
        ]

        for idx, (key, icon_kind, title_txt, sub_txt) in enumerate(items):
            if idx > 0:
                div = _make_divider(pal)
                self._dividers.append(div)
                lay.addWidget(div)
            btn = QPushButton()
            btn.setFlat(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setFixedHeight(60)
            btn.clicked.connect(lambda _=False, k=key: self._on_select(k))

            rl = QHBoxLayout(btn)
            rl.setContentsMargins(4, 8, 4, 8)
            rl.setSpacing(12)

            ico = QLabel()
            ico.setFixedSize(22, 22)
            txt_col = QVBoxLayout()
            txt_col.setContentsMargins(0, 0, 0, 0)
            txt_col.setSpacing(2)
            l_title = QLabel(title_txt)
            l_sub = QLabel(sub_txt)
            txt_col.addWidget(l_title)
            txt_col.addWidget(l_sub)
            chev = QLabel()
            chev.setFixedSize(16, 16)

            rl.addWidget(ico)
            rl.addLayout(txt_col, 1)
            rl.addWidget(chev)
            lay.addWidget(btn)
            self._rows.append((btn, ico, l_title, l_sub, chev, icon_kind))

        self.refresh_palette(pal)

    def refresh_palette(self, pal: ThemePalette) -> None:
        for div in self._dividers:
            div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for btn, ico, l_title, l_sub, chev, icon_kind in self._rows:
            btn.setStyleSheet(
                f"QPushButton {{ background: transparent; border: none; border-radius: 10px; }}"
            )
            attach_smooth_motion(btn, radius=10.0, dark=pal.dark)
            ico.setPixmap(_icon_pixmap(icon_kind, 22, pal.accent, stroke=1.8))
            l_title.setStyleSheet(f"color: {pal.text}; font-size: 13.5px; font-weight: 700; background: transparent;")
            l_sub.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
            chev.setPixmap(_icon_pixmap("chevron_right", 16, pal.muted, stroke=1.7))


def render_qr_pixmap(text: str, target_px: int = 236) -> QPixmap:
    """Render an ISO/IEC 18004 QR matrix to a crisp pixel-aligned QPixmap with 4-module quiet zone."""
    mat = encode_qr_matrix(text)
    n = len(mat)
    quiet = 4
    total = n + quiet * 2
    scale = max(3, target_px // total)
    dim = total * scale
    pm = QPixmap(dim, dim)
    pm.fill(QColor("#FFFFFF"))
    p = QPainter(pm)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#000000"))
    for r, row in enumerate(mat):
        y = (r + quiet) * scale
        for c, dark in enumerate(row):
            if dark:
                p.drawRect((c + quiet) * scale, y, scale, scale)
    p.end()
    return pm


def show_profile_qr_dialog(parent: QWidget, pal: ThemePalette, profile: ServerProfile) -> None:
    try:
        uri = build_profile_uri(profile)
    except Exception as exc:
        QMessageBox.warning(parent, "Экспорт профиля", str(exc))
        return

    dlg = QDialog(parent)
    dlg.setWindowTitle(f"QR-код · {profile.name}")
    dlg.setModal(True)
    dlg.setStyleSheet(f"QDialog {{ background-color: {pal.surface}; color: {pal.text}; }}")
    lay = QVBoxLayout(dlg)
    lay.setContentsMargins(20, 18, 20, 16)
    lay.setSpacing(12)

    lbl_qr = QLabel()
    lbl_qr.setAlignment(Qt.AlignmentFlag.AlignCenter)
    try:
        lbl_qr.setPixmap(render_qr_pixmap(uri, target_px=236))
    except Exception as exc:
        lbl_qr.setText(f"QR недоступен: {exc}")
    lay.addWidget(lbl_qr)

    lbl_hint = QLabel("Наведи камеру телефона на QR-код или скопируй ссылку quicbraslet://")
    lbl_hint.setWordWrap(True)
    lbl_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl_hint.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
    lay.addWidget(lbl_hint)

    row = QHBoxLayout()
    row.setSpacing(8)
    btn_copy = QPushButton("Копировать ссылку")
    btn_copy.setCursor(Qt.CursorShape.PointingHandCursor)
    btn_copy.setStyleSheet(_btn_primary_style(pal))
    btn_close = QPushButton("Закрыть")
    btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
    btn_close.setStyleSheet(_btn_secondary_style(pal))

    def _copy() -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(uri)
        btn_copy.setText("Скопировано")

    btn_copy.clicked.connect(_copy)
    btn_close.clicked.connect(dlg.accept)
    attach_smooth_motion(btn_copy, radius=11.0, dark=pal.dark)
    attach_smooth_motion(btn_close, radius=11.0, dark=pal.dark)
    row.addWidget(btn_copy, 1)
    row.addWidget(btn_close)
    lay.addLayout(row)
    animate_dialog_fade_in(dlg)
    dlg.exec()


class ServersPanel(BaseSheetPage):
    """Server profile list with Happ-style 1-tap clipboard subscription import, probe, apply, add, edit."""

    title = "Серверы"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        running_profile_id: str | None,
        on_add: Callable[[], None],
        on_edit: Callable[[str], None],
        on_apply: Callable[[str], None],
        on_import: Callable[[ServerProfile], None] | None = None,
        probe_fn: Callable[..., HelperProbeResult] = test_helper_connection_detailed,
    ) -> None:
        super().__init__()
        self._cfg = cfg
        self._pal = pal
        self._running_profile_id = running_profile_id
        self._selected_id = cfg.active_profile_id
        self._on_add = on_add
        self._on_edit = on_edit
        self._on_apply = on_apply
        self._on_import = on_import
        self._probe_fn = probe_fn
        self._probe_req_id = 0
        self._probe_cancel: threading.Event | None = None
        self._probe_bridge = _ProbeBridge(self)
        self._probe_bridge.done.connect(self._on_probe_done)
        self._cards: list[tuple[str, QFrame, QLabel, QLabel, QLabel, IconBoxButton | None]] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(10)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        self._lbl_hdr = QLabel('Профили для «Онлайн»')
        self._btn_import = QPushButton("Вставить")
        self._btn_import.setToolTip("Вставить ссылку-подписку quicbraslet:// из буфера обмена в 1 клик")
        self._btn_import.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_import.setFixedHeight(34)
        self._btn_import.clicked.connect(self._handle_paste_clipboard)
        self._btn_import.setVisible(on_import is not None)
        self._btn_add = IconBoxButton("plus", size=34)
        self._btn_add.setAccessibleName("Добавить сервер по ссылке")
        self._btn_add.clicked.connect(self._handle_add)
        top_row.addWidget(self._lbl_hdr, 1)
        top_row.addWidget(self._btn_import)
        top_row.addWidget(self._btn_add)
        lay.addLayout(top_row)

        self._list_box = QVBoxLayout()
        self._list_box.setSpacing(8)
        lay.addLayout(self._list_box)

        self._lbl_status = QLabel("")
        self._lbl_status.setWordWrap(True)
        lay.addWidget(self._lbl_status)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self._btn_probe = QPushButton("Проверить")
        self._btn_probe.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_probe.clicked.connect(self._start_probe)
        self._btn_apply = QPushButton("Применить")
        self._btn_apply.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_apply.clicked.connect(lambda: self._on_apply(self._selected_id))
        act_row.addWidget(self._btn_probe, 1)
        act_row.addWidget(self._btn_apply, 1)
        lay.addLayout(act_row)

        self._rebuild_cards()
        self.refresh_palette(pal)

    def _cancel_probe(self) -> None:
        self._probe_req_id += 1
        if self._probe_cancel is not None:
            self._probe_cancel.set()
            self._probe_cancel = None
        self._btn_probe.setText("Проверить")

    def on_leaving(self) -> None:
        self._cancel_probe()

    def _handle_add(self) -> None:
        self._cancel_probe()
        self._on_add()

    def _handle_paste_clipboard(self) -> None:
        if self._on_import is None:
            return
        self._cancel_probe()
        cb = QApplication.clipboard()
        clip_txt = (cb.text() or "").strip() if cb is not None else ""
        if not clip_txt:
            self._lbl_status.setText("Буфер обмена пуст. Скопируй ссылку quicbraslet:// или нажми +.")
            self._lbl_status.setStyleSheet(f"color: {self._pal.warn}; font-size: 11.5px; background: transparent;")
            return
        prof, err = parse_profile_uri(clip_txt)
        if prof is None:
            self._lbl_status.setText(err)
            self._lbl_status.setStyleSheet(f"color: {self._pal.danger}; font-size: 11.5px; background: transparent;")
            return
        self._on_import(prof)

    def _select_card(self, pid: str) -> None:
        if self._selected_id == pid:
            return
        self._cancel_probe()
        self._selected_id = pid
        self._lbl_status.setText("")
        self._update_card_styles()
        self._update_apply_button()

    def _rebuild_cards(self) -> None:
        while self._list_box.count():
            it = self._list_box.takeAt(0)
            if it and it.widget():
                w = it.widget()
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._cards.clear()

        for prof in self._cfg.profiles:
            card = QFrame()
            card.setObjectName("SrvCard")
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            cl = QHBoxLayout(card)
            cl.setContentsMargins(12, 10, 10, 10)
            cl.setSpacing(10)

            radio = QLabel()
            radio.setFixedSize(18, 18)

            info_col = QVBoxLayout()
            info_col.setSpacing(2)
            lbl_name = QLabel(prof.name)
            lbl_name.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_name.setToolTip(prof.name)

            badges: list[str] = []
            if self._running_profile_id == prof.id:
                badges.append("В сеансе")
            elif self._cfg.active_profile_id == prof.id:
                badges.append("Сохранён")
            badges.append("TLS" if prof.effective_use_tls() else "TCP")
            if prof.builtin:
                badges.append("Публичный")
            else:
                badges.append(prof.eu_endpoint or "не задан")
            lbl_meta = QLabel(" · ".join(badges))
            lbl_meta.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_meta.setToolTip(lbl_meta.text())

            info_col.addWidget(lbl_name)
            info_col.addWidget(lbl_meta)

            cl.addWidget(radio)
            cl.addLayout(info_col, 1)

            btn_edit: IconBoxButton | None = None
            if not prof.builtin:
                btn_edit = IconBoxButton("edit", size=30)
                btn_edit.setAccessibleName(f"Редактировать {prof.name}")
                btn_edit.clicked.connect(lambda _=False, pid=prof.id: self._edit_profile(pid))
                cl.addWidget(btn_edit)

            card.mousePressEvent = lambda _e, pid=prof.id: self._select_card(pid)  # type: ignore[method-assign]
            self._list_box.addWidget(card)
            self._cards.append((prof.id, card, radio, lbl_name, lbl_meta, btn_edit))

        self._update_apply_button()

    def _edit_profile(self, pid: str) -> None:
        self._cancel_probe()
        self._on_edit(pid)

    def _update_apply_button(self) -> None:
        prof = self._cfg.get_profile(self._selected_id)
        is_same_saved = (self._selected_id == self._cfg.active_profile_id)
        is_same_running = (self._running_profile_id is None or self._running_profile_id == self._selected_id)
        if prof is None or not prof.is_valid():
            self._btn_apply.setEnabled(False)
            self._btn_apply.setText("Применить")
        elif is_same_saved and is_same_running:
            self._btn_apply.setEnabled(False)
            self._btn_apply.setText("Выбран")
        else:
            self._btn_apply.setEnabled(True)
            self._btn_apply.setText("Применить")

    def _draw_radio(self, selected: bool, pal: ThemePalette) -> QPixmap:
        pm = QPixmap(18, 18)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(pal.accent if selected else pal.muted), 1.7))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(2, 2, 14, 14)
        if selected:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(pal.accent))
            p.drawEllipse(5, 5, 8, 8)
        p.end()
        return pm

    def _update_card_styles(self) -> None:
        pal = self._pal
        for pid, card, radio, lbl_name, lbl_meta, btn_edit in self._cards:
            sel = (pid == self._selected_id)
            border = pal.accent if sel else pal.border
            bg = pal.surface_alt if sel else pal.input_bg
            card.setStyleSheet(
                f"QFrame#SrvCard {{ background-color: {bg}; border: 1.3px solid {border}; border-radius: 13px; }}"
            )
            attach_smooth_motion(card, radius=13.0, dark=pal.dark)
            radio.setPixmap(self._draw_radio(sel, pal))
            lbl_name.setStyleSheet(f"color: {pal.text}; font-size: 13.5px; font-weight: 700; border: none; background: transparent;")
            lbl_meta.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; border: none; background: transparent;")
            if btn_edit is not None:
                btn_edit.set_palette(pal)

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        self._lbl_hdr.setStyleSheet(f"color: {pal.text}; font-size: 13px; font-weight: 700; background: transparent;")
        self._btn_import.setStyleSheet(_btn_secondary_style(pal))
        attach_smooth_motion(self._btn_import, radius=11.0, dark=pal.dark)
        self._btn_add.set_palette(pal)
        self._btn_probe.setStyleSheet(_btn_secondary_style(pal))
        attach_smooth_motion(self._btn_probe, radius=11.0, dark=pal.dark)
        self._btn_apply.setStyleSheet(_btn_primary_style(pal))
        attach_smooth_motion(self._btn_apply, radius=11.0, dark=pal.dark)
        if not self._lbl_status.text():
            prof = self._cfg.get_profile(self._selected_id)
            if prof and prof.builtin:
                self._lbl_status.setText("Встроенный EU-профиль защищён SPKI-пиннингом TLS.")
                self._lbl_status.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
        self._update_card_styles()

    def _start_probe(self) -> None:
        if self._probe_cancel is not None:
            self._cancel_probe()
            self._lbl_status.setText("Проверка отменена.")
            self._lbl_status.setStyleSheet(f"color: {self._pal.muted}; font-size: 11.5px; background: transparent;")
            return
        prof = self._cfg.get_profile(self._selected_id)
        if prof is None:
            return
        ep = parse_endpoint(prof.eu_endpoint)
        if ep is None or not prof.is_valid():
            self._lbl_status.setText("Профиль заполнен некорректно: открой редактирование.")
            self._lbl_status.setStyleSheet(f"color: {self._pal.danger}; font-size: 11.5px; background: transparent;")
            return
        self._probe_req_id += 1
        req_id = self._probe_req_id
        cancel_ev = threading.Event()
        self._probe_cancel = cancel_ev
        self._btn_probe.setText("Отмена")
        self._lbl_status.setText(f"Проверяю {prof.name}...")
        self._lbl_status.setStyleSheet(f"color: {self._pal.warn}; font-size: 11.5px; background: transparent;")

        host, port = ep
        tok = prof.token.strip()
        use_tls = prof.effective_use_tls()
        pins = prof.effective_spki_pins()

        def _worker() -> None:
            res = self._probe_fn(host, port, tok, use_tls=use_tls, timeout=5.0, spki_pins=pins, cancel_event=cancel_ev)
            self._probe_bridge.done.emit(req_id, res)

        threading.Thread(target=_worker, daemon=True, name="probe-srv").start()

    def _on_probe_done(self, req_id: int, res: HelperProbeResult) -> None:
        if req_id != self._probe_req_id:
            return  # Ignore stale late response!
        self._probe_cancel = None
        self._btn_probe.setText("Проверить")
        if res.category == "cancelled":
            self._lbl_status.setText("Проверка отменена.")
            self._lbl_status.setStyleSheet(f"color: {self._pal.muted}; font-size: 11.5px; background: transparent;")
            return
        col = self._pal.accent if res.ok else self._pal.danger
        self._lbl_status.setText(res.message)
        self._lbl_status.setStyleSheet(f"color: {col}; font-size: 12px; font-weight: 600; background: transparent;")


class ProfileEditorPanel(BaseSheetPage):
    """Subscription-link server profile panel: add via quicbraslet:// URI, rename, probe, share QR, delete."""

    title = "Профиль"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        editing_profile: ServerProfile | None,
        on_saved: Callable[[ServerProfile], None],
        on_deleted: Callable[[str], None],
        probe_fn: Callable[..., HelperProbeResult] = test_helper_connection_detailed,
    ) -> None:
        super().__init__()
        self.title = "Добавить сервер" if editing_profile is None else "Профиль"
        self._cfg = cfg
        self._pal = pal
        self._editing = editing_profile
        self._on_saved = on_saved
        self._on_deleted = on_deleted
        self._probe_fn = probe_fn
        self._uri_visible = False
        self._saved_clean = False
        self._probe_req_id = 0
        self._probe_cancel: threading.Event | None = None
        self._probe_bridge = _ProbeBridge(self)
        self._probe_bridge.done.connect(self._on_probe_done)

        self._init_name = editing_profile.name if editing_profile else ""
        self._init_uri = ""
        if editing_profile is None:
            cb = QApplication.clipboard()
            if cb is not None:
                clip_txt = (cb.text() or "").strip()
                if clip_txt.lower().startswith(f"{PROFILE_URI_SCHEME}://"):
                    self._init_uri = clip_txt

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 2)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        self._field_labels: list[QLabel] = []
        self._err_labels: dict[str, QLabel] = {}

        def _add_field(label_txt: str, key: str, widget: QWidget) -> None:
            lbl = QLabel(label_txt)
            self._field_labels.append(lbl)
            lay.addWidget(lbl)
            lay.addWidget(widget)
            err = QLabel("")
            err.setWordWrap(True)
            err.hide()
            self._err_labels[key] = err
            lay.addWidget(err)

        self._lbl_summary = QLabel("")
        self._lbl_summary.setWordWrap(True)
        self._lbl_summary.setVisible(editing_profile is not None)
        lay.addWidget(self._lbl_summary)

        uri_row = QWidget()
        ul = QHBoxLayout(uri_row)
        ul.setContentsMargins(0, 0, 0, 0)
        ul.setSpacing(6)
        self.in_uri = QLineEdit(self._init_uri)
        self.in_uri.setMinimumWidth(0)
        self.in_uri.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_uri.setPlaceholderText(
            "Оставь пустым, чтобы сохранить текущую" if editing_profile else "quicbraslet://v1?eu=...&token=..."
        )
        self.in_uri.textChanged.connect(self._on_uri_changed)
        self._btn_paste = QPushButton("Вставить")
        self._btn_paste.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_paste.setFixedHeight(36)
        self._btn_paste.clicked.connect(self._paste_uri)
        self._btn_eye = IconBoxButton("eye", size=36)
        self._btn_eye.setAccessibleName("Показать или скрыть ссылку")
        self._btn_eye.clicked.connect(self._toggle_uri_visibility)
        ul.addWidget(self.in_uri, 1)
        ul.addWidget(self._btn_paste)
        ul.addWidget(self._btn_eye)
        _add_field(
            "Обновить ссылку-подписку" if editing_profile else "Ссылка-подписка от сервера",
            "uri",
            uri_row,
        )

        self.in_name = QLineEdit(self._init_name)
        self.in_name.setMinimumWidth(0)
        self.in_name.setPlaceholderText("Название сервера" if editing_profile else "Из ссылки (можно изменить)")
        self.in_name.textChanged.connect(self._on_draft_changed)
        _add_field("Название профиля", "name", self.in_name)

        self._lbl_hint = QLabel(
            "Ссылку выдаёт сервер (helper_server.py --print-uri). На телефоне можно просто отсканировать QR-код."
        )
        self._lbl_hint.setWordWrap(True)
        lay.addWidget(self._lbl_hint)

        self._lbl_probe = QLabel("")
        self._lbl_probe.setWordWrap(True)
        lay.addWidget(self._lbl_probe)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self._btn_delete: IconBoxButton | None = None
        if editing_profile is not None and not editing_profile.builtin:
            self._btn_delete = IconBoxButton("trash", size=40)
            self._btn_delete.setAccessibleName("Удалить профиль")
            self._btn_delete.clicked.connect(self._confirm_delete)
            btn_row.addWidget(self._btn_delete)
        self._btn_probe = QPushButton("Проверить")
        self._btn_probe.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_probe.clicked.connect(self._start_probe)
        self._btn_save = QPushButton("Сохранить")
        self._btn_save.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_save.clicked.connect(self._save)
        btn_row.addWidget(self._btn_probe, 1)
        btn_row.addWidget(self._btn_save, 1)
        lay.addLayout(btn_row)

        self._btn_qr: QPushButton | None = None
        if editing_profile is not None and not editing_profile.builtin and editing_profile.is_valid():
            self._btn_qr = QPushButton("Поделиться: QR-код / ссылка")
            self._btn_qr.setCursor(Qt.CursorShape.PointingHandCursor)
            self._btn_qr.clicked.connect(lambda: show_profile_qr_dialog(self, self._pal, editing_profile))
            lay.addWidget(self._btn_qr)

        self._refresh_summary()
        self.refresh_palette(pal)

    def _format_summary(self, prof: ServerProfile) -> str:
        sec = "TLS" if prof.effective_use_tls() else "TCP"
        if prof.effective_spki_pins():
            sec += " + SPKI-пин"
        msk_part = f"\nДоп. сервер: {prof.msk_endpoint}" if prof.msk_endpoint.strip() else ""
        return f"Адрес: {prof.eu_endpoint}{msk_part}\nЗащита: {sec}"

    def _refresh_summary(self) -> None:
        raw = self.in_uri.text().strip()
        if raw:
            parsed, _ = parse_profile_uri(raw)
            if parsed is not None:
                self._lbl_summary.setText(self._format_summary(parsed))
                self._lbl_summary.show()
                if not self.in_name.text().strip():
                    self.in_name.setText(parsed.name)
                return
        if self._editing is not None:
            self._lbl_summary.setText(self._format_summary(self._editing))
            self._lbl_summary.show()
        else:
            self._lbl_summary.hide()

    def _cancel_probe(self) -> None:
        self._probe_req_id += 1
        if self._probe_cancel is not None:
            self._probe_cancel.set()
            self._probe_cancel = None
        self._btn_probe.setText("Проверить")

    def on_leaving(self) -> None:
        self._cancel_probe()
        # Re-mask subscription secret immediately when leaving editor
        self._uri_visible = False
        self.in_uri.setEchoMode(QLineEdit.EchoMode.Password)
        self._btn_eye.set_kind("eye")

    def has_unsaved_changes(self) -> bool:
        if self._saved_clean:
            return False
        return (
            self.in_name.text().strip() != self._init_name
            or self.in_uri.text().strip() != self._init_uri
        )

    def _on_uri_changed(self, *_args: object) -> None:
        self._cancel_probe()
        self._lbl_probe.setText("")
        self._refresh_summary()

    def _on_draft_changed(self, *_args: object) -> None:
        self._cancel_probe()
        self._lbl_probe.setText("")

    def _paste_uri(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            txt = (cb.text() or "").strip()
            if txt:
                self.in_uri.setText(txt)

    def _toggle_uri_visibility(self) -> None:
        self._uri_visible = not self._uri_visible
        self.in_uri.setEchoMode(
            QLineEdit.EchoMode.Normal if self._uri_visible else QLineEdit.EchoMode.Password
        )
        self._btn_eye.set_kind("eye_off" if self._uri_visible else "eye")

    def _resolve_draft(self) -> tuple[ServerProfile | None, dict[str, str]]:
        errs: dict[str, str] = {}
        raw_uri = self.in_uri.text().strip()
        base: ServerProfile | None = None
        if raw_uri:
            parsed, perr = parse_profile_uri(raw_uri)
            if parsed is None:
                errs["uri"] = perr
            else:
                base = parsed
        elif self._editing is not None:
            base = self._editing
        else:
            errs["uri"] = "Вставь ссылку-подписку вида quicbraslet://v1?..."

        final_name = self.in_name.text().strip() or (base.name if base else "")
        if not final_name:
            errs["name"] = "Укажи название профиля."
        elif len(final_name) > 40:
            errs["name"] = "Максимум 40 символов."
        elif final_name.lower() == "встроенный eu":
            errs["name"] = "Имя «Встроенный EU» зарезервировано."
        elif any(
            p.id != (self._editing.id if self._editing else None) and p.name.lower() == final_name.lower()
            for p in self._cfg.profiles
        ):
            errs["name"] = "Профиль с таким названием уже есть."

        for key, lbl in self._err_labels.items():
            msg = errs.get(key, "")
            lbl.setText(msg)
            lbl.setVisible(bool(msg))
        self._apply_input_styles(errs)
        if errs or base is None:
            return None, errs

        prof = ServerProfile(
            id=self._editing.id if self._editing else base.id,
            name=final_name,
            eu_endpoint=base.eu_endpoint,
            msk_endpoint=base.msk_endpoint,
            token=base.token,
            use_tls=base.effective_use_tls(),
            server_spki_pin=base.server_spki_pin,
            builtin=False,
            route_all_apps=base.route_all_apps if raw_uri else (self._editing.route_all_apps if self._editing else True),
            enable_chatgpt=self._editing.enable_chatgpt if self._editing else True,
            enable_claude=self._editing.enable_claude if self._editing else True,
            enable_instagram=self._editing.enable_instagram if self._editing else True,
            enable_telegram=self._editing.enable_telegram if self._editing else True,
            enable_discord_tcp=self._editing.enable_discord_tcp if self._editing else True,
            enable_books_forums=self._editing.enable_books_forums if self._editing else True,
            enable_supercell=self._editing.enable_supercell if self._editing else True,
            extra_tcp_domains=list(self._editing.extra_tcp_domains) if self._editing else [],
        )
        return prof, errs

    def _apply_input_styles(self, errs: dict[str, str]) -> None:
        pal = self._pal
        self.in_uri.setStyleSheet(_input_style(pal, "uri" in errs))
        self.in_name.setStyleSheet(_input_style(pal, "name" in errs))

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        for lbl in self._field_labels:
            lbl.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; font-weight: 600; background: transparent;")
        for err in self._err_labels.values():
            err.setStyleSheet(f"color: {pal.danger}; font-size: 11px; background: transparent;")
        self._lbl_summary.setStyleSheet(
            f"background-color: {pal.input_bg}; color: {pal.muted}; border: 1px solid {pal.border}; "
            f"border-radius: 11px; padding: 9px 11px; font-size: 11.5px;"
        )
        self._lbl_hint.setStyleSheet(f"color: {pal.muted}; font-size: 11px; background: transparent;")
        self._apply_input_styles({})
        self._btn_paste.setStyleSheet(_btn_secondary_style(pal))
        attach_smooth_motion(self._btn_paste, radius=11.0, dark=pal.dark)
        self._btn_eye.set_palette(pal)
        if self._btn_delete is not None:
            self._btn_delete.set_palette(pal, danger=True)
        self._btn_probe.setStyleSheet(_btn_secondary_style(pal))
        attach_smooth_motion(self._btn_probe, radius=11.0, dark=pal.dark)
        self._btn_save.setStyleSheet(_btn_primary_style(pal))
        attach_smooth_motion(self._btn_save, radius=11.0, dark=pal.dark)
        if self._btn_qr is not None:
            self._btn_qr.setStyleSheet(_btn_secondary_style(pal))
            attach_smooth_motion(self._btn_qr, radius=11.0, dark=pal.dark)

    def _start_probe(self) -> None:
        if self._probe_cancel is not None:
            self._cancel_probe()
            self._lbl_probe.setText("Проверка отменена.")
            self._lbl_probe.setStyleSheet(f"color: {self._pal.muted}; font-size: 11.5px; background: transparent;")
            return
        draft, errs = self._resolve_draft()
        if draft is None or "uri" in errs:
            return
        ep = parse_endpoint(draft.eu_endpoint)
        if ep is None:
            return
        tok = draft.token.strip()
        use_tls = draft.effective_use_tls()
        pins = draft.effective_spki_pins()

        self._probe_req_id += 1
        req_id = self._probe_req_id
        cancel_ev = threading.Event()
        self._probe_cancel = cancel_ev
        self._btn_probe.setText("Отмена")
        self._lbl_probe.setText("Проверяю соединение...")
        self._lbl_probe.setStyleSheet(f"color: {self._pal.warn}; font-size: 11.5px; background: transparent;")

        def _worker() -> None:
            res = self._probe_fn(ep[0], ep[1], tok, use_tls=use_tls, timeout=5.0, spki_pins=pins, cancel_event=cancel_ev)
            self._probe_bridge.done.emit(req_id, res)

        threading.Thread(target=_worker, daemon=True, name="probe-draft").start()

    def _on_probe_done(self, req_id: int, res: HelperProbeResult) -> None:
        if req_id != self._probe_req_id:
            return
        self._probe_cancel = None
        self._btn_probe.setText("Проверить")
        col = self._pal.accent if res.ok else (self._pal.muted if res.category == "cancelled" else self._pal.danger)
        self._lbl_probe.setText(res.message)
        self._lbl_probe.setStyleSheet(f"color: {col}; font-size: 12px; font-weight: 600; background: transparent;")

    def _save(self) -> None:
        prof, errs = self._resolve_draft()
        if prof is None or errs:
            return
        self._saved_clean = True
        self._cancel_probe()
        self._on_saved(prof)

    def _confirm_delete(self) -> None:
        if self._editing is None or self._editing.builtin:
            return
        extra = ""
        if self._cfg.active_profile_id == self._editing.id:
            extra = "\nАктивный профиль будет переключён на «Встроенный EU»."
        ans = QMessageBox.question(
            self,
            "Удалить профиль",
            f"Удалить профиль «{self._editing.name}»?{extra}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._saved_clean = True
            self._cancel_probe()
            self._on_deleted(self._editing.id)


class ServicesPanel(BaseSheetPage):
    """Per-profile Services & custom domains panel (builtin EU read-only; custom server has 'All sites & apps')."""

    title = "Сервисы"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        on_saved: Callable[[dict[str, Any]], None],
    ) -> None:
        super().__init__()
        self._cfg = cfg
        self._prof = cfg.active_profile()
        self._is_readonly = bool(self._prof.builtin or cfg.is_using_public_helper())
        self._pal = pal
        self._on_saved = on_saved
        self._saved_clean = False
        self._rows: list[tuple[QLabel, SwissToggleSwitch]] = []
        self._dividers: list[QFrame] = []
        self._init_route_all = False if self._is_readonly else bool(self._prof.route_all_apps)
        self._init_extra = "" if self._is_readonly else ", ".join(self._prof.extra_tcp_domains)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 2)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        # Active profile banner
        self._prof_banner = QFrame()
        pb_lay = QVBoxLayout(self._prof_banner)
        pb_lay.setContentsMargins(10, 8, 10, 8)
        pb_lay.setSpacing(2)
        self._lbl_prof_name = QLabel(f"Профиль: {self._prof.name}")
        self._lbl_prof_sub = QLabel(
            "Встроенный сервер · только просмотр"
            if self._is_readonly
            else "Личный сервер · отдельные настройки"
        )
        pb_lay.addWidget(self._lbl_prof_name)
        pb_lay.addWidget(self._lbl_prof_sub)
        lay.addWidget(self._prof_banner)

        # Custom profile master toggle: All sites & apps
        self._all_wrap = QWidget()
        all_lay = QVBoxLayout(self._all_wrap)
        all_lay.setContentsMargins(0, 2, 0, 2)
        all_lay.setSpacing(3)
        all_row = QHBoxLayout()
        all_row.setContentsMargins(0, 4, 0, 2)
        self._lbl_all = QLabel("Все сайты и приложения")
        self.sw_all_apps = SwissToggleSwitch(self._init_route_all)
        self.sw_all_apps.toggled.connect(self._on_all_apps_toggled)
        all_row.addWidget(self._lbl_all, 1)
        all_row.addWidget(self.sw_all_apps)
        all_lay.addLayout(all_row)
        self._lbl_all_sub = QLabel(
            "Зарубежные сайты и приложения идут через ваш сервер автоматически. "
            "РФ-сайты, банки и игры работают напрямую."
        )
        self._lbl_all_sub.setWordWrap(True)
        all_lay.addWidget(self._lbl_all_sub)
        self._div_all = _make_divider(pal)
        all_lay.addWidget(self._div_all)
        if self._is_readonly:
            self._all_wrap.hide()
        lay.addWidget(self._all_wrap)

        # Service groups & custom domains container
        self._manual_box = QWidget()
        m_lay = QVBoxLayout(self._manual_box)
        m_lay.setContentsMargins(0, 0, 0, 0)
        m_lay.setSpacing(4)

        specs = [
            ("enable_chatgpt", "ChatGPT / OpenAI", True if self._is_readonly else self._prof.enable_chatgpt),
            ("enable_claude", "Claude / Anthropic", True if self._is_readonly else self._prof.enable_claude),
            ("enable_instagram", "Instagram", True if self._is_readonly else self._prof.enable_instagram),
            ("enable_telegram", "Telegram", True if self._is_readonly else self._prof.enable_telegram),
            ("enable_discord_tcp", "Discord", True if self._is_readonly else self._prof.enable_discord_tcp),
            ("enable_books_forums", "Книги и форумы", True if self._is_readonly else self._prof.enable_books_forums),
        ]
        if not self._is_readonly:
            specs.append(("enable_supercell", "Игры Supercell (Brawl Stars)", self._prof.enable_supercell))
        self._switches: dict[str, SwissToggleSwitch] = {}
        for idx, (attr, label_txt, val) in enumerate(specs):
            if idx > 0:
                div = _make_divider(pal)
                self._dividers.append(div)
                m_lay.addWidget(div)
            row = QHBoxLayout()
            row.setContentsMargins(0, 5, 0, 5)
            lbl = QLabel(label_txt)
            sw = SwissToggleSwitch(val)
            if self._is_readonly:
                sw.setEnabled(False)
                sw.setCursor(Qt.CursorShape.ArrowCursor)
            self._switches[attr] = sw
            self._rows.append((lbl, sw))
            row.addWidget(lbl, 1)
            row.addWidget(sw)
            m_lay.addLayout(row)

        self._lbl_dom = QLabel("Свои домены через запятую")
        m_lay.addWidget(self._lbl_dom)
        self.in_extra = QLineEdit(self._init_extra)
        self.in_extra.setPlaceholderText("example.org, news.example.org")
        m_lay.addWidget(self.in_extra)

        self._lbl_err = QLabel("")
        self._lbl_err.setWordWrap(True)
        self._lbl_err.hide()
        m_lay.addWidget(self._lbl_err)

        if self._is_readonly:
            self._lbl_dom.hide()
            self.in_extra.hide()
        lay.addWidget(self._manual_box)

        if not self._is_readonly and self._init_route_all:
            self._manual_box.hide()

        hint_txt = (
            "Настройки встроенного EU-сервера фиксированы (только просмотр). "
            "Чтобы включить режим «Все сайты» или добавить свои домены, выберите свой сервер."
            if self._is_readonly
            else "Настройки сохраняются отдельно для этого сервера и применяются в режиме «Онлайн»."
        )
        self._lbl_hint = QLabel(hint_txt)
        self._lbl_hint.setWordWrap(True)
        lay.addWidget(self._lbl_hint)

        self._btn_save = QPushButton("Сохранить")
        self._btn_save.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_save.clicked.connect(self._save)
        if self._is_readonly:
            self._btn_save.hide()
        lay.addWidget(self._btn_save)

        self.refresh_palette(pal)

    def _on_all_apps_toggled(self, on: bool) -> None:
        if not self._is_readonly:
            self._manual_box.setVisible(not on)

    def has_unsaved_changes(self) -> bool:
        if self._saved_clean or self._is_readonly:
            return False
        if self.sw_all_apps.isChecked() != self._init_route_all:
            return True
        if self.in_extra.text().strip() != self._init_extra:
            return True
        for attr, sw in self._switches.items():
            if sw.isChecked() != bool(getattr(self._prof, attr)):
                return True
        return False

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        self._prof_banner.setStyleSheet(
            f"QFrame {{ background-color: {pal.surface_alt}; border: 1px solid {pal.border}; border-radius: 10px; }}"
        )
        self._lbl_prof_name.setStyleSheet(f"color: {pal.text}; font-size: 13px; font-weight: 700; background: transparent;")
        self._lbl_prof_sub.setStyleSheet(f"color: {pal.muted}; font-size: 11px; background: transparent;")
        self._lbl_all.setStyleSheet(f"color: {pal.text}; font-size: 13.5px; font-weight: 700; background: transparent;")
        self._lbl_all_sub.setStyleSheet(f"color: {pal.muted}; font-size: 11px; background: transparent;")
        self._div_all.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self.sw_all_apps.set_palette(pal)
        for div in self._dividers:
            div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for lbl, sw in self._rows:
            col = pal.muted if self._is_readonly else pal.text
            lbl.setStyleSheet(f"color: {col}; font-size: 13px; font-weight: 500; background: transparent;")
            sw.set_palette(pal)
        self._lbl_dom.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; font-weight: 600; background: transparent; margin-top: 6px;")
        self.in_extra.setStyleSheet(_input_style(pal, self._lbl_err.isVisible()))
        self._lbl_err.setStyleSheet(f"color: {pal.danger}; font-size: 11px; background: transparent;")
        self._lbl_hint.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
        self._btn_save.setStyleSheet(_btn_primary_style(pal))
        attach_smooth_motion(self._btn_save, radius=11.0, dark=pal.dark)

    def _save(self) -> None:
        if self._is_readonly:
            return
        all_apps = self.sw_all_apps.isChecked()
        valid, invalid = normalize_custom_domains(self.in_extra.text())
        if not all_apps and invalid:
            self._lbl_err.setText(f"Некорректные домены: {', '.join(invalid[:4])}")
            self._lbl_err.show()
            self.in_extra.setStyleSheet(_input_style(self._pal, True))
            return
        self._lbl_err.hide()
        if not invalid:
            self.in_extra.setText(", ".join(valid))
        payload: dict[str, Any] = {attr: sw.isChecked() for attr, sw in self._switches.items()}
        payload["route_all_apps"] = all_apps
        if not invalid:
            payload["extra_tcp_domains"] = valid
        self._saved_clean = True
        self._on_saved(payload)


class RingSettingsPanel(BaseSheetPage):
    """Ring appearance settings matching windows-ring.png with live synchronized preview."""

    title = "Кольцо"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        phase_ctrl: RingPhaseController,
        on_changed: Callable[[dict[str, Any]], None],
    ) -> None:
        super().__init__()
        self._cfg = cfg
        self._pal = pal
        self._on_changed = on_changed
        self._swatches: list[tuple[str, QPushButton]] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(10)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        prev_row = QHBoxLayout()
        prev_row.setSpacing(14)
        self.preview_ring = SwissRingButton(phase_ctrl, diameter=74, interactive=False)
        prev_txt = QVBoxLayout()
        prev_txt.setSpacing(2)
        self._lbl_color_name = QLabel(pal.accent_name)
        self._lbl_color_sub = QLabel("Цвет кольца")
        prev_txt.addStretch(1)
        prev_txt.addWidget(self._lbl_color_name)
        prev_txt.addWidget(self._lbl_color_sub)
        prev_txt.addStretch(1)
        prev_row.addStretch(1)
        prev_row.addWidget(self.preview_ring)
        prev_row.addLayout(prev_txt)
        prev_row.addStretch(1)
        lay.addLayout(prev_row)

        sw_row = QHBoxLayout()
        sw_row.setSpacing(12)
        sw_row.addStretch(1)
        for key, (label_ru, dark_hex, light_hex) in RING_PALETTES.items():
            b = QPushButton()
            b.setFixedSize(32, 32)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setToolTip(label_ru)
            b.setAccessibleName(f"Цвет кольца {label_ru}")
            b.clicked.connect(lambda _=False, k=key: self._pick_color(k))
            self._swatches.append((key, b))
            sw_row.addWidget(b)
        sw_row.addStretch(1)
        lay.addLayout(sw_row)

        w_hdr = QHBoxLayout()
        self._lbl_w_title = QLabel("Толщина")
        self._lbl_w_val = QLabel(f"{cfg.ring_width} px")
        w_hdr.addWidget(self._lbl_w_title, 1)
        w_hdr.addWidget(self._lbl_w_val)
        lay.addLayout(w_hdr)
        self.sl_width = QSlider(Qt.Orientation.Horizontal)
        self.sl_width.setRange(1, 6)
        self.sl_width.setValue(cfg.ring_width)
        self.sl_width.valueChanged.connect(self._on_width)
        lay.addWidget(self.sl_width)

        s_hdr = QHBoxLayout()
        self._lbl_s_title = QLabel("Скорость")
        self._lbl_s_val = QLabel(f"Оборот за {cfg.ring_period_s} с")
        s_hdr.addWidget(self._lbl_s_title, 1)
        s_hdr.addWidget(self._lbl_s_val)
        lay.addLayout(s_hdr)
        self.sl_speed = QSlider(Qt.Orientation.Horizontal)
        self.sl_speed.setRange(10, 100)
        self.sl_speed.setValue(cfg.ring_period_s)
        self.sl_speed.valueChanged.connect(self._on_speed)
        lay.addWidget(self.sl_speed)

        self._div1 = _make_divider(pal)
        lay.addWidget(self._div1)

        r_anim = QHBoxLayout()
        self._lbl_anim = QLabel("Анимация кольца")
        self.sw_anim = SwissToggleSwitch(cfg.ring_animate)
        self.sw_anim.toggled.connect(lambda v: self._emit_change({"ring_animate": v}))
        r_anim.addWidget(self._lbl_anim, 1)
        r_anim.addWidget(self.sw_anim)
        lay.addLayout(r_anim)

        self._div2 = _make_divider(pal)
        lay.addWidget(self._div2)

        r_glow = QHBoxLayout()
        self._lbl_glow = QLabel("Свечение кольца")
        self.sw_glow = SwissToggleSwitch(cfg.ring_glow)
        self.sw_glow.toggled.connect(lambda v: self._emit_change({"ring_glow": v}))
        r_glow.addWidget(self._lbl_glow, 1)
        r_glow.addWidget(self.sw_glow)
        lay.addLayout(r_glow)

        self.refresh_palette(pal)

    def _pick_color(self, key: str) -> None:
        self._emit_change({"ring_color": key})

    def _on_width(self, v: int) -> None:
        self._lbl_w_val.setText(f"{v} px")
        self._emit_change({"ring_width": v})

    def _on_speed(self, v: int) -> None:
        self._lbl_s_val.setText(f"Оборот за {v} с")
        self._emit_change({"ring_period_s": v})

    def _emit_change(self, patch: dict[str, Any]) -> None:
        self._on_changed(patch)

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        self._lbl_color_name.setText(pal.accent_name)
        self._lbl_color_name.setStyleSheet(f"color: {pal.text}; font-size: 14px; font-weight: 700; background: transparent;")
        self._lbl_color_sub.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
        for key, btn in self._swatches:
            _, d_hex, l_hex = RING_PALETTES[key]
            swatch_hex = d_hex if pal.dark else l_hex
            sel = (key == self._cfg.ring_color)
            if sel:
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {swatch_hex}; border: 2.5px solid {pal.text}; border-radius: 16px; }}"
                )
            else:
                btn.setStyleSheet(
                    f"QPushButton {{ background-color: {swatch_hex}; border: none; border-radius: 16px; }}"
                )
            attach_smooth_motion(btn, radius=16.0, dark=pal.dark)
        for lbl in (self._lbl_w_title, self._lbl_s_title):
            lbl.setStyleSheet(f"color: {pal.muted}; font-size: 12px; background: transparent;")
        for lbl in (self._lbl_w_val, self._lbl_s_val):
            lbl.setStyleSheet(f"color: {pal.text}; font-size: 12px; font-weight: 700; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;")
        self.sl_width.setStyleSheet(_slider_style(pal))
        self.sl_speed.setStyleSheet(_slider_style(pal))
        self._div1.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self._div2.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for lbl in (self._lbl_anim, self._lbl_glow):
            lbl.setStyleSheet(f"color: {pal.text}; font-size: 13px; background: transparent;")
        self.sw_anim.set_palette(pal)
        self.sw_glow.set_palette(pal)
        self.preview_ring.apply_appearance(
            "connected", pal, self._cfg.ring_width, self._cfg.ring_animate, self._cfg.ring_glow, animate_color=True
        )


class DisplaySettingsPanel(BaseSheetPage):
    """Home screen & Windows startup settings matching windows-display.png."""

    title = "Главный экран"
    show_back = True

    def __init__(self, cfg: AppConfig, pal: ThemePalette, on_changed: Callable[[dict[str, Any]], None]) -> None:
        super().__init__()
        self._on_changed = on_changed
        self._rows: list[tuple[QLabel, SwissToggleSwitch]] = []
        self._dividers: list[QFrame] = []
        self._sw_by_key: dict[str, SwissToggleSwitch] = {}

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(4)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        specs = [
            ("theme", "Светлая тема", cfg.theme == "light", lambda v: self._on_changed({"theme": "light" if v else "dark"})),
            ("show_timer", "Таймер сеанса", cfg.show_timer, lambda v: self._on_changed({"show_timer": v})),
            ("show_metrics", "Скорость и задержка", cfg.show_metrics, lambda v: self._on_changed({"show_metrics": v})),
            ("autostart", "Запускать с Windows (в трей)", cfg.autostart, lambda v: self._on_changed({"autostart": v})),
        ]
        for idx, (key, label_txt, checked, cb) in enumerate(specs):
            if idx > 0:
                div = _make_divider(pal)
                self._dividers.append(div)
                lay.addWidget(div)
            row = QHBoxLayout()
            row.setContentsMargins(0, 8, 0, 8)
            lbl = QLabel(label_txt)
            sw = SwissToggleSwitch(checked)
            sw.toggled.connect(cb)
            self._rows.append((lbl, sw))
            self._sw_by_key[key] = sw
            row.addWidget(lbl, 1)
            row.addWidget(sw)
            lay.addLayout(row)

        self._lbl_auto_hint = QLabel(
            "Запускает приложение в трее при входе в Windows через Планировщик задач без окна UAC."
        )
        self._lbl_auto_hint.setWordWrap(True)
        lay.addWidget(self._lbl_auto_hint)

        self.refresh_palette(pal)

    def set_autostart_checked_silent(self, on: bool) -> None:
        sw = self._sw_by_key.get("autostart")
        if sw is not None:
            sw.set_checked_instant(on)

    def refresh_palette(self, pal: ThemePalette) -> None:
        for div in self._dividers:
            div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for lbl, sw in self._rows:
            lbl.setStyleSheet(f"color: {pal.text}; font-size: 13px; background: transparent;")
            sw.set_palette(pal)
        self._lbl_auto_hint.setStyleSheet(f"color: {pal.muted}; font-size: 11px; background: transparent; margin-top: 2px;")


class NotificationsSettingsPanel(BaseSheetPage):
    """Notifications settings matching windows-alerts.png."""

    title = "Уведомления"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        on_changed: Callable[[dict[str, Any]], None],
        on_test_toast: Callable[[], None],
    ) -> None:
        super().__init__()
        self._on_changed = on_changed
        self._rows: list[tuple[QLabel, SwissToggleSwitch]] = []
        self._dividers: list[QFrame] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 2)
        lay.setSpacing(4)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        specs = [
            ("Подключение", cfg.notify_connect, lambda v: self._on_changed({"notify_connect": v})),
            ("Отключение и отмена", cfg.notify_disconnect, lambda v: self._on_changed({"notify_disconnect": v})),
            ("Смена режима", cfg.notify_mode_change, lambda v: self._on_changed({"notify_mode_change": v})),
        ]
        for idx, (label_txt, checked, cb) in enumerate(specs):
            if idx > 0:
                div = _make_divider(pal)
                self._dividers.append(div)
                lay.addWidget(div)
            row = QHBoxLayout()
            row.setContentsMargins(0, 7, 0, 7)
            lbl = QLabel(label_txt)
            sw = SwissToggleSwitch(checked)
            sw.toggled.connect(cb)
            self._rows.append((lbl, sw))
            row.addWidget(lbl, 1)
            row.addWidget(sw)
            lay.addLayout(row)

        self._btn_test = QPushButton("Проверить уведомление")
        self._btn_test.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_test.clicked.connect(on_test_toast)
        lay.addSpacing(4)
        lay.addWidget(self._btn_test)
        self.refresh_palette(pal)

    def refresh_palette(self, pal: ThemePalette) -> None:
        for div in self._dividers:
            div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for lbl, sw in self._rows:
            lbl.setStyleSheet(f"color: {pal.text}; font-size: 13px; background: transparent;")
            sw.set_palette(pal)
        self._btn_test.setStyleSheet(_btn_primary_style(pal))
        attach_smooth_motion(self._btn_test, radius=11.0, dark=pal.dark)


class AboutPanel(BaseSheetPage):
    """About & update check panel matching windows-about.png."""

    title = "О приложении"
    show_back = True

    def __init__(
        self,
        cfg: AppConfig,
        pal: ThemePalette,
        on_check_updates: Callable[[], None],
        on_debug_toggled: Callable[[bool], None],
    ) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(10)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        top = QHBoxLayout()
        self._lbl_app = QLabel(APP_TITLE)
        self._lbl_ver = QLabel(f"v{APP_VERSION} · GitHub Releases")
        top.addWidget(self._lbl_app, 1)
        top.addWidget(self._lbl_ver)
        lay.addLayout(top)

        self._lbl_desc = QLabel(
            "Обновление проверяет SHA-256 архива по SHA256SUMS.txt перед установкой."
        )
        self._lbl_desc.setWordWrap(True)
        lay.addWidget(self._lbl_desc)

        self._div = _make_divider(pal)
        lay.addWidget(self._div)

        dev_row = QHBoxLayout()
        self._lbl_dev = QLabel("Режим разработки (DEV)")
        self.sw_dev = SwissToggleSwitch(cfg.debug_mode)
        self.sw_dev.toggled.connect(on_debug_toggled)
        dev_row.addWidget(self._lbl_dev, 1)
        dev_row.addWidget(self.sw_dev)
        lay.addLayout(dev_row)

        self._btn_upd = QPushButton("Проверить обновления")
        self._btn_upd.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_upd.clicked.connect(on_check_updates)
        lay.addWidget(self._btn_upd)

        self.refresh_palette(pal)

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._lbl_app.setStyleSheet(f"color: {pal.text}; font-size: 13.5px; font-weight: 600; background: transparent;")
        self._lbl_ver.setStyleSheet(
            f"color: {pal.text}; font-size: 12.5px; font-weight: 700; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;"
        )
        self._lbl_desc.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
        self._div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self._lbl_dev.setStyleSheet(f"color: {pal.text}; font-size: 13px; background: transparent;")
        self.sw_dev.set_palette(pal)
        self._btn_upd.setStyleSheet(_btn_primary_style(pal))
        attach_smooth_motion(self._btn_upd, radius=11.0, dark=pal.dark)


class ConsolePanel(BaseSheetPage):
    """Structured Console with search, 5 category filters, scroll-position preservation, copy/clear."""

    title = "Консоль"
    show_back = False

    def __init__(
        self,
        store: LogStore,
        pal: ThemePalette,
        on_copy: Callable[[str], None],
        on_clear: Callable[[], None],
    ) -> None:
        super().__init__()
        self._store = store
        self._pal = pal
        self._category = "all"
        self._on_copy = on_copy
        self._on_clear = on_clear
        self._filter_btns: dict[str, QPushButton] = {}

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(10)

        self.in_search = QLineEdit()
        self.in_search.setPlaceholderText("Поиск по журналу")
        self.in_search.textChanged.connect(lambda _t: self.reload_entries(preserve_scroll=False))
        lay.addWidget(self.in_search)

        frow = QHBoxLayout()
        frow.setSpacing(3)
        for cat in ("all", "info", "success", "warn", "error"):
            b = QPushButton(CATEGORY_LABELS_RU[cat])
            b.setMinimumWidth(0)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setFlat(True)
            b.clicked.connect(lambda _=False, c=cat: self._set_category(c))
            self._filter_btns[cat] = b
            frow.addWidget(b)
        lay.addLayout(frow)

        self._list_scroll = QScrollArea()
        self._list_scroll.setWidgetResizable(True)
        self._list_scroll.setFixedHeight(230)
        self._list_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._list_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._list_scroll.setStyleSheet(_scroll_style(pal))
        self._list_container = QWidget()
        self._list_lay = QVBoxLayout(self._list_container)
        self._list_lay.setContentsMargins(0, 0, 4, 0)
        self._list_lay.setSpacing(0)
        self._list_scroll.setWidget(self._list_container)
        lay.addWidget(self._list_scroll)

        foot = QHBoxLayout()
        foot.setSpacing(8)
        self._lbl_count = QLabel("")
        self._btn_copy = QPushButton("Копировать")
        self._btn_copy.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_copy.clicked.connect(self._copy)
        self._btn_clear = QPushButton("Очистить")
        self._btn_clear.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_clear.clicked.connect(self._clear)
        foot.addWidget(self._lbl_count, 1)
        foot.addWidget(self._btn_copy)
        foot.addWidget(self._btn_clear)
        lay.addLayout(foot)

        self.refresh_palette(pal)
        self.reload_entries(preserve_scroll=False)

    def _set_category(self, cat: str) -> None:
        self._category = cat
        self._style_filters()
        self.reload_entries(preserve_scroll=False)

    def _style_filters(self) -> None:
        pal = self._pal
        for cat, b in self._filter_btns.items():
            sel = (cat == self._category)
            if sel:
                b.setStyleSheet(
                    f"QPushButton {{ background-color: {pal.primary_bg}; color: {pal.primary_text}; "
                    f"border: none; border-radius: 8px; padding: 5px 6px; font-size: 11px; font-weight: 700; }}"
                )
            else:
                b.setStyleSheet(
                    f"QPushButton {{ background: transparent; color: {pal.muted}; "
                    f"border: none; border-radius: 8px; padding: 5px 6px; font-size: 11px; font-weight: 600; }}"
                    f"QPushButton:hover {{ color: {pal.text}; }}"
                )
            attach_smooth_motion(b, radius=8.0, dark=pal.dark)

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        self.in_search.setStyleSheet(_input_style(pal))
        self._list_scroll.setStyleSheet(_scroll_style(pal))
        self._style_filters()
        self._lbl_count.setStyleSheet(f"color: {pal.muted}; font-size: 11px; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;")
        self._btn_copy.setStyleSheet(_btn_secondary_style(pal))
        self._btn_clear.setStyleSheet(_btn_secondary_style(pal))
        attach_smooth_motion(self._btn_copy, radius=11.0, dark=pal.dark)
        attach_smooth_motion(self._btn_clear, radius=11.0, dark=pal.dark)
        self.reload_entries(preserve_scroll=True)

    def reload_entries(self, preserve_scroll: bool = True) -> None:
        sb = self._list_scroll.verticalScrollBar()
        prev_val = sb.value() if sb is not None else 0
        was_at_top = (prev_val == 0)

        while self._list_lay.count():
            it = self._list_lay.takeAt(0)
            if it and it.widget():
                w = it.widget()
                w.hide()
                w.setParent(None)
                w.deleteLater()

        entries = self._store.filter(self._category, self.in_search.text())
        pal = self._pal
        # Newest first (just like windows-log.png), capped to 120 rendered rows for snappy UI
        visible = list(reversed(entries[-120:]))
        if not visible:
            empty = QLabel("Событий нет")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setStyleSheet(f"color: {pal.muted}; font-size: 12px; padding: 24px; background: transparent;")
            self._list_lay.addWidget(empty)
        else:
            cat_colors = {
                "info": pal.info,
                "success": pal.accent,
                "warn": pal.warn,
                "error": pal.danger,
            }
            for idx, e in enumerate(visible):
                if idx > 0:
                    self._list_lay.addWidget(_make_divider(pal))
                item = QWidget()
                il = QVBoxLayout(item)
                il.setContentsMargins(2, 7, 2, 7)
                il.setSpacing(2)
                r1 = QHBoxLayout()
                l_ts = QLabel(e.ts)
                l_ts.setStyleSheet(f"color: {pal.muted}; font-size: 11px; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;")
                l_cat = QLabel(CATEGORY_LABELS_RU.get(e.category, e.category))
                l_cat.setStyleSheet(f"color: {cat_colors.get(e.category, pal.info)}; font-size: 11px; font-weight: 700; background: transparent;")
                r1.addWidget(l_ts, 1)
                r1.addWidget(l_cat)
                l_txt = QLabel(e.text)
                l_txt.setWordWrap(True)
                l_txt.setStyleSheet(f"color: {pal.text}; font-size: 12px; font-weight: 600; background: transparent;")
                il.addLayout(r1)
                il.addWidget(l_txt)
                self._list_lay.addWidget(item)
        self._list_lay.addStretch(1)
        self._lbl_count.setText(f"Показано {len(visible)} из {len(entries)}")

        if sb is not None and preserve_scroll and not was_at_top:
            sb.setValue(min(prev_val, sb.maximum()))

    def _copy(self) -> None:
        txt = self._store.format_plain_text(self._category, self.in_search.text())
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(txt)
        self._on_copy(f"Скопировано строк: {len(txt.splitlines()) if txt else 0}")

    def _clear(self) -> None:
        self._on_clear()
        self.reload_entries(preserve_scroll=False)


class StatsPanel(BaseSheetPage):
    """Session Statistics panel matching windows-stats.png with interactive 30s dual chart."""

    title = "Статистика сеанса"
    show_back = False

    def __init__(self, pal: ThemePalette, on_check_updates: Callable[[], None]) -> None:
        super().__init__()
        self._pal = pal
        self._latest_sample: TrafficSample | None = None
        self._hovered_sample: TrafficSample | None = None
        self._rows: list[tuple[QLabel, QLabel]] = []
        self._dividers: list[QFrame] = []

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 2, 0, 2)
        lay.setSpacing(10)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        self._chart_card = QFrame()
        self._chart_card.setObjectName("StatsChartCard")
        cl = QVBoxLayout(self._chart_card)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(6)

        head_r = QHBoxLayout()
        left_h = QVBoxLayout()
        left_h.setSpacing(1)
        self._lbl_spd_hdr = QLabel("— Скорость")
        self._lbl_spd_val = QLabel("—")
        left_h.addWidget(self._lbl_spd_hdr)
        left_h.addWidget(self._lbl_spd_val)

        right_h = QVBoxLayout()
        right_h.setSpacing(1)
        self._lbl_vol_hdr = QLabel("— Трафик за 30 с")
        self._lbl_vol_hdr.setAlignment(Qt.AlignmentFlag.AlignRight)
        self._lbl_vol_val = QLabel("—")
        self._lbl_vol_val.setAlignment(Qt.AlignmentFlag.AlignRight)
        right_h.addWidget(self._lbl_vol_hdr)
        right_h.addWidget(self._lbl_vol_val)

        head_r.addLayout(left_h, 1)
        head_r.addLayout(right_h, 1)
        cl.addLayout(head_r)

        self.chart = TrafficChartWidget()
        self.chart.hover_changed.connect(self._on_hover_sample)
        cl.addWidget(self.chart)

        self._chart_div = _make_divider(pal)
        cl.addWidget(self._chart_div)

        tot_r = QHBoxLayout()
        self._lbl_scope = QLabel("За весь сеанс")
        self._lbl_sess_tot = QLabel("—")
        tot_r.addWidget(self._lbl_scope, 1)
        tot_r.addWidget(self._lbl_sess_tot)
        cl.addLayout(tot_r)

        lay.addWidget(self._chart_card)

        self._val_labels: dict[str, QLabel] = {}
        row_specs = [
            ("mode", "Режим"),
            ("uptime", "Время сеанса"),
            ("bypass", "Обход"),
            ("bridge", "EU-мост"),
            ("latency", "Задержка"),
        ]
        for idx, (k, label_txt) in enumerate(row_specs):
            if idx > 0:
                div = _make_divider(pal)
                self._dividers.append(div)
                lay.addWidget(div)
            r = QHBoxLayout()
            r.setContentsMargins(2, 4, 2, 4)
            lk = QLabel(label_txt)
            lv = QLabel("—")
            self._val_labels[k] = lv
            self._rows.append((lk, lv))
            r.addWidget(lk, 1)
            r.addWidget(lv)
            lay.addLayout(r)

        self._ver_div = _make_divider(pal)
        lay.addWidget(self._ver_div)
        vr = QHBoxLayout()
        vr.setContentsMargins(2, 4, 2, 0)
        self._lbl_ver = QLabel(f"Версия v{APP_VERSION}")
        self._btn_upd = QPushButton("Проверить обновления")
        self._btn_upd.setFlat(True)
        self._btn_upd.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_upd.clicked.connect(on_check_updates)
        vr.addWidget(self._lbl_ver, 1)
        vr.addWidget(self._btn_upd)
        lay.addLayout(vr)

        self.refresh_palette(pal)

    def _on_hover_sample(self, sample: object) -> None:
        self._hovered_sample = sample if isinstance(sample, TrafficSample) else None
        self._render_headline()

    def _render_headline(self) -> None:
        s = self._hovered_sample if self._hovered_sample is not None else self._latest_sample
        if s is None or s.total_mbps is None:
            self._lbl_spd_val.setText("—")
            self._lbl_vol_val.setText("—")
            self._lbl_sess_tot.setText("—")
        else:
            self._lbl_spd_val.setText(format_speed_mbps(s.total_mbps))
            self._lbl_vol_val.setText(format_bytes_ru(s.window_bytes))
            self._lbl_sess_tot.setText(format_bytes_ru(s.session_bytes))

    def update_data(
        self,
        samples: list[TrafficSample],
        mode_text: str,
        uptime_text: str,
        bypass_count: int,
        bridge_label: str,
        bridge_bytes: int | None,
        latency_ms: int | None,
        scope_label: str,
    ) -> None:
        self.chart.set_samples(samples)
        self._latest_sample = samples[-1] if samples else None
        self._lbl_scope.setText(f"За весь сеанс ({scope_label})")
        self._render_headline()
        self._val_labels["mode"].setText(mode_text)
        self._val_labels["uptime"].setText(uptime_text)
        self._val_labels["bypass"].setText(str(bypass_count))
        self._rows[3][0].setText(bridge_label)
        self._val_labels["bridge"].setText(format_bytes_ru(bridge_bytes))
        self._val_labels["latency"].setText(format_latency_ms(latency_ms))

    def refresh_palette(self, pal: ThemePalette) -> None:
        self._pal = pal
        self._chart_card.setStyleSheet(
            f"QFrame#StatsChartCard {{ background-color: {pal.input_bg}; border: 1px solid {pal.border}; border-radius: 14px; }}"
        )
        self._lbl_spd_hdr.setStyleSheet(f"color: {pal.accent}; font-size: 11px; font-weight: 700; background: transparent;")
        self._lbl_vol_hdr.setStyleSheet(f"color: {pal.info}; font-size: 11px; font-weight: 700; background: transparent;")
        for lv in (self._lbl_spd_val, self._lbl_vol_val):
            lv.setStyleSheet(
                f"color: {pal.text}; font-size: 15px; font-weight: 800; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;"
            )
        self._chart_div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self._lbl_scope.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; background: transparent;")
        self._lbl_sess_tot.setStyleSheet(
            f"color: {pal.text}; font-size: 12.5px; font-weight: 700; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;"
        )
        for div in self._dividers:
            div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        for lk, lv in self._rows:
            lk.setStyleSheet(f"color: {pal.muted}; font-size: 12.5px; background: transparent;")
            lv.setStyleSheet(
                f"color: {pal.text}; font-size: 12.5px; font-weight: 700; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;"
            )
        self._ver_div.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self._lbl_ver.setStyleSheet(f"color: {pal.muted}; font-size: 11.5px; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;")
        self._btn_upd.setStyleSheet(f"QPushButton {{ color: {pal.accent}; font-size: 11.5px; font-weight: 700; border: none; border-radius: 8px; padding: 4px 6px; background: transparent; }}")
        attach_smooth_motion(self._btn_upd, radius=8.0, dark=pal.dark)
        self.chart.set_palette(pal)


class TrayPopupWidget(QFrame):
    """Swiss Minimal 2.0 Windows tray popup card matching windows-tray.png."""

    toggle_clicked = pyqtSignal()
    mode_selected = pyqtSignal(str)
    open_clicked = pyqtSignal()
    updates_clicked = pyqtSignal()
    quit_clicked = pyqtSignal()

    def __init__(self) -> None:
        super().__init__(None, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint | Qt.WindowType.NoDropShadowWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedWidth(292)
        self._pal = get_palette_fallback()
        self._mode = "local"
        self._state = "off"

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        self._card = QFrame()
        self._card.setObjectName("TrayCard")
        cl = QVBoxLayout(self._card)
        cl.setContentsMargins(16, 14, 16, 12)
        cl.setSpacing(10)

        top = QHBoxLayout()
        tl = QVBoxLayout()
        tl.setSpacing(2)
        self._lbl_title = QLabel(APP_TITLE)
        self._lbl_status = QLabel("Отключено")
        tl.addWidget(self._lbl_title)
        tl.addWidget(self._lbl_status)

        self._btn_pwr = QPushButton()
        self._btn_pwr.setFixedSize(44, 44)
        self._btn_pwr.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_pwr.setAccessibleName("Питание")
        self._btn_pwr.clicked.connect(self.toggle_clicked.emit)
        top.addLayout(tl, 1)
        top.addWidget(self._btn_pwr)
        cl.addLayout(top)

        self._div1 = _make_divider(self._pal)
        cl.addWidget(self._div1)

        mid = QHBoxLayout()
        self._lbl_time = QLabel("00:00:00")
        self._lbl_lat = QLabel("—")
        mid.addWidget(self._lbl_time, 1)
        mid.addWidget(self._lbl_lat)
        cl.addLayout(mid)

        self._div2 = _make_divider(self._pal)
        cl.addWidget(self._div2)

        self._mode_rows: dict[str, tuple[QPushButton, QLabel, QLabel, QLabel]] = {}
        for key, icon_k, label_txt in (("local", "desktop", "Локальный"), ("online", "globe", "Онлайн")):
            b = QPushButton()
            b.setFlat(True)
            b.setFixedHeight(38)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _=False, m=key: self.mode_selected.emit(m))
            bl = QHBoxLayout(b)
            bl.setContentsMargins(10, 0, 10, 0)
            bl.setSpacing(10)
            ic = QLabel()
            ic.setFixedSize(16, 16)
            tx = QLabel(label_txt)
            ck = QLabel()
            ck.setFixedSize(14, 14)
            bl.addWidget(ic)
            bl.addWidget(tx, 1)
            bl.addWidget(ck)
            cl.addWidget(b)
            self._mode_rows[key] = (b, ic, tx, ck)

        self._div3 = _make_divider(self._pal)
        cl.addWidget(self._div3)

        foot = QHBoxLayout()
        foot.setSpacing(6)
        self._btn_open = QPushButton("Открыть")
        self._btn_upd = QPushButton("Обновления")
        self._btn_quit = QPushButton("Выход")
        for b, sig in (
            (self._btn_open, self.open_clicked),
            (self._btn_upd, self.updates_clicked),
            (self._btn_quit, self.quit_clicked),
        ):
            b.setFlat(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(self.hide)
            b.clicked.connect(sig.emit)
            foot.addWidget(b)
        cl.addLayout(foot)

        root.addWidget(self._card)

    def update_state(
        self,
        pal: ThemePalette,
        state: str,
        status_text: str,
        mode: str,
        uptime_text: str,
        latency_ms: int | None,
    ) -> None:
        self._pal = pal
        self._state = state
        self._mode = mode
        self._card.setStyleSheet(
            f"QFrame#TrayCard {{ background-color: {pal.surface}; border: 1px solid {pal.border}; border-radius: 16px; }}"
        )
        self._lbl_title.setStyleSheet(f"color: {pal.text}; font-size: 14px; font-weight: 800; background: transparent;")
        st_col = (
            pal.accent if state == "connected"
            else pal.warn if state in ("connecting", "reconnecting")
            else pal.danger if state == "error"
            else pal.muted
        )
        self._lbl_status.setText(status_text)
        self._lbl_status.setStyleSheet(f"color: {st_col}; font-size: 12px; font-weight: 600; background: transparent;")

        self._btn_pwr.setStyleSheet(
            f"QPushButton {{ background-color: {pal.ring_inner}; border: 2px solid {st_col}; border-radius: 22px; }}"
        )
        self._btn_pwr.setIcon(QIcon_from_glyph("power", 22, st_col))
        attach_smooth_motion(self._btn_pwr, radius=22.0, dark=pal.dark)

        for d in (self._div1, self._div2, self._div3):
            d.setStyleSheet(f"background-color: {pal.divider}; border: none;")

        self._lbl_time.setText(uptime_text)
        self._lbl_lat.setText(format_latency_ms(latency_ms))
        for lbl in (self._lbl_time, self._lbl_lat):
            lbl.setStyleSheet(
                f"color: {pal.muted}; font-size: 12px; font-family: 'Cascadia Code', Consolas, monospace; background: transparent;"
            )

        for key, (b, ic, tx, ck) in self._mode_rows.items():
            sel = (key == mode)
            icon_k = "desktop" if key == "local" else "globe"
            fg = pal.accent if sel else pal.text
            bg = pal.surface_alt if sel else "transparent"
            b.setStyleSheet(f"QPushButton {{ background-color: {bg}; border: none; border-radius: 10px; }}")
            attach_smooth_motion(b, radius=10.0, dark=pal.dark)
            ic.setPixmap(_icon_pixmap(icon_k, 16, fg, stroke=1.7))
            tx.setStyleSheet(f"color: {fg}; font-size: 13px; font-weight: {'700' if sel else '600'}; background: transparent;")
            ck.setPixmap(_icon_pixmap("check", 14, pal.accent, stroke=2.0) if sel else QPixmap())

        for b in (self._btn_open, self._btn_upd):
            b.setStyleSheet(f"QPushButton {{ color: {pal.muted}; font-size: 11.5px; font-weight: 600; border: none; border-radius: 8px; padding: 4px; }} QPushButton:hover {{ color: {pal.text}; }}")
            attach_smooth_motion(b, radius=8.0, dark=pal.dark)
        self._btn_quit.setStyleSheet(f"QPushButton {{ color: {pal.danger}; font-size: 11.5px; font-weight: 600; border: none; border-radius: 8px; padding: 4px; }}")
        attach_smooth_motion(self._btn_quit, radius=8.0, dark=pal.dark)

    def show_animated(self, target_pos: QPoint) -> None:
        if not _allow_qt_motion():
            self.setWindowOpacity(1.0)
            self.move(target_pos)
            self.show()
            return
        start_pos = QPoint(target_pos.x(), target_pos.y() + 12)
        self.move(start_pos)
        self.setWindowOpacity(0.0)
        self.show()
        anim = getattr(self, "_open_anim", None)
        if isinstance(anim, QVariantAnimation):
            anim.stop()
        anim = QVariantAnimation(self)
        anim.setDuration(185)
        anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)

        def _tick(v: object) -> None:
            t = float(v)
            self.setWindowOpacity(t)
            self.move(QPoint(target_pos.x(), int(round(start_pos.y() + (target_pos.y() - start_pos.y()) * t))))

        anim.valueChanged.connect(_tick)
        self._open_anim = anim
        anim.start()


def QIcon_from_glyph(kind: str, size: int, hex_color: str) -> Any:
    from PyQt6.QtGui import QIcon
    return QIcon(_icon_pixmap(kind, size, hex_color, stroke=2.0))
