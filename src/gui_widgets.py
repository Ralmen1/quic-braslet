"""Swiss Minimal 2.0 custom PyQt6 widgets (palette, vector icons, monotonic ring, toggle, slider, chart, toast)."""

from __future__ import annotations

import ctypes
import math
import sys
from dataclasses import dataclass
from typing import Callable

from PyQt6.QtCore import (
    QEasingCurve,
    QEvent,
    QObject,
    QPointF,
    QRectF,
    Qt,
    QTimer,
    QVariantAnimation,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QPainter,
    QPainterPath,
    QPen,
    QRadialGradient,
)
from PyQt6.QtWidgets import (
    QAbstractButton,
    QDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QWidget,
)

from .config import RING_PALETTES
from .ui_state import RingPhaseController, TrafficSample, format_bytes_ru, format_speed_mbps


@dataclass(frozen=True)
class ThemePalette:
    dark: bool
    bg: str
    surface: str
    surface_alt: str
    input_bg: str
    border: str
    divider: str
    text: str
    muted: str
    accent: str
    accent_name: str
    primary_bg: str
    primary_text: str
    danger: str
    warn: str
    info: str
    ring_inner: str
    ring_track: str
    backdrop: str


def get_palette(theme: str, ring_color: str = "emerald") -> ThemePalette:
    dark = str(theme).lower() != "light"
    label, dark_acc, light_acc = RING_PALETTES.get(ring_color, RING_PALETTES["emerald"])
    if dark:
        return ThemePalette(
            dark=True,
            bg="#0E1015",
            surface="#161922",
            surface_alt="#1C202B",
            input_bg="#10131A",
            border="#292E3B",
            divider="#222734",
            text="#F7F9FC",
            muted="#B6BCCB",
            accent=dark_acc,
            accent_name=label,
            primary_bg="#F7F9FC",
            primary_text="#111318",
            danger="#F87171",
            warn="#FBBF24",
            info="#60A5FA",
            ring_inner="#191D26",
            ring_track="#252A36",
            backdrop="rgba(6, 8, 12, 168)",
        )
    return ThemePalette(
        dark=False,
        bg="#F7F9FC",
        surface="#FFFFFF",
        surface_alt="#EEF2F7",
        input_bg="#F3F5F9",
        border="#D9E0EC",
        divider="#E6ECF5",
        text="#131925",
        muted="#5A657A",
        accent=light_acc,
        accent_name=label,
        primary_bg="#131925",
        primary_text="#FFFFFF",
        danger="#DC2626",
        warn="#D97706",
        info="#2563EB",
        ring_inner="#FFFFFF",
        ring_track="#E2E8F0",
        backdrop="rgba(15, 23, 42, 110)",
    )


def is_reduced_motion_enabled() -> bool:
    """Respect Windows OS 'Show animations in Windows' accessibility preference."""
    if sys.platform != "win32":
        return False
    try:
        val = ctypes.c_int(1)
        # SPI_GETCLIENTAREAANIMATION = 0x1042
        ok = ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(val), 0)
        if ok:
            return val.value == 0
    except Exception:
        pass
    return False


def animate_dialog_fade_in(dlg: QDialog, duration_ms: int = 185) -> None:
    """Smooth interrupt-safe windowOpacity entrance for modal QDialogs."""
    if is_reduced_motion_enabled():
        return
    try:
        from PyQt6.QtWidgets import QApplication

        app = QApplication.instance()
        if app is not None and app.platformName().lower() == "offscreen":
            return
    except Exception:
        pass
    dlg.setWindowOpacity(0.0)
    anim = QVariantAnimation(dlg)
    anim.setDuration(duration_ms)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.valueChanged.connect(lambda v: dlg.setWindowOpacity(float(v)))
    dlg._fade_in_anim = anim  # type: ignore[attr-defined]
    QTimer.singleShot(0, anim.start)


class _SmoothPressOverlay(QWidget):
    """Lightweight non-intercepting tint overlay drawn inside interactive buttons/cards for silky hover+press feedback."""

    def __init__(self, target: QWidget, radius: float = 11.0, dark_tint: bool = True) -> None:
        super().__init__(target)
        self._radius = radius
        self._dark_tint = dark_tint
        self._hover_t = 0.0
        self._press_t = 0.0
        self._pressed = False
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._hover_anim.valueChanged.connect(self._on_hover)

        self._press_anim = QVariantAnimation(self)
        self._press_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._press_anim.valueChanged.connect(self._on_press)

        target.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        target.installEventFilter(self)
        self.setGeometry(target.rect())
        self.raise_()
        self.show()

    def set_dark_tint(self, dark: bool) -> None:
        self._dark_tint = dark
        self.update()

    def _on_hover(self, v: object) -> None:
        self._hover_t = float(v)
        self.update()

    def _on_press(self, v: object) -> None:
        self._press_t = float(v)
        self.update()

    def _anim_hover(self, dst: float, dur: int) -> None:
        if is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_t = dst
            self.update()
            return
        self._hover_anim.stop()
        self._hover_anim.setDuration(dur)
        self._hover_anim.setStartValue(self._hover_t)
        self._hover_anim.setEndValue(dst)
        self._hover_anim.start()

    def _anim_press(self, dst: float, dur: int) -> None:
        if is_reduced_motion_enabled():
            self._press_anim.stop()
            self._press_t = dst
            self.update()
            return
        self._press_anim.stop()
        self._press_anim.setDuration(dur)
        self._press_anim.setStartValue(self._press_t)
        self._press_anim.setEndValue(dst)
        self._press_anim.start()

    def eventFilter(self, obj: object, event: object) -> bool:
        if event is None or obj is not self.parentWidget():
            return False
        et = event.type()  # type: ignore[attr-defined]
        par = self.parentWidget()
        if et == QEvent.Type.Resize and par is not None:
            self.setGeometry(par.rect())
            self.raise_()
        elif et in (QEvent.Type.Show, QEvent.Type.ChildAdded):
            if par is not None:
                self.setGeometry(par.rect())
                self.raise_()
        elif et == QEvent.Type.Enter:
            if par is not None and par.isEnabled():
                self._anim_hover(1.0, 150)
        elif et in (QEvent.Type.Leave, QEvent.Type.Hide):
            self._pressed = False
            self._anim_hover(0.0, 180)
            self._anim_press(0.0, 180)
        elif et == QEvent.Type.EnabledChange:
            if par is not None and not par.isEnabled():
                self._pressed = False
                self._anim_hover(0.0, 120)
                self._anim_press(0.0, 120)
        elif et == QEvent.Type.MouseButtonPress:
            if par is not None and par.isEnabled():
                self._pressed = True
                self._anim_press(1.0, 80)
        elif et == QEvent.Type.MouseButtonRelease:
            if self._pressed:
                self._pressed = False
                self._anim_press(0.0, 190)
        return False

    def paintEvent(self, _event: object) -> None:
        if self._hover_t <= 0.004 and self._press_t <= 0.004:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        rect = QRectF(0.5, 0.5, max(0.0, self.width() - 1.0), max(0.0, self.height() - 1.0))
        if self._hover_t > 0.004:
            hc = QColor(255, 255, 255, int(18 * self._hover_t)) if self._dark_tint else QColor(15, 23, 42, int(14 * self._hover_t))
            p.setBrush(QBrush(hc))
            p.drawRoundedRect(rect, self._radius, self._radius)
        if self._press_t > 0.004:
            pc = QColor(0, 0, 0, int(36 * self._press_t)) if self._dark_tint else QColor(15, 23, 42, int(26 * self._press_t))
            p.setBrush(QBrush(pc))
            p.drawRoundedRect(rect, self._radius, self._radius)


def attach_smooth_motion(widget: QWidget, radius: float = 11.0, dark: bool = True) -> _SmoothPressOverlay:
    """Attach interrupt-safe smooth hover+press tint overlay to any QPushButton or clickable card (DPI-safe)."""
    existing = getattr(widget, "_smooth_motion_overlay", None)
    if isinstance(existing, _SmoothPressOverlay):
        existing.set_dark_tint(dark)
        return existing
    ov = _SmoothPressOverlay(widget, radius=radius, dark_tint=dark)
    widget._smooth_motion_overlay = ov  # type: ignore[attr-defined]
    return ov


def lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    t = max(0.0, min(1.0, float(t)))
    return QColor(
        int(round(c1.red() + (c2.red() - c1.red()) * t)),
        int(round(c1.green() + (c2.green() - c1.green()) * t)),
        int(round(c1.blue() + (c2.blue() - c1.blue()) * t)),
        int(round(c1.alpha() + (c2.alpha() - c1.alpha()) * t)),
    )


def draw_vector_glyph(p: QPainter, kind: str, cx: float, cy: float, s: float, color: QColor, stroke: float = 1.8) -> None:
    pen = QPen(color, stroke, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    ox = cx - s * 0.5
    oy = cy - s * 0.5

    if kind == "moon":
        outer = QPainterPath()
        outer.addEllipse(QRectF(ox + s * 0.14, oy + s * 0.12, s * 0.72, s * 0.72))
        cut = QPainterPath()
        cut.addEllipse(QRectF(ox + s * 0.38, oy + s * 0.04, s * 0.62, s * 0.62))
        p.drawPath(outer.subtracted(cut))
    elif kind == "sun":
        p.drawEllipse(QPointF(cx, cy), s * 0.20, s * 0.20)
        for deg in range(0, 360, 45):
            rad = math.radians(deg)
            p.drawLine(
                QPointF(cx + math.cos(rad) * s * 0.33, cy + math.sin(rad) * s * 0.33),
                QPointF(cx + math.cos(rad) * s * 0.47, cy + math.sin(rad) * s * 0.47),
            )
    elif kind == "terminal":
        p.drawLine(QPointF(ox + s * 0.12, oy + s * 0.26), QPointF(ox + s * 0.44, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.44, oy + s * 0.50), QPointF(ox + s * 0.12, oy + s * 0.74))
        p.drawLine(QPointF(ox + s * 0.52, oy + s * 0.74), QPointF(ox + s * 0.88, oy + s * 0.74))
    elif kind == "sliders":
        xs = (ox + s * 0.20, ox + s * 0.50, ox + s * 0.80)
        ks = (oy + s * 0.62, oy + s * 0.34, oy + s * 0.68)
        for x, ky in zip(xs, ks):
            p.drawLine(QPointF(x, oy + s * 0.10), QPointF(x, ky - s * 0.12))
            p.drawLine(QPointF(x, ky + s * 0.12), QPointF(x, oy + s * 0.90))
            p.drawLine(QPointF(x - s * 0.12, ky), QPointF(x + s * 0.12, ky))
    elif kind == "close":
        p.drawLine(QPointF(ox + s * 0.20, oy + s * 0.20), QPointF(ox + s * 0.80, oy + s * 0.80))
        p.drawLine(QPointF(ox + s * 0.80, oy + s * 0.20), QPointF(ox + s * 0.20, oy + s * 0.80))
    elif kind == "back":
        p.drawLine(QPointF(ox + s * 0.62, oy + s * 0.20), QPointF(ox + s * 0.32, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.32, oy + s * 0.50), QPointF(ox + s * 0.62, oy + s * 0.80))
    elif kind == "chevron_right":
        p.drawLine(QPointF(ox + s * 0.38, oy + s * 0.22), QPointF(ox + s * 0.66, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.66, oy + s * 0.50), QPointF(ox + s * 0.38, oy + s * 0.78))
    elif kind == "chevron_down":
        p.drawLine(QPointF(ox + s * 0.22, oy + s * 0.36), QPointF(ox + s * 0.50, oy + s * 0.64))
        p.drawLine(QPointF(ox + s * 0.50, oy + s * 0.64), QPointF(ox + s * 0.78, oy + s * 0.36))
    elif kind == "chevron_up":
        p.drawLine(QPointF(ox + s * 0.22, oy + s * 0.64), QPointF(ox + s * 0.50, oy + s * 0.36))
        p.drawLine(QPointF(ox + s * 0.50, oy + s * 0.36), QPointF(ox + s * 0.78, oy + s * 0.64))
    elif kind == "plus":
        p.drawLine(QPointF(cx, oy + s * 0.18), QPointF(cx, oy + s * 0.82))
        p.drawLine(QPointF(ox + s * 0.18, cy), QPointF(ox + s * 0.82, cy))
    elif kind == "edit":
        p.drawLine(QPointF(ox + s * 0.20, oy + s * 0.80), QPointF(ox + s * 0.74, oy + s * 0.26))
        p.drawLine(QPointF(ox + s * 0.62, oy + s * 0.16), QPointF(ox + s * 0.84, oy + s * 0.38))
        p.drawLine(QPointF(ox + s * 0.16, oy + s * 0.84), QPointF(ox + s * 0.34, oy + s * 0.78))
    elif kind == "trash":
        p.drawLine(QPointF(ox + s * 0.18, oy + s * 0.26), QPointF(ox + s * 0.82, oy + s * 0.26))
        p.drawLine(QPointF(ox + s * 0.38, oy + s * 0.14), QPointF(ox + s * 0.62, oy + s * 0.14))
        p.drawRoundedRect(QRectF(ox + s * 0.26, oy + s * 0.26, s * 0.48, s * 0.60), 2.5, 2.5)
        p.drawLine(QPointF(ox + s * 0.42, oy + s * 0.42), QPointF(ox + s * 0.42, oy + s * 0.72))
        p.drawLine(QPointF(ox + s * 0.58, oy + s * 0.42), QPointF(ox + s * 0.58, oy + s * 0.72))
    elif kind == "eye":
        path = QPainterPath()
        path.moveTo(ox + s * 0.08, cy)
        path.quadTo(cx, oy + s * 0.16, ox + s * 0.92, cy)
        path.quadTo(cx, oy + s * 0.84, ox + s * 0.08, cy)
        p.drawPath(path)
        p.drawEllipse(QPointF(cx, cy), s * 0.15, s * 0.15)
    elif kind == "eye_off":
        draw_vector_glyph(p, "eye", cx, cy, s, color, stroke)
        p.drawLine(QPointF(ox + s * 0.16, oy + s * 0.84), QPointF(ox + s * 0.84, oy + s * 0.16))
    elif kind == "server":
        p.drawRoundedRect(QRectF(ox + s * 0.12, oy + s * 0.16, s * 0.76, s * 0.28), 2.5, 2.5)
        p.drawRoundedRect(QRectF(ox + s * 0.12, oy + s * 0.56, s * 0.76, s * 0.28), 2.5, 2.5)
        p.drawPoint(QPointF(ox + s * 0.26, oy + s * 0.30))
        p.drawPoint(QPointF(ox + s * 0.26, oy + s * 0.70))
    elif kind == "services":
        p.drawRoundedRect(QRectF(ox + s * 0.36, oy + s * 0.10, s * 0.28, s * 0.24), 2.0, 2.0)
        p.drawRoundedRect(QRectF(ox + s * 0.10, oy + s * 0.64, s * 0.26, s * 0.24), 2.0, 2.0)
        p.drawRoundedRect(QRectF(ox + s * 0.64, oy + s * 0.64, s * 0.26, s * 0.24), 2.0, 2.0)
        p.drawLine(QPointF(cx, oy + s * 0.34), QPointF(cx, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.23, oy + s * 0.50), QPointF(ox + s * 0.77, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.23, oy + s * 0.50), QPointF(ox + s * 0.23, oy + s * 0.64))
        p.drawLine(QPointF(ox + s * 0.77, oy + s * 0.50), QPointF(ox + s * 0.77, oy + s * 0.64))
    elif kind == "ring":
        p.drawEllipse(QPointF(cx, cy), s * 0.38, s * 0.38)
        p.setBrush(QBrush(color))
        p.drawEllipse(QPointF(cx, cy), s * 0.08, s * 0.08)
    elif kind == "display":
        p.drawRoundedRect(QRectF(ox + s * 0.12, oy + s * 0.16, s * 0.76, s * 0.68), 3.0, 3.0)
        p.drawLine(QPointF(ox + s * 0.12, oy + s * 0.40), QPointF(ox + s * 0.88, oy + s * 0.40))
        p.drawLine(QPointF(ox + s * 0.42, oy + s * 0.40), QPointF(ox + s * 0.42, oy + s * 0.84))
    elif kind == "bell":
        path = QPainterPath()
        path.moveTo(ox + s * 0.22, oy + s * 0.68)
        path.lineTo(ox + s * 0.26, oy + s * 0.38)
        path.quadTo(cx, oy + s * 0.12, ox + s * 0.74, oy + s * 0.38)
        path.lineTo(ox + s * 0.78, oy + s * 0.68)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(QPointF(ox + s * 0.14, oy + s * 0.68), QPointF(ox + s * 0.86, oy + s * 0.68))
        p.drawLine(QPointF(ox + s * 0.44, oy + s * 0.82), QPointF(ox + s * 0.56, oy + s * 0.82))
    elif kind == "info":
        p.drawEllipse(QPointF(cx, cy), s * 0.40, s * 0.40)
        p.drawLine(QPointF(cx, oy + s * 0.46), QPointF(cx, oy + s * 0.70))
        p.drawPoint(QPointF(cx, oy + s * 0.32))
    elif kind == "refresh":
        rect = QRectF(ox + s * 0.16, oy + s * 0.16, s * 0.68, s * 0.68)
        p.drawArc(rect, 35 * 16, 260 * 16)
        p.drawLine(QPointF(ox + s * 0.74, oy + s * 0.18), QPointF(ox + s * 0.82, oy + s * 0.36))
        p.drawLine(QPointF(ox + s * 0.82, oy + s * 0.36), QPointF(ox + s * 0.64, oy + s * 0.36))
    elif kind == "search":
        p.drawEllipse(QPointF(ox + s * 0.44, oy + s * 0.44), s * 0.28, s * 0.28)
        p.drawLine(QPointF(ox + s * 0.65, oy + s * 0.65), QPointF(ox + s * 0.86, oy + s * 0.86))
    elif kind == "bars":
        for i, h in enumerate((0.28, 0.46, 0.64, 0.82)):
            x = ox + s * (0.18 + i * 0.21)
            p.drawLine(QPointF(x, oy + s * 0.86), QPointF(x, oy + s * (0.86 - h)))
    elif kind == "power":
        r = s * 0.36
        rect = QRectF(cx - r, cy - r + s * 0.04, r * 2, r * 2)
        p.drawArc(rect, -222 * 16, 264 * 16)
        p.drawLine(QPointF(cx, cy - r - s * 0.08), QPointF(cx, cy - s * 0.02))
    elif kind == "desktop":
        p.drawRoundedRect(QRectF(ox + s * 0.12, oy + s * 0.18, s * 0.76, s * 0.50), 2.5, 2.5)
        p.drawLine(QPointF(ox + s * 0.34, oy + s * 0.82), QPointF(ox + s * 0.66, oy + s * 0.82))
        p.drawLine(QPointF(cx, oy + s * 0.68), QPointF(cx, oy + s * 0.82))
    elif kind == "globe":
        p.drawEllipse(QPointF(cx, cy), s * 0.38, s * 0.38)
        p.drawEllipse(QRectF(cx - s * 0.18, cy - s * 0.38, s * 0.36, s * 0.76))
        p.drawLine(QPointF(ox + s * 0.12, cy), QPointF(ox + s * 0.88, cy))
    elif kind == "check":
        p.drawLine(QPointF(ox + s * 0.18, oy + s * 0.52), QPointF(ox + s * 0.42, oy + s * 0.74))
        p.drawLine(QPointF(ox + s * 0.42, oy + s * 0.74), QPointF(ox + s * 0.82, oy + s * 0.28))


class IconBoxButton(QPushButton):
    """36x36 Swiss rounded-square vector button with smooth hover and press scale."""

    def __init__(self, kind: str, size: int = 36, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._kind = kind
        self._palette = get_palette("dark")
        self._active = False
        self._danger = False
        self._hover_t = 0.0
        self._scale = 1.0
        self._angle = 0.0
        self._pressed = False
        self.setFixedSize(size, size)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setFlat(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        self._scale_anim = QVariantAnimation(self)
        self._scale_anim.valueChanged.connect(self._on_scale)
        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._hover_anim.valueChanged.connect(self._on_hover)
        self._rot_anim = QVariantAnimation(self)
        self._rot_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._rot_anim.valueChanged.connect(self._on_angle)

    def _on_scale(self, v: object) -> None:
        self._scale = float(v)
        self.update()

    def _on_hover(self, v: object) -> None:
        self._hover_t = float(v)
        self.update()

    def _on_angle(self, v: object) -> None:
        self._angle = float(v)
        self.update()

    def spin_once(self, start_deg: float = -90.0) -> None:
        if is_reduced_motion_enabled() or not self.isVisible():
            self._rot_anim.stop()
            self._angle = 0.0
            self.update()
            return
        self._rot_anim.stop()
        self._rot_anim.setDuration(280)
        self._rot_anim.setStartValue(start_deg)
        self._rot_anim.setEndValue(0.0)
        self._rot_anim.start()

    def set_kind(self, kind: str) -> None:
        if self._kind != kind:
            self._kind = kind
            self.update()

    def set_palette(self, pal: ThemePalette, active: bool = False, danger: bool = False) -> None:
        self._palette = pal
        self._active = active
        self._danger = danger
        self.update()

    def enterEvent(self, event: object) -> None:
        if self.isEnabled():
            if is_reduced_motion_enabled():
                self._hover_t = 1.0
                self.update()
            else:
                self._hover_anim.stop()
                self._hover_anim.setDuration(150)
                self._hover_anim.setStartValue(self._hover_t)
                self._hover_anim.setEndValue(1.0)
                self._hover_anim.start()
        super().enterEvent(event)  # type: ignore[arg-type]

    def leaveEvent(self, event: object) -> None:
        self._pressed = False
        if is_reduced_motion_enabled():
            self._hover_t = 0.0
            self._scale = 1.0
            self.update()
        else:
            self._hover_anim.stop()
            self._hover_anim.setDuration(180)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(0.0)
            self._hover_anim.start()
            if self._scale != 1.0:
                self._scale_anim.stop()
                self._scale_anim.setDuration(180)
                self._scale_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                self._scale_anim.setStartValue(self._scale)
                self._scale_anim.setEndValue(1.0)
                self._scale_anim.start()
        super().leaveEvent(event)  # type: ignore[arg-type]

    def hideEvent(self, event: object) -> None:
        self._pressed = False
        self._hover_anim.stop()
        self._scale_anim.stop()
        self._hover_t = 0.0
        self._scale = 1.0
        super().hideEvent(event)  # type: ignore[arg-type]

    def mousePressEvent(self, event: object) -> None:
        if self.isEnabled() and not is_reduced_motion_enabled():
            self._pressed = True
            self._scale_anim.stop()
            self._scale_anim.setDuration(85)
            self._scale_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            self._scale_anim.setStartValue(self._scale)
            self._scale_anim.setEndValue(0.89)
            self._scale_anim.start()
        super().mousePressEvent(event)  # type: ignore[arg-type]

    def mouseReleaseEvent(self, event: object) -> None:
        if self._pressed or self._scale != 1.0:
            self._pressed = False
            if is_reduced_motion_enabled():
                self._scale = 1.0
                self.update()
            else:
                self._scale_anim.stop()
                self._scale_anim.setDuration(210)
                self._scale_anim.setEasingCurve(QEasingCurve.Type.OutBack)
                self._scale_anim.setStartValue(self._scale)
                self._scale_anim.setEndValue(1.0)
                self._scale_anim.start()
        super().mouseReleaseEvent(event)  # type: ignore[arg-type]

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        cx, cy = w * 0.5, h * 0.5
        p.translate(cx, cy)
        p.scale(self._scale, self._scale)
        p.translate(-cx, -cy)

        pal = self._palette
        if self._active:
            bg = QColor(pal.primary_bg)
            border = QColor(pal.primary_bg)
            fg = QColor(pal.primary_text)
        else:
            bg = lerp_color(QColor(pal.surface), QColor(pal.surface_alt), self._hover_t)
            border = QColor(pal.accent if self.hasFocus() else pal.border)
            fg = lerp_color(QColor(pal.danger if self._danger else pal.muted), QColor(pal.danger if self._danger else pal.text), self._hover_t)

        p.setPen(QPen(border, 1.2))
        p.setBrush(QBrush(bg))
        p.drawRoundedRect(QRectF(1.0, 1.0, w - 2.0, h - 2.0), 10.0, 10.0)
        if abs(self._angle) > 0.01:
            p.save()
            p.translate(cx, cy)
            p.rotate(self._angle)
            p.translate(-cx, -cy)
            draw_vector_glyph(p, self._kind, cx, cy, min(w, h) * 0.47, fg, stroke=1.75)
            p.restore()
        else:
            draw_vector_glyph(p, self._kind, cx, cy, min(w, h) * 0.47, fg, stroke=1.75)


class SwissToggleSwitch(QAbstractButton):
    """Smooth pill toggle switch matching Swiss Minimal 2.0 screens."""

    def __init__(self, checked: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self._pos = 1.0 if checked else 0.0
        self._hover_t = 0.0
        self._palette = get_palette("dark")
        self.setFixedSize(44, 24)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(205)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_pos)
        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._hover_anim.valueChanged.connect(self._on_hover)
        self.toggled.connect(self._on_toggled)

    def _on_pos(self, v: object) -> None:
        self._pos = float(v)
        self.update()

    def _on_hover(self, v: object) -> None:
        self._hover_t = float(v)
        self.update()

    def enterEvent(self, event: object) -> None:
        if self.isEnabled() and not is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_anim.setDuration(140)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(1.0)
            self._hover_anim.start()
        super().enterEvent(event)  # type: ignore[arg-type]

    def leaveEvent(self, event: object) -> None:
        if not is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_anim.setDuration(160)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(0.0)
            self._hover_anim.start()
        else:
            self._hover_t = 0.0
            self.update()
        super().leaveEvent(event)  # type: ignore[arg-type]

    def _on_toggled(self, on: bool) -> None:
        if is_reduced_motion_enabled() or not self.isVisible():
            self._anim.stop()
            self._pos = 1.0 if on else 0.0
            self.update()
            return
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def set_palette(self, pal: ThemePalette) -> None:
        self._palette = pal
        self.update()

    def set_checked_instant(self, on: bool) -> None:
        self.blockSignals(True)
        self.setChecked(on)
        self.blockSignals(False)
        self._anim.stop()
        self._pos = 1.0 if on else 0.0
        self.update()

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        r = h * 0.5
        off_col = QColor("#363D4E" if self._palette.dark else "#CBD5E1")
        on_col = QColor(self._palette.accent)
        track = lerp_color(off_col, on_col, self._pos)
        if not self.isEnabled():
            track.setAlpha(120)
        p.setPen(QPen(QColor(self._palette.text), 1.2) if self.hasFocus() else Qt.PenStyle.NoPen)
        p.setBrush(QBrush(track))
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1.0, h - 1.0), r, r)

        pad = 3.0
        kr = (h - pad * 2.0) * 0.5
        stretch = math.sin(self._pos * math.pi) * 2.0
        kx = pad + kr + (w - 2.0 * (pad + kr)) * self._pos
        if self._hover_t > 0.02 and self.isEnabled():
            halo = QColor("#FFFFFF")
            halo.setAlpha(int(34 * self._hover_t))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(halo))
            p.drawEllipse(QPointF(kx, h * 0.5), kr + 2.2, kr + 2.2)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor("#FFFFFF")))
        p.drawRoundedRect(QRectF(kx - kr - stretch * 0.5, pad, kr * 2.0 + stretch, h - pad * 2.0), kr, kr)


class SwissRingButton(QAbstractButton):
    """Monotonic-phase circular power ring (~174px main or ~80px preview) with zero-jump state transitions."""

    def __init__(
        self,
        phase_ctrl: RingPhaseController,
        diameter: int = 174,
        interactive: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._phase = phase_ctrl
        self._diameter = diameter
        self._interactive = interactive
        self._state = "off"  # "off" | "connecting" | "connected" | "reconnecting" | "error"
        self._palette = get_palette("dark")
        self._ring_width = 3
        self._ring_animate = True
        self._ring_glow = True
        self._press_scale = 1.0
        self._hover_t = 0.0

        self._cur_ring = QColor("#292E3B")
        self._cur_glyph = QColor("#64748B")
        self._cur_glow_a = 0.0
        self._src_ring = QColor(self._cur_ring)
        self._dst_ring = QColor(self._cur_ring)
        self._src_glyph = QColor(self._cur_glyph)
        self._dst_glyph = QColor(self._cur_glyph)
        self._src_glow = 0.0
        self._dst_glow = 0.0

        pad_size = diameter + (32 if interactive else 16)
        self.setFixedSize(pad_size, pad_size)
        if interactive:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
            self.setAccessibleName("Кнопка подключения QUIC-Браслет")
        else:
            self.setEnabled(False)

        self._color_anim = QVariantAnimation(self)
        self._color_anim.setDuration(320)
        self._color_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._color_anim.valueChanged.connect(self._on_color_t)

        self._scale_anim = QVariantAnimation(self)
        self._scale_anim.valueChanged.connect(self._on_scale)

        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._hover_anim.valueChanged.connect(self._on_hover)

    def _on_scale(self, v: object) -> None:
        self._press_scale = float(v)
        self.update()

    def _on_hover(self, v: object) -> None:
        self._hover_t = float(v)
        self.update()

    def enterEvent(self, event: object) -> None:
        if self._interactive and not is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_anim.setDuration(180)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(1.0)
            self._hover_anim.start()
        super().enterEvent(event)  # type: ignore[arg-type]

    def leaveEvent(self, event: object) -> None:
        if self._interactive:
            if not is_reduced_motion_enabled():
                self._hover_anim.stop()
                self._hover_anim.setDuration(200)
                self._hover_anim.setStartValue(self._hover_t)
                self._hover_anim.setEndValue(0.0)
                self._hover_anim.start()
                if self._press_scale != 1.0:
                    self._scale_anim.stop()
                    self._scale_anim.setDuration(190)
                    self._scale_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                    self._scale_anim.setStartValue(self._press_scale)
                    self._scale_anim.setEndValue(1.0)
                    self._scale_anim.start()
            else:
                self._hover_t = 0.0
                self._press_scale = 1.0
                self.update()
        super().leaveEvent(event)  # type: ignore[arg-type]

    def _on_color_t(self, v: object) -> None:
        t = float(v)
        self._cur_ring = lerp_color(self._src_ring, self._dst_ring, t)
        self._cur_glyph = lerp_color(self._src_glyph, self._dst_glyph, t)
        self._cur_glow_a = self._src_glow + (self._dst_glow - self._src_glow) * t
        self.update()

    def _target_colors(self) -> tuple[QColor, QColor, float]:
        pal = self._palette
        if self._state == "connected":
            return QColor(pal.accent), QColor(pal.accent), (82.0 if pal.dark else 64.0)
        if self._state in ("connecting", "reconnecting"):
            return QColor(pal.warn), QColor(pal.warn), 62.0
        if self._state == "error":
            return QColor(pal.danger), QColor(pal.danger), 58.0
        return QColor(pal.ring_track), QColor(pal.muted), 0.0

    def apply_appearance(
        self,
        state: str,
        palette: ThemePalette,
        ring_width: int,
        ring_animate: bool,
        ring_glow: bool,
        animate_color: bool = True,
    ) -> None:
        """Update visual state/palette/thickness WITHOUT touching orbital phase angle."""
        changed = (
            self._state != state
            or self._palette != palette
            or self._ring_width != ring_width
            or self._ring_animate != ring_animate
            or self._ring_glow != ring_glow
        )
        self._state = state
        self._palette = palette
        self._ring_width = max(1, min(6, int(ring_width)))
        self._ring_animate = bool(ring_animate)
        self._ring_glow = bool(ring_glow)
        if not changed:
            return
        dst_r, dst_g, dst_glow = self._target_colors()
        if animate_color and self.isVisible() and not is_reduced_motion_enabled():
            self._src_ring = QColor(self._cur_ring)
            self._dst_ring = dst_r
            self._src_glyph = QColor(self._cur_glyph)
            self._dst_glyph = dst_g
            self._src_glow = self._cur_glow_a
            self._dst_glow = dst_glow
            self._color_anim.stop()
            self._color_anim.setStartValue(0.0)
            self._color_anim.setEndValue(1.0)
            self._color_anim.start()
        else:
            self._color_anim.stop()
            self._cur_ring = dst_r
            self._cur_glyph = dst_g
            self._cur_glow_a = dst_glow
            self.update()

    def mousePressEvent(self, event: object) -> None:
        if self._interactive and not is_reduced_motion_enabled():
            self._scale_anim.stop()
            self._scale_anim.setDuration(85)
            self._scale_anim.setStartValue(self._press_scale)
            self._scale_anim.setEndValue(0.95)
            self._scale_anim.start()
        super().mousePressEvent(event)  # type: ignore[arg-type]

    def mouseReleaseEvent(self, event: object) -> None:
        if self._interactive:
            self._scale_anim.stop()
            self._scale_anim.setDuration(200)
            self._scale_anim.setEasingCurve(QEasingCurve.Type.OutBack)
            self._scale_anim.setStartValue(self._press_scale)
            self._scale_anim.setEndValue(1.0)
            self._scale_anim.start()
        super().mouseReleaseEvent(event)  # type: ignore[arg-type]

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        cx, cy = w * 0.5, h * 0.5
        eff_scale = self._press_scale * (1.0 + 0.015 * self._hover_t)
        p.translate(cx, cy)
        p.scale(eff_scale, eff_scale)
        p.translate(-cx, -cy)

        outer_r = self._diameter * 0.5
        inner_r = outer_r * 0.855

        # 1) Soft outer glow (gentle breathing while connecting/reconnecting)
        if self._ring_glow and self._cur_glow_a > 1.0:
            breath = (
                0.76 + 0.24 * math.sin(math.radians(self._phase.angle * 3.0))
                if self._state in ("connecting", "reconnecting")
                else 1.0
            )
            glow_r = outer_r + (16.0 if self._interactive else 8.0)
            grad = QRadialGradient(cx, cy, glow_r)
            c_mid = QColor(self._cur_ring)
            c_mid.setAlpha(int(min(255, self._cur_glow_a * 0.55 * breath)))
            c_zero = QColor(self._cur_ring)
            c_zero.setAlpha(0)
            grad.setColorAt(0.72, c_mid)
            grad.setColorAt(1.0, c_zero)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(grad))
            p.drawEllipse(QPointF(cx, cy), glow_r, glow_r)

        # 2) Subtle ring backdrop (light mode shows clean soft halo disk)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor(self._palette.surface_alt if not self._palette.dark else self._palette.bg)))
        p.drawEllipse(QPointF(cx, cy), outer_r, outer_r)

        # 3) Inner circular disk
        p.setBrush(QBrush(QColor(self._palette.ring_inner)))
        p.drawEllipse(QPointF(cx, cy), inner_r, inner_r)

        # 4) Main ring stroke
        stroke_w = float(self._ring_width) if self._interactive else max(1.5, float(self._ring_width) * 0.72)
        p.setPen(QPen(self._cur_ring, stroke_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(QPointF(cx, cy), outer_r, outer_r)

        # Focus outline for keyboard accessibility
        if self._interactive and self.hasFocus():
            fpen = QPen(QColor(self._palette.text), 1.4, Qt.PenStyle.DashLine)
            p.setPen(fpen)
            p.drawEllipse(QPointF(cx, cy), outer_r + 6.0, outer_r + 6.0)

        # 5) Orbiting luminous dot on ring (active or connecting or preview)
        show_dot = (self._state != "off" or not self._interactive)
        if show_dot:
            rad = math.radians(self._phase.angle - 90.0)
            dx = cx + math.cos(rad) * outer_r
            dy = cy + math.sin(rad) * outer_r
            dot_r = (4.6 if self._interactive else 3.2) + max(0.0, (stroke_w - 3.0) * 0.35)
            if self._ring_glow:
                dgrad = QRadialGradient(dx, dy, dot_r * 3.0)
                c1 = QColor(self._cur_ring)
                c1.setAlpha(185)
                c0 = QColor(self._cur_ring)
                c0.setAlpha(0)
                dgrad.setColorAt(0.0, c1)
                dgrad.setColorAt(1.0, c0)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(dgrad))
                p.drawEllipse(QPointF(dx, dy), dot_r * 3.0, dot_r * 3.0)
            p.setPen(QPen(self._cur_ring, 2.0))
            p.setBrush(QBrush(QColor("#FFFFFF")))
            p.drawEllipse(QPointF(dx, dy), dot_r, dot_r)

        # 6) Crisp centered power symbol (~58px on 174px ring)
        glyph_size = self._diameter * (58.0 / 174.0)
        glyph_stroke = 3.2 if self._interactive else 2.2
        draw_vector_glyph(p, "power", cx, cy, glyph_size, self._cur_glyph, stroke=glyph_stroke)


class SlidingModeSwitch(QFrame):
    """High-contrast 2-segment sliding pill switcher ('Локальный' | 'Онлайн')."""

    mode_changed = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = "local"
        self._pill_x = 0.0
        self._palette = get_palette("dark")
        self.setFixedHeight(48)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(235)
        self._anim.setEasingCurve(QEasingCurve.Type.OutQuart)
        self._anim.valueChanged.connect(self._on_pill)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(5, 5, 5, 5)
        lay.setSpacing(4)

        self.btn_local = QPushButton("Локальный")
        self.btn_online = QPushButton("Онлайн")
        for btn, m in ((self.btn_local, "local"), (self.btn_online, "online")):
            btn.setFlat(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            btn.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
            btn.clicked.connect(lambda _=False, mode=m: self.mode_changed.emit(mode))
            attach_smooth_motion(btn, radius=10.0, dark=True)
            lay.addWidget(btn)

    def _on_pill(self, v: object) -> None:
        self._pill_x = float(v)
        self._refresh_btn_styles()
        self.update()

    def _target_x(self) -> float:
        return 1.0 if self._mode == "online" else 0.0

    def set_palette(self, pal: ThemePalette) -> None:
        self._palette = pal
        for btn in (self.btn_local, self.btn_online):
            attach_smooth_motion(btn, radius=10.0, dark=pal.dark)
        self._refresh_btn_styles()
        self.update()

    def set_mode(self, mode: str, animate: bool = True) -> None:
        norm = "online" if mode == "online" else "local"
        changed = self._mode != norm
        self._mode = norm
        dst = self._target_x()
        if changed and animate and self.isVisible() and not is_reduced_motion_enabled():
            self._anim.stop()
            self._anim.setStartValue(self._pill_x)
            self._anim.setEndValue(dst)
            self._anim.start()
        else:
            self._anim.stop()
            self._pill_x = dst
            self._refresh_btn_styles()
            self.update()

    def _refresh_btn_styles(self) -> None:
        pal = self._palette
        c_act = QColor(pal.primary_text)
        c_mut = QColor(pal.muted)
        t_online = max(0.0, min(1.0, self._pill_x))
        c_loc = lerp_color(c_act, c_mut, t_online).name()
        c_onl = lerp_color(c_mut, c_act, t_online).name()
        for btn, fg, active in (
            (self.btn_local, c_loc, t_online < 0.5),
            (self.btn_online, c_onl, t_online >= 0.5),
        ):
            fw = "700" if active else "600"
            btn.setStyleSheet(
                f"QPushButton {{ background: transparent; border: none; color: {fg}; font-size: 13px; font-weight: {fw}; }}"
            )

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = self._palette
        w, h = float(self.width()), float(self.height())
        p.setPen(QPen(QColor(pal.border), 1.1))
        p.setBrush(QBrush(QColor(pal.surface)))
        p.drawRoundedRect(QRectF(0.6, 0.6, w - 1.2, h - 1.2), 14.0, 14.0)

        pad = 5.0
        gap = 4.0
        pill_w = (w - pad * 2.0 - gap) * 0.5
        pill_h = h - pad * 2.0
        px = pad + (pill_w + gap) * self._pill_x
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor(pal.primary_bg)))
        p.drawRoundedRect(QRectF(px, pad, pill_w, pill_h), 10.0, 10.0)


class StatusPillButton(QPushButton):
    """Centered clickable status pill ('dot Подключено · Встроенный EU v') opening Servers."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._palette = get_palette("dark")
        self._dot_color = QColor("#64748B")
        self._src_dot = QColor(self._dot_color)
        self._dst_dot = QColor(self._dot_color)
        self._text_main = "Отключено · Локально"
        self._hover_t = 0.0
        self._scale = 1.0
        self._pressed = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedHeight(32)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._hover_anim.valueChanged.connect(self._on_hover)

        self._scale_anim = QVariantAnimation(self)
        self._scale_anim.valueChanged.connect(self._on_scale)

        self._dot_anim = QVariantAnimation(self)
        self._dot_anim.setDuration(240)
        self._dot_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._dot_anim.valueChanged.connect(self._on_dot)

    def _on_hover(self, v: object) -> None:
        self._hover_t = float(v)
        self.update()

    def _on_scale(self, v: object) -> None:
        self._scale = float(v)
        self.update()

    def _on_dot(self, v: object) -> None:
        self._dot_color = lerp_color(self._src_dot, self._dst_dot, float(v))
        self.update()

    def set_status(self, dot_hex: str, label: str, tooltip: str, pal: ThemePalette) -> None:
        new_dot = QColor(dot_hex)
        if new_dot != self._dst_dot and self.isVisible() and not is_reduced_motion_enabled():
            self._src_dot = QColor(self._dot_color)
            self._dst_dot = new_dot
            self._dot_anim.stop()
            self._dot_anim.setStartValue(0.0)
            self._dot_anim.setEndValue(1.0)
            self._dot_anim.start()
        else:
            self._dot_anim.stop()
            self._dot_color = new_dot
            self._dst_dot = new_dot
        self._text_main = label
        self._palette = pal
        self.setToolTip(tooltip)
        self.setAccessibleName(label)
        self.update()

    def enterEvent(self, event: object) -> None:
        if not is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_anim.setDuration(155)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(1.0)
            self._hover_anim.start()
        else:
            self._hover_t = 1.0
            self.update()
        super().enterEvent(event)  # type: ignore[arg-type]

    def leaveEvent(self, event: object) -> None:
        self._pressed = False
        if not is_reduced_motion_enabled():
            self._hover_anim.stop()
            self._hover_anim.setDuration(180)
            self._hover_anim.setStartValue(self._hover_t)
            self._hover_anim.setEndValue(0.0)
            self._hover_anim.start()
            if self._scale != 1.0:
                self._scale_anim.stop()
                self._scale_anim.setDuration(180)
                self._scale_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
                self._scale_anim.setStartValue(self._scale)
                self._scale_anim.setEndValue(1.0)
                self._scale_anim.start()
        else:
            self._hover_t = 0.0
            self._scale = 1.0
            self.update()
        super().leaveEvent(event)  # type: ignore[arg-type]

    def mousePressEvent(self, event: object) -> None:
        if not is_reduced_motion_enabled():
            self._pressed = True
            self._scale_anim.stop()
            self._scale_anim.setDuration(80)
            self._scale_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            self._scale_anim.setStartValue(self._scale)
            self._scale_anim.setEndValue(0.965)
            self._scale_anim.start()
        super().mousePressEvent(event)  # type: ignore[arg-type]

    def mouseReleaseEvent(self, event: object) -> None:
        if self._pressed or self._scale != 1.0:
            self._pressed = False
            if not is_reduced_motion_enabled():
                self._scale_anim.stop()
                self._scale_anim.setDuration(210)
                self._scale_anim.setEasingCurve(QEasingCurve.Type.OutBack)
                self._scale_anim.setStartValue(self._scale)
                self._scale_anim.setEndValue(1.0)
                self._scale_anim.start()
            else:
                self._scale = 1.0
                self.update()
        super().mouseReleaseEvent(event)  # type: ignore[arg-type]

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        pal = self._palette

        if abs(self._scale - 1.0) > 0.001:
            p.translate(w * 0.5, h * 0.5)
            p.scale(self._scale, self._scale)
            p.translate(-w * 0.5, -h * 0.5)

        font = QFont("Segoe UI", 11)
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        fm = p.fontMetrics()
        max_text_w = max(80, int(w - 64))
        elided = fm.elidedText(self._text_main, Qt.TextElideMode.ElideRight, max_text_w)
        tw = fm.horizontalAdvance(elided)
        content_w = 10.0 + 8.0 + tw + 8.0 + 12.0
        pill_w = min(w - 8.0, content_w + 22.0)
        pill_x = (w - pill_w) * 0.5

        bg_alpha = 1.0 if self.hasFocus() else self._hover_t
        if bg_alpha > 0.01:
            bcol = QColor(pal.accent if self.hasFocus() else pal.border)
            bcol.setAlpha(int(255 * bg_alpha))
            fcol = QColor(pal.surface)
            fcol.setAlpha(int(245 * bg_alpha))
            p.setPen(QPen(bcol, 1.0))
            p.setBrush(QBrush(fcol))
            p.drawRoundedRect(QRectF(pill_x, 1.0, pill_w, h - 2.0), 12.0, 12.0)

        start_x = (w - content_w) * 0.5
        cy = h * 0.5
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(self._dot_color))
        p.drawEllipse(QPointF(start_x + 5.0, cy), 4.5, 4.5)

        p.setPen(QColor(pal.text))
        p.drawText(QRectF(start_x + 18.0, 0.0, tw + 4.0, h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided)
        draw_vector_glyph(p, "chevron_down", start_x + 18.0 + tw + 13.0, cy, 11.0, QColor(pal.muted), stroke=1.7)


class ToastOverlay(QFrame):
    """Compact ~2.3s top notification pill with smooth interrupt-safe slide+fade."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self._palette = get_palette("dark")
        self._last_msg = ""
        self._toast_gen = 0
        self._anim_t = 0.0
        self._closing = False
        self._opacity_eff: QGraphicsOpacityEffect | None = None
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self.hide_animated)

        self._anim = QVariantAnimation(self)
        self._anim.valueChanged.connect(self._on_anim_t)
        self._anim.finished.connect(self._on_anim_done)
        self.hide()

        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 8, 10, 8)
        lay.setSpacing(8)

        self._icon = QLabel()
        self._icon.setFixedSize(16, 16)
        self._lbl = QLabel("")
        self._lbl.setWordWrap(False)
        self._lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._btn_close = QPushButton("×")
        self._btn_close.setFixedSize(22, 22)
        self._btn_close.setFlat(True)
        self._btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_close.clicked.connect(self.hide_animated)
        attach_smooth_motion(self._btn_close, radius=6.0, dark=True)

        lay.addWidget(self._icon)
        lay.addWidget(self._lbl, 1)
        lay.addWidget(self._btn_close)

    def set_palette(self, pal: ThemePalette) -> None:
        self._palette = pal
        self.setStyleSheet(
            f"ToastOverlay {{ background-color: {pal.surface_alt}; border: 1px solid {pal.border}; border-radius: 12px; }}"
        )
        self._lbl.setStyleSheet(f"color: {pal.text}; font-size: 12px; font-weight: 600; background: transparent;")
        self._btn_close.setStyleSheet(f"color: {pal.muted}; font-size: 15px; border: none; background: transparent;")
        attach_smooth_motion(self._btn_close, radius=6.0, dark=pal.dark)
        self._render_bell_pixmap()

    def _render_bell_pixmap(self) -> None:
        from PyQt6.QtGui import QPixmap
        pm = QPixmap(16, 16)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        draw_vector_glyph(p, "bell", 8.0, 8.0, 14.0, QColor(self._palette.accent), stroke=1.6)
        p.end()
        self._icon.setPixmap(pm)

    def _ensure_opacity_effect(self) -> QGraphicsOpacityEffect:
        eff = self.graphicsEffect()
        if isinstance(eff, QGraphicsOpacityEffect):
            return eff
        eff = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(eff)
        self._opacity_eff = eff
        return eff

    def _clear_opacity_effect(self) -> None:
        if self.graphicsEffect() is not None:
            self.setGraphicsEffect(None)
        self._opacity_eff = None

    def _apply_t_geometry(self, t: float) -> None:
        pw = self.parentWidget().width() if self.parentWidget() else 394
        max_w = max(200, pw - 24)
        y = int(round(-32.0 + 42.0 * t))
        self.setGeometry(12, y, max_w, 38)

    def _on_anim_t(self, v: object) -> None:
        self._anim_t = float(v)
        self._apply_t_geometry(self._anim_t)
        if self._anim_t < 0.995:
            self._ensure_opacity_effect().setOpacity(max(0.0, min(1.0, self._anim_t)))

    def _on_anim_done(self) -> None:
        if self._closing:
            self._closing = False
            self._clear_opacity_effect()
            self.hide()
        else:
            self._anim_t = 1.0
            self._apply_t_geometry(1.0)
            self._clear_opacity_effect()

    def sync_geometry(self) -> None:
        if self.isVisible():
            self._apply_t_geometry(self._anim_t if self._anim.state() == QVariantAnimation.State.Running else 1.0)

    def hide_animated(self) -> None:
        self._hide_timer.stop()
        if not self.isVisible() or self._closing:
            return
        self._toast_gen += 1
        if is_reduced_motion_enabled():
            self._anim.stop()
            self._closing = False
            self._anim_t = 0.0
            self._clear_opacity_effect()
            self.hide()
            return
        self._closing = True
        self._anim.stop()
        self._anim.setDuration(175)
        self._anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self._anim.setStartValue(self._anim_t if self._anim_t > 0.0 else 1.0)
        self._anim.setEndValue(0.0)
        self._anim.start()

    def show_toast(self, message: str, duration_ms: int = 2300) -> None:
        clean = message.strip()
        if not clean:
            return
        if self.isVisible() and not self._closing and self._last_msg == clean:
            self._hide_timer.start(duration_ms)
            return
        self._toast_gen += 1
        self._closing = False
        self._last_msg = clean
        fm = self._lbl.fontMetrics()
        pw = self.parentWidget().width() if self.parentWidget() else 394
        max_w = max(200, pw - 24)
        self._lbl.setText(fm.elidedText(clean, Qt.TextElideMode.ElideRight, max_w - 68))
        self.raise_()
        if is_reduced_motion_enabled():
            self._anim.stop()
            self._anim_t = 1.0
            self._clear_opacity_effect()
            self._apply_t_geometry(1.0)
            self.show()
        else:
            start_t = self._anim_t if self.isVisible() else 0.0
            self._anim.stop()
            self._anim_t = start_t
            self._apply_t_geometry(start_t)
            self._ensure_opacity_effect().setOpacity(max(0.0, min(1.0, start_t)))
            self.show()
            self._anim.setDuration(230)
            self._anim.setEasingCurve(QEasingCurve.Type.OutQuart)
            self._anim.setStartValue(start_t)
            self._anim.setEndValue(1.0)
            self._anim.start()
        self._hide_timer.start(duration_ms)


class TrafficChartWidget(QWidget):
    """Interactive 30-second dual-series speed + cumulative traffic chart matching windows-stats.png."""

    hover_changed = pyqtSignal(object)  # TrafficSample or None

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._palette = get_palette("dark")
        self._samples: list[TrafficSample] = []
        self._hover_idx: int | None = None
        self.setMinimumHeight(140)
        self.setMouseTracking(True)

    def set_palette(self, pal: ThemePalette) -> None:
        self._palette = pal
        self.update()

    def set_samples(self, samples: list[TrafficSample]) -> None:
        self._samples = list(samples)
        if self._hover_idx is not None and self._hover_idx >= len(self._samples):
            self._hover_idx = None
        self.update()

    def _update_hover(self, x: float) -> None:
        if not self._samples:
            self._hover_idx = None
            self.hover_changed.emit(None)
            return
        left, right = 34.0, float(self.width()) - 38.0
        if right <= left:
            return
        frac = max(0.0, min(1.0, (x - left) / (right - left)))
        idx = int(round(frac * (len(self._samples) - 1)))
        idx = max(0, min(len(self._samples) - 1, idx))
        if self._hover_idx != idx:
            self._hover_idx = idx
            self.hover_changed.emit(self._samples[idx])
            self.update()

    def mouseMoveEvent(self, event: object) -> None:
        self._update_hover(event.position().x())  # type: ignore[attr-defined]

    def mousePressEvent(self, event: object) -> None:
        self._update_hover(event.position().x())  # type: ignore[attr-defined]

    def leaveEvent(self, _event: object) -> None:
        self._hover_idx = None
        self.hover_changed.emit(None)
        self.update()

    def paintEvent(self, _event: object) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = self._palette
        w, h = float(self.width()), float(self.height())
        left, top, right, bottom = 34.0, 14.0, w - 38.0, h - 22.0
        pw = max(10.0, right - left)
        ph = max(10.0, bottom - top)

        # Horizontal guide lines
        grid_col = QColor(pal.divider)
        p.setPen(QPen(grid_col, 1.0))
        p.drawLine(QPointF(left, top), QPointF(right, top))
        p.drawLine(QPointF(left, top + ph * 0.5), QPointF(right, top + ph * 0.5))
        p.drawLine(QPointF(left, bottom), QPointF(right, bottom))

        valid_speeds = [s.total_mbps for s in self._samples if s.total_mbps is not None]
        valid_vols = [(s.window_bytes or 0) / 1_048_576.0 for s in self._samples if s.window_bytes is not None]
        max_spd = max(valid_speeds, default=0.0)
        max_spd_scale = max(1.0, math.ceil(max_spd * 1.25))
        max_vol = max(valid_vols, default=0.0)
        max_vol_scale = max(1.0, math.ceil(max_vol * 1.25))

        f_axis = QFont("Cascadia Code", 8)
        p.setFont(f_axis)
        p.setPen(QColor(pal.accent))
        p.drawText(QRectF(0.0, top - 6.0, left - 4.0, 14.0), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{int(max_spd_scale)}")
        p.drawText(QRectF(0.0, bottom - 7.0, left - 4.0, 14.0), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, "0")

        p.setPen(QColor(pal.info))
        p.drawText(QRectF(right + 4.0, top - 6.0, 34.0, 14.0), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, f"{int(max_vol_scale)}")
        p.drawText(QRectF(right + 4.0, bottom - 7.0, 34.0, 14.0), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, "0")

        p.setPen(QColor(pal.muted))
        p.drawText(QRectF(left, bottom + 4.0, 60.0, 16.0), Qt.AlignmentFlag.AlignLeft, "-30 с")
        p.drawText(QRectF(right - 64.0, bottom + 4.0, 64.0, 16.0), Qt.AlignmentFlag.AlignRight, "Сейчас")

        if not valid_speeds:
            p.setPen(QColor(pal.muted))
            p.drawText(QRectF(left, top, pw, ph), Qt.AlignmentFlag.AlignCenter, "Нет данных за 30 с")
            return

        n = len(self._samples)
        spd_path = QPainterPath()
        vol_path = QPainterPath()
        spd_started = False
        vol_started = False
        pts_spd: list[QPointF | None] = []
        pts_vol: list[QPointF | None] = []

        for i, s in enumerate(self._samples):
            x = left + pw * (i / max(1, n - 1))
            if s.total_mbps is not None:
                ys = bottom - ph * min(1.0, s.total_mbps / max_spd_scale)
                pt_s = QPointF(x, ys)
                pts_spd.append(pt_s)
                if not spd_started:
                    spd_path.moveTo(pt_s)
                    spd_started = True
                else:
                    spd_path.lineTo(pt_s)
            else:
                pts_spd.append(None)

            if s.window_bytes is not None:
                yv = bottom - ph * min(1.0, ((s.window_bytes / 1_048_576.0) / max_vol_scale))
                pt_v = QPointF(x, yv)
                pts_vol.append(pt_v)
                if not vol_started:
                    vol_path.moveTo(pt_v)
                    vol_started = True
                else:
                    vol_path.lineTo(pt_v)
            else:
                pts_vol.append(None)

        # Subtle shaded fill under speed curve
        valid_spd_pts = [pt for pt in pts_spd if pt is not None]
        if len(valid_spd_pts) >= 2:
            fill_path = QPainterPath(spd_path)
            fill_path.lineTo(QPointF(valid_spd_pts[-1].x(), bottom))
            fill_path.lineTo(QPointF(valid_spd_pts[0].x(), bottom))
            fill_path.closeSubpath()
            f_col = QColor(pal.accent)
            f_col.setAlpha(32 if pal.dark else 26)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(f_col))
            p.drawPath(fill_path)

        # Cumulative volume dashed line
        p.setBrush(Qt.BrushStyle.NoBrush)
        vpen = QPen(QColor(pal.info), 1.8, Qt.PenStyle.DashLine, Qt.PenCapStyle.RoundCap)
        p.setPen(vpen)
        p.drawPath(vol_path)

        # Speed solid line
        spen = QPen(QColor(pal.accent), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        p.setPen(spen)
        p.drawPath(spd_path)

        # Cursor line + marker dots at hovered (or latest) sample
        idx = self._hover_idx if self._hover_idx is not None else (n - 1)
        if 0 <= idx < n:
            cx = left + pw * (idx / max(1, n - 1))
            cpen = QPen(QColor(pal.muted), 1.0)
            p.setPen(cpen)
            p.drawLine(QPointF(cx, top), QPointF(cx, bottom))
            if pts_vol[idx] is not None:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(QColor(pal.info)))
                p.drawEllipse(pts_vol[idx], 3.8, 3.8)  # type: ignore[arg-type]
            if pts_spd[idx] is not None:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(QColor(pal.accent)))
                p.drawEllipse(pts_spd[idx], 4.2, 4.2)  # type: ignore[arg-type]
