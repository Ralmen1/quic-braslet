"""QuicBraslet - Swiss Clean PyQt6 desktop GUI (Light & Dark themes, Local/Online modes)."""

from __future__ import annotations

import copy
import ctypes
import math
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from PyQt6.QtCore import (
    QEasingCurve,
    QObject,
    QPointF,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QVariantAnimation,
    pyqtSignal,
)
from PyQt6.QtGui import (
    QAction,
    QBrush,
    QCloseEvent,
    QColor,
    QFont,
    QIcon,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
    QTextCursor,
)
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from . import APP_TITLE, APP_VERSION
from .app_icon import make_qicon
from .config import (
    PUBLIC_EU_ENDPOINT,
    PUBLIC_EU_SPKI_PINS,
    PUBLIC_QUIC_TOKEN,
    AppConfig,
    load_config,
    parse_endpoint,
    save_config,
)
from .engine import BrasletEngine
from .relay_client import test_helper_connection
from .updater import (
    UpdateCheckResult,
    UpdateInfo,
    check_for_update_detailed,
    download_update_zip,
    stage_and_launch_windows_updater,
)

MUTEX_NAME = "Global\\QuicBrasletOpenSourceSingleInstance"

LIGHT_STYLESHEET = """
QMainWindow, QDialog, QWidget#Root {
    background-color: #F7F8FA;
    color: #111318;
    font-family: "Segoe UI", sans-serif;
}
QFrame#Card, QFrame#SegCard, QFrame#MiniBar {
    background-color: #FFFFFF;
    border: 1px solid #E5E7EB;
    border-radius: 14px;
}
QFrame#MiniBar {
    border-radius: 12px;
}
QFrame#UpdateBanner {
    background-color: #ECFDF5;
    border: 1px solid #A7F3D0;
    border-radius: 12px;
}
QLabel#AppTitle {
    font-size: 18px;
    font-weight: 800;
    color: #111318;
}
QLabel#TimerLabel {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 16px;
    font-weight: 700;
    color: #6B7280;
}
QLabel#TimerLabel[state="active"] {
    color: #059669;
}
QLabel#TimerLabel[state="connecting"] {
    color: #D97706;
}
QLabel#MiniStat {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    color: #6B7280;
}
QLabel#SectionTitle {
    font-size: 11px;
    font-weight: 700;
    color: #6B7280;
}
QLabel#HintText {
    font-size: 12px;
    color: #6B7280;
}
QLabel#UpdateBannerText {
    font-size: 12px;
    font-weight: 700;
    color: #065F46;
}
QPushButton#SegBtn {
    background-color: transparent;
    color: #6B7280;
    border: none;
    border-radius: 10px;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#VerBtn {
    background-color: transparent;
    border: none;
    color: #6B7280;
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    padding: 0 2px;
}
QPushButton#VerBtn:hover {
    color: #111318;
}
QPushButton#PrimaryBtn {
    background-color: #111318;
    color: #FFFFFF;
    border: none;
    border-radius: 9px;
    padding: 8px 16px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#PrimaryBtn:hover {
    background-color: #1F2430;
}
QPushButton#PrimaryBtn:pressed {
    background-color: #090B0E;
    padding-top: 9px;
    padding-bottom: 7px;
}
QPushButton#GhostBtn {
    background-color: #FFFFFF;
    color: #374151;
    border: 1px solid #E5E7EB;
    border-radius: 9px;
    padding: 7px 12px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#GhostBtn:hover {
    background-color: #F3F4F6;
    color: #111318;
}
QPushButton#GhostBtn:pressed {
    background-color: #E5E7EB;
    padding-top: 8px;
    padding-bottom: 6px;
}
QLineEdit {
    background-color: #F9FAFB;
    color: #111318;
    border: 1px solid #D1D5DB;
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
}
QLineEdit:focus {
    border-color: #111318;
    background-color: #FFFFFF;
}
QCheckBox {
    color: #1F2937;
    font-size: 12px;
    spacing: 8px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 5px;
    border: 1px solid #D1D5DB;
    background-color: #FFFFFF;
}
QCheckBox::indicator:hover {
    border-color: #9CA3AF;
}
QCheckBox::indicator:checked {
    background-color: #10B981;
    border-color: #10B981;
}
QProgressBar {
    background-color: #E5E7EB;
    border: none;
    border-radius: 6px;
    height: 12px;
    text-align: center;
    color: #111318;
    font-size: 11px;
}
QProgressBar::chunk {
    background-color: #10B981;
    border-radius: 6px;
}
QPlainTextEdit#LogBox {
    background-color: #FFFFFF;
    color: #1F2937;
    border: 1px solid #E5E7EB;
    border-radius: 12px;
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 11px;
    padding: 8px;
}
"""

DARK_STYLESHEET = """
QMainWindow, QDialog, QWidget#Root {
    background-color: #0E1015;
    color: #F4F6FA;
    font-family: "Segoe UI", sans-serif;
}
QFrame#Card, QFrame#SegCard, QFrame#MiniBar {
    background-color: #161922;
    border: 1px solid #242936;
    border-radius: 14px;
}
QFrame#MiniBar {
    border-radius: 12px;
}
QFrame#UpdateBanner {
    background-color: #0B2620;
    border: 1px solid #10B981;
    border-radius: 12px;
}
QLabel#AppTitle {
    font-size: 18px;
    font-weight: 800;
    color: #F4F6FA;
}
QLabel#TimerLabel {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 16px;
    font-weight: 700;
    color: #6B7280;
}
QLabel#TimerLabel[state="active"] {
    color: #34D399;
}
QLabel#TimerLabel[state="connecting"] {
    color: #FBBF24;
}
QLabel#MiniStat {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    color: #8B93A6;
}
QLabel#SectionTitle {
    font-size: 11px;
    font-weight: 700;
    color: #8B93A6;
}
QLabel#HintText {
    font-size: 12px;
    color: #8B93A6;
}
QLabel#UpdateBannerText {
    font-size: 12px;
    font-weight: 700;
    color: #6EE7B7;
}
QPushButton#SegBtn {
    background-color: transparent;
    color: #8B93A6;
    border: none;
    border-radius: 10px;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#VerBtn {
    background-color: transparent;
    border: none;
    color: #8B93A6;
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    padding: 0 2px;
}
QPushButton#VerBtn:hover {
    color: #F4F6FA;
}
QPushButton#PrimaryBtn {
    background-color: #F4F6FA;
    color: #111318;
    border: none;
    border-radius: 9px;
    padding: 8px 16px;
    font-size: 12px;
    font-weight: 700;
}
QPushButton#PrimaryBtn:hover {
    background-color: #FFFFFF;
}
QPushButton#PrimaryBtn:pressed {
    background-color: #D1D5DB;
    padding-top: 9px;
    padding-bottom: 7px;
}
QPushButton#GhostBtn {
    background-color: #161922;
    color: #D1D5DB;
    border: 1px solid #2A3040;
    border-radius: 9px;
    padding: 7px 12px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#GhostBtn:hover {
    background-color: #1E222E;
    color: #FFFFFF;
}
QPushButton#GhostBtn:pressed {
    background-color: #252B3B;
    padding-top: 8px;
    padding-bottom: 6px;
}
QLineEdit {
    background-color: #0E1015;
    color: #F4F6FA;
    border: 1px solid #2A3040;
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
}
QLineEdit:focus {
    border-color: #10B981;
}
QCheckBox {
    color: #D1D5DB;
    font-size: 12px;
    spacing: 8px;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 5px;
    border: 1px solid #2F3648;
    background-color: #0E1015;
}
QCheckBox::indicator:hover {
    border-color: #4B5563;
}
QCheckBox::indicator:checked {
    background-color: #10B981;
    border-color: #10B981;
}
QProgressBar {
    background-color: #242936;
    border: none;
    border-radius: 6px;
    height: 12px;
    text-align: center;
    color: #F4F6FA;
    font-size: 11px;
}
QProgressBar::chunk {
    background-color: #10B981;
    border-radius: 6px;
}
QPlainTextEdit#LogBox {
    background-color: #0B0D12;
    color: #CBD5E1;
    border: 1px solid #242936;
    border-radius: 12px;
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 11px;
    padding: 8px;
}
"""


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def format_kb(kb: float) -> str:
    if kb >= 1024.0:
        return f"{kb / 1024.0:.2f} МБ"
    return f"{kb:.0f} КБ"


def format_uptime(sec: int) -> str:
    h, rem = divmod(max(0, sec), 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    t = max(0.0, min(1.0, float(t)))
    return QColor(
        int(round(c1.red() + (c2.red() - c1.red()) * t)),
        int(round(c1.green() + (c2.green() - c1.green()) * t)),
        int(round(c1.blue() + (c2.blue() - c1.blue()) * t)),
        int(round(c1.alpha() + (c2.alpha() - c1.alpha()) * t)),
    )


def _draw_vector_glyph(p: QPainter, kind: str, cx: float, cy: float, s: float, color: QColor) -> None:
    """Draw crisp vector UI glyph centered at (cx, cy) within size s."""
    pen = QPen(color, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    ox = cx - s * 0.5
    oy = cy - s * 0.5

    if kind == "moon":
        outer = QPainterPath()
        outer.addEllipse(QRectF(ox + s * 0.14, oy + s * 0.12, s * 0.72, s * 0.72))
        cut = QPainterPath()
        cut.addEllipse(QRectF(ox + s * 0.36, oy + s * 0.04, s * 0.62, s * 0.62))
        p.drawPath(outer.subtracted(cut))
    elif kind == "sun":
        p.drawEllipse(QPointF(cx, cy), s * 0.21, s * 0.21)
        for deg in range(0, 360, 45):
            rad = math.radians(deg)
            p.drawLine(
                QPointF(cx + math.cos(rad) * (s * 0.33), cy + math.sin(rad) * (s * 0.33)),
                QPointF(cx + math.cos(rad) * (s * 0.46), cy + math.sin(rad) * (s * 0.46)),
            )
    elif kind == "sliders":
        xs = (ox + s * 0.20, ox + s * 0.50, ox + s * 0.80)
        knobs = (oy + s * 0.62, oy + s * 0.34, oy + s * 0.68)
        for x, ky in zip(xs, knobs):
            p.drawLine(QPointF(x, oy + s * 0.10), QPointF(x, ky - s * 0.12))
            p.drawLine(QPointF(x, ky + s * 0.12), QPointF(x, oy + s * 0.90))
            p.drawLine(QPointF(x - s * 0.12, ky), QPointF(x + s * 0.12, ky))
    elif kind == "terminal":
        p.drawLine(QPointF(ox + s * 0.12, oy + s * 0.26), QPointF(ox + s * 0.42, oy + s * 0.50))
        p.drawLine(QPointF(ox + s * 0.42, oy + s * 0.50), QPointF(ox + s * 0.12, oy + s * 0.74))
        p.drawLine(QPointF(ox + s * 0.50, oy + s * 0.74), QPointF(ox + s * 0.88, oy + s * 0.74))


class AnimatedIconButton(QPushButton):
    """Swiss vector icon button with smooth hover tint, press spring scale, and pop rotation."""

    def __init__(self, kind: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._kind = kind
        self._dark = False
        self._active = False
        self._scale = 1.0
        self._hover_t = 0.0
        self._rot = 0.0
        self.setFixedSize(34, 34)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlat(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        self._scale_anim = QVariantAnimation(self)
        self._scale_anim.valueChanged.connect(self._on_scale)
        self._hover_anim = QVariantAnimation(self)
        self._hover_anim.valueChanged.connect(self._on_hover)
        self._rot_anim = QVariantAnimation(self)
        self._rot_anim.valueChanged.connect(self._on_rot)

    def _on_scale(self, v: Any) -> None:
        self._scale = float(v)
        self.update()

    def _on_hover(self, v: Any) -> None:
        self._hover_t = float(v)
        self.update()

    def _on_rot(self, v: Any) -> None:
        self._rot = float(v)
        self.update()

    def set_icon_state(self, kind: str, dark: bool, active: bool = False) -> None:
        self._kind = kind
        self._dark = dark
        self._active = active
        self.update()

    def trigger_pop(self, angle: float = 35.0) -> None:
        self._rot_anim.stop()
        self._rot_anim.setStartValue(-angle)
        self._rot_anim.setEndValue(0.0)
        self._rot_anim.setDuration(260)
        self._rot_anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutBack))
        self._rot_anim.start()

    def _animate_scale(self, target: float, ms: int, curve: QEasingCurve.Type) -> None:
        self._scale_anim.stop()
        self._scale_anim.setStartValue(self._scale)
        self._scale_anim.setEndValue(target)
        self._scale_anim.setDuration(ms)
        self._scale_anim.setEasingCurve(QEasingCurve(curve))
        self._scale_anim.start()

    def enterEvent(self, event: Any) -> None:
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_t)
        self._hover_anim.setEndValue(1.0)
        self._hover_anim.setDuration(140)
        self._hover_anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._hover_anim.start()
        super().enterEvent(event)

    def leaveEvent(self, event: Any) -> None:
        self._hover_anim.stop()
        self._hover_anim.setStartValue(self._hover_t)
        self._hover_anim.setEndValue(0.0)
        self._hover_anim.setDuration(150)
        self._hover_anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._hover_anim.start()
        super().leaveEvent(event)

    def mousePressEvent(self, event: Any) -> None:
        self._animate_scale(0.88, 80, QEasingCurve.Type.OutCubic)
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        self._animate_scale(1.0, 200, QEasingCurve.Type.OutBack)
        super().mouseReleaseEvent(event)

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        cx, cy = w * 0.5, h * 0.5

        p.translate(cx, cy)
        p.scale(self._scale, self._scale)
        p.translate(-cx, -cy)

        if self._active:
            bg = QColor("#F4F6FA") if self._dark else QColor("#111318")
            border = bg
            fg = QColor("#111318") if self._dark else QColor("#FFFFFF")
        else:
            bg0 = QColor("#161922") if self._dark else QColor("#FFFFFF")
            bg1 = QColor("#1F2432") if self._dark else QColor("#F3F4F6")
            bd0 = QColor("#242936") if self._dark else QColor("#E5E7EB")
            bd1 = QColor("#363E52") if self._dark else QColor("#D1D5DB")
            bg = _lerp_color(bg0, bg1, self._hover_t)
            border = _lerp_color(bd0, bd1, self._hover_t)
            fg = QColor("#D1D5DB") if self._dark else QColor("#374151")

        p.setBrush(QBrush(bg))
        p.setPen(QPen(border, 1.0))
        p.drawRoundedRect(QRectF(1.0, 1.0, w - 2.0, h - 2.0), 10.0, 10.0)

        p.save()
        p.translate(cx, cy)
        if abs(self._rot) > 0.1:
            p.rotate(self._rot)
        _draw_vector_glyph(p, self._kind, 0.0, 0.0, 16.0, fg)
        p.restore()
        p.end()


class SwissPowerButton(QPushButton):
    """Swiss Clean concentric power button with spring press, color crossfade, and living glow."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._state = "off"
        self._dark = False
        self._hover = False
        self._pressed = False

        self._scale = 1.0
        self._pulse = 1.0
        self._spin = 0.0

        self._c_ring = QColor("#D1D5DB")
        self._c_glyph = QColor("#9CA3AF")
        self._c_inner = QColor("#111318")
        self._c_glow = QColor(16, 185, 129, 0)

        self._from_colors = (self._c_ring, self._c_glyph, self._c_inner, self._c_glow)
        self._to_colors = self._from_colors

        self.setFixedSize(202, 202)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlat(True)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

        self._scale_anim = QVariantAnimation(self)
        self._scale_anim.valueChanged.connect(self._on_scale)

        self._color_anim = QVariantAnimation(self)
        self._color_anim.setDuration(240)
        self._color_anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._color_anim.valueChanged.connect(self._on_color_t)

        self._pulse_anim = QVariantAnimation(self)
        self._pulse_anim.setDuration(2200)
        self._pulse_anim.setStartValue(0.0)
        self._pulse_anim.setEndValue(2.0 * math.pi)
        self._pulse_anim.setLoopCount(-1)
        self._pulse_anim.valueChanged.connect(self._on_pulse)

        self._spin_anim = QVariantAnimation(self)
        self._spin_anim.setDuration(1100)
        self._spin_anim.setStartValue(0.0)
        self._spin_anim.setEndValue(360.0)
        self._spin_anim.setLoopCount(-1)
        self._spin_anim.valueChanged.connect(self._on_spin)

    def _on_scale(self, v: Any) -> None:
        self._scale = float(v)
        self.update()

    def _on_color_t(self, v: Any) -> None:
        t = float(v)
        self._c_ring = _lerp_color(self._from_colors[0], self._to_colors[0], t)
        self._c_glyph = _lerp_color(self._from_colors[1], self._to_colors[1], t)
        self._c_inner = _lerp_color(self._from_colors[2], self._to_colors[2], t)
        self._c_glow = _lerp_color(self._from_colors[3], self._to_colors[3], t)
        self.update()

    def _on_pulse(self, v: Any) -> None:
        self._pulse = 0.80 + 0.20 * (0.5 + 0.5 * math.sin(float(v)))
        self.update()

    def _on_spin(self, v: Any) -> None:
        self._spin = float(v)
        self.update()

    def _target_palette(self) -> tuple[QColor, QColor, QColor, QColor]:
        active = self._state in ("local", "online")
        connecting = self._state == "connecting"
        if active:
            ring = QColor("#10B981")
            glyph = QColor("#10B981")
            glow = QColor(16, 185, 129, 58 if self._dark else 46)
        elif connecting:
            ring = QColor("#F59E0B")
            glyph = QColor("#F59E0B")
            glow = QColor(245, 158, 11, 46)
        else:
            if self._dark:
                ring = QColor("#363D4E" if self._hover else "#2A3040")
            else:
                ring = QColor("#9CA3AF" if self._hover else "#D1D5DB")
            glyph = QColor("#E5E7EB" if self._hover else "#9CA3AF")
            glow = QColor(16, 185, 129, 0)

        if self._dark:
            inner = QColor("#232836" if self._hover else "#1D212C") if active else QColor("#1B1F29" if self._hover else "#12151C")
        else:
            inner = QColor("#1E222B" if self._hover else "#111318")
        return ring, glyph, inner, glow

    def _animate_scale(self, target: float, ms: int, curve: QEasingCurve.Type) -> None:
        self._scale_anim.stop()
        self._scale_anim.setStartValue(self._scale)
        self._scale_anim.setEndValue(target)
        self._scale_anim.setDuration(ms)
        self._scale_anim.setEasingCurve(QEasingCurve(curve))
        self._scale_anim.start()

    def _sync_loops(self) -> None:
        if not self.isVisible():
            self._pulse_anim.stop()
            self._spin_anim.stop()
            return
        if self._state in ("local", "online"):
            self._spin_anim.stop()
            if self._pulse_anim.state() != QVariantAnimation.State.Running:
                self._pulse_anim.start()
        elif self._state == "connecting":
            self._pulse_anim.stop()
            self._pulse = 1.0
            if self._spin_anim.state() != QVariantAnimation.State.Running:
                self._spin_anim.start()
        else:
            self._pulse_anim.stop()
            self._spin_anim.stop()
            self._pulse = 1.0

    def stop_animations(self) -> None:
        self._pulse_anim.stop()
        self._spin_anim.stop()
        self._color_anim.stop()
        self._scale_anim.stop()

    def set_visual_state(self, state: str, dark: bool, animate: bool = True) -> None:
        self._state = state
        self._dark = dark
        target = self._target_palette()
        if animate and self.isVisible():
            self._from_colors = (self._c_ring, self._c_glyph, self._c_inner, self._c_glow)
            self._to_colors = target
            self._color_anim.stop()
            self._color_anim.setStartValue(0.0)
            self._color_anim.setEndValue(1.0)
            self._color_anim.start()
        else:
            self._color_anim.stop()
            self._c_ring, self._c_glyph, self._c_inner, self._c_glow = target
            self._from_colors = target
            self._to_colors = target
            self.update()
        self._sync_loops()

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        self._sync_loops()

    def hideEvent(self, event: Any) -> None:
        self._pulse_anim.stop()
        self._spin_anim.stop()
        super().hideEvent(event)

    def enterEvent(self, event: Any) -> None:
        self._hover = True
        if not self._pressed:
            self._animate_scale(1.022, 150, QEasingCurve.Type.OutCubic)
        self.set_visual_state(self._state, self._dark, animate=True)
        super().enterEvent(event)

    def leaveEvent(self, event: Any) -> None:
        self._hover = False
        if not self._pressed:
            self._animate_scale(1.0, 160, QEasingCurve.Type.OutCubic)
        self.set_visual_state(self._state, self._dark, animate=True)
        super().leaveEvent(event)

    def mousePressEvent(self, event: Any) -> None:
        self._pressed = True
        self._animate_scale(0.935, 85, QEasingCurve.Type.OutCubic)
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event: Any) -> None:
        self._pressed = False
        self._animate_scale(1.02 if self._hover else 1.0, 220, QEasingCurve.Type.OutBack)
        super().mouseReleaseEvent(event)

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        cx, cy = w / 2.0, h / 2.0

        # Breathing radial glow (modulated by _pulse)
        if self._c_glow.alpha() > 1:
            glow_r = w * (0.47 + 0.03 * self._pulse)
            g_col = QColor(
                self._c_glow.red(),
                self._c_glow.green(),
                self._c_glow.blue(),
                int(self._c_glow.alpha() * self._pulse),
            )
            glow = QRadialGradient(QPointF(cx, cy), glow_r)
            glow.setColorAt(0.55, g_col)
            glow.setColorAt(1.0, QColor(g_col.red(), g_col.green(), g_col.blue(), 0))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(glow))
            p.drawEllipse(QPointF(cx, cy), glow_r, glow_r)

        p.translate(cx, cy)
        p.scale(self._scale, self._scale)
        p.translate(-cx, -cy)

        # Outer ring
        ring_r = 84.0
        ring_fill = QColor("#171A22") if self._dark else QColor("#FFFFFF")
        p.setBrush(QBrush(ring_fill))
        p.setPen(QPen(self._c_ring, 2.8))
        p.drawEllipse(QPointF(cx, cy), ring_r, ring_r)

        # Connecting spinner sweep arc on outer ring
        if self._state == "connecting":
            spin_pen = QPen(QColor("#FBBF24"), 3.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            p.setPen(spin_pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            spin_rect = QRectF(cx - ring_r, cy - ring_r, ring_r * 2.0, ring_r * 2.0)
            p.drawArc(spin_rect, int(-self._spin * 16), 95 * 16)

        # Inner circle
        inner_r = 71.0
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(self._c_inner))
        p.drawEllipse(QPointF(cx, cy), inner_r, inner_r)

        # Vector power icon
        g_pen = QPen(self._c_glyph, 3.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        p.setPen(g_pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        arc_r = 21.0
        arc_rect = QRectF(cx - arc_r, cy - arc_r + 1.5, arc_r * 2.0, arc_r * 2.0)
        p.drawArc(arc_rect, (90 + 38) * 16, (360 - 76) * 16)
        p.drawLine(QPointF(cx, cy - arc_r - 4.5), QPointF(cx, cy - 1.5))
        p.end()


class SwissSegmentedControl(QFrame):
    """Two-option segmented switch with a smoothly sliding pill indicator."""

    mode_selected = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._dark = False
        self._mode = "local"
        self._pill_pos = 0.0  # 0.0 = local, 1.0 = online
        self.setObjectName("SegCard")

        lay = QHBoxLayout(self)
        lay.setContentsMargins(5, 5, 5, 5)
        lay.setSpacing(4)

        self.btn_local = QPushButton("Локальный")
        self.btn_local.setObjectName("SegBtn")
        self.btn_local.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_local.clicked.connect(lambda: self.mode_selected.emit("local"))

        self.btn_online = QPushButton("Онлайн")
        self.btn_online.setObjectName("SegBtn")
        self.btn_online.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_online.clicked.connect(lambda: self.mode_selected.emit("online"))

        lay.addWidget(self.btn_local, 1)
        lay.addWidget(self.btn_online, 1)

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(210)
        self._anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._anim.valueChanged.connect(self._on_pos)

    def _on_pos(self, v: Any) -> None:
        self._pill_pos = float(v)
        self._sync_text_colors()
        self.update()

    def set_dark(self, dark: bool) -> None:
        self._dark = dark
        self._sync_text_colors()
        self.update()

    def set_mode(self, mode: str, animate: bool = True) -> None:
        self._mode = mode
        target = 1.0 if mode == "online" else 0.0
        if animate and self.isVisible():
            self._anim.stop()
            self._anim.setStartValue(self._pill_pos)
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self._anim.stop()
            self._pill_pos = target
            self._sync_text_colors()
            self.update()

    def _sync_text_colors(self) -> None:
        active_c = QColor("#111318") if self._dark else QColor("#FFFFFF")
        muted_c = QColor("#8B93A6") if self._dark else QColor("#6B7280")
        c_local = _lerp_color(active_c, muted_c, self._pill_pos)
        c_online = _lerp_color(muted_c, active_c, self._pill_pos)
        self.btn_local.setStyleSheet(f"background: transparent; border: none; color: {c_local.name()};")
        self.btn_online.setStyleSheet(f"background: transparent; border: none; color: {c_online.name()};")

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w, h = float(self.width()), float(self.height())
        card_bg = QColor("#161922") if self._dark else QColor("#FFFFFF")
        card_bd = QColor("#242936") if self._dark else QColor("#E5E7EB")
        p.setBrush(QBrush(card_bg))
        p.setPen(QPen(card_bd, 1.0))
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1.0, h - 1.0), 14.0, 14.0)

        pad = 5.0
        gap = 4.0
        pill_w = (w - pad * 2.0 - gap) * 0.5
        pill_h = h - pad * 2.0
        if pill_w > 2.0 and pill_h > 2.0:
            x = pad + self._pill_pos * (pill_w + gap)
            pill_bg = QColor("#F4F6FA") if self._dark else QColor("#111318")
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(pill_bg))
            p.drawRoundedRect(QRectF(x, pad, pill_w, pill_h), 10.0, 10.0)
        p.end()


class SwissCheckBox(QCheckBox):
    """Swiss Clean checkbox with smooth emerald fill transition and crisp vector checkmark."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self._t = 0.0
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(150)
        self._anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._anim.valueChanged.connect(self._on_t)
        self.toggled.connect(self._on_toggled)

    def _on_t(self, v: Any) -> None:
        self._t = float(v)
        self.update()

    def _on_toggled(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if self.isVisible():
            self._anim.stop()
            self._anim.setStartValue(self._t)
            self._anim.setEndValue(target)
            self._anim.start()
        else:
            self._anim.stop()
            self._t = target
            self.update()

    def sizeHint(self) -> QSize:
        sh = super().sizeHint()
        return QSize(sh.width() + 6, max(sh.height(), 22))

    def paintEvent(self, event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        h = float(self.height())
        box = 16.0
        bx = 1.0
        by = (h - box) * 0.5
        rect = QRectF(bx, by, box, box)

        # Detect light/dark from text palette
        text_col = self.palette().windowText().color()
        is_dark = text_col.lightness() > 140
        off_bg = QColor("#0E1015") if is_dark else QColor("#FFFFFF")
        off_bd = QColor("#2F3648") if is_dark else QColor("#D1D5DB")
        on_col = QColor("#10B981")

        fill = _lerp_color(off_bg, on_col, self._t)
        border = _lerp_color(off_bd, on_col, self._t)
        p.setBrush(QBrush(fill))
        p.setPen(QPen(border, 1.2))
        p.drawRoundedRect(rect, 5.0, 5.0)

        if self._t > 0.05:
            ck = QColor(255, 255, 255, int(255 * self._t))
            pen = QPen(ck, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawLine(QPointF(bx + 4.0, by + 8.3), QPointF(bx + 6.9, by + 11.2))
            p.drawLine(QPointF(bx + 6.9, by + 11.2), QPointF(bx + 12.2, by + 5.2))

        p.setPen(QPen(text_col))
        p.setFont(self.font())
        text_rect = QRectF(bx + box + 8.0, 0.0, float(self.width()) - (bx + box + 8.0), h)
        p.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self.text())
        p.end()


class TestPingSignals(QObject):
    done = pyqtSignal(bool, str)


class ServerSettingsDialog(QDialog):
    def __init__(self, cfg: AppConfig, parent: QWidget | None = None, on_check_update: Any = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Настройки")
        self.setFixedWidth(450)
        self.cfg = cfg
        self._on_check_update = on_check_update
        self._ping_sig = TestPingSignals()
        self._ping_sig.done.connect(self._on_ping_done)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # Card 1: Helper server
        srv_card = QFrame()
        srv_card.setObjectName("Card")
        sc_lay = QVBoxLayout(srv_card)
        sc_lay.setContentsMargins(14, 12, 14, 12)
        sc_lay.setSpacing(8)

        lbl_s_hdr = QLabel("СЕРВЕР-ПОМОЩНИК (ОНЛАЙН)")
        lbl_s_hdr.setObjectName("SectionTitle")
        sc_lay.addWidget(lbl_s_hdr)

        form = QFormLayout()
        form.setSpacing(8)

        self.in_eu = QLineEdit(cfg.eu_endpoint)
        self.in_eu.setPlaceholderText("helper.example.com:8443")
        form.addRow("Адрес:", self.in_eu)

        self.in_msk = QLineEdit(cfg.msk_endpoint)
        self.in_msk.setPlaceholderText("опционально, host:8443")
        form.addRow("Доп. сервер:", self.in_msk)

        self.in_token = QLineEdit(cfg.token)
        self.in_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_token.setPlaceholderText("от 8 символов")
        form.addRow("Токен:", self.in_token)

        opts_row = QHBoxLayout()
        self.chk_show = SwissCheckBox("Показать токен")
        self.chk_show.toggled.connect(
            lambda checked: self.in_token.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )
        self.chk_tls = SwissCheckBox("TLS")
        self.chk_tls.setChecked(cfg.use_tls)
        opts_row.addWidget(self.chk_show)
        opts_row.addSpacing(12)
        opts_row.addWidget(self.chk_tls)
        opts_row.addStretch()
        form.addRow("", opts_row)
        sc_lay.addLayout(form)

        ping_row = QHBoxLayout()
        self.btn_ping = QPushButton("Проверить")
        self.btn_ping.setObjectName("GhostBtn")
        self.btn_ping.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ping.clicked.connect(self._run_ping)

        self.btn_public = QPushButton("Встроенный")
        self.btn_public.setObjectName("GhostBtn")
        self.btn_public.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_public.clicked.connect(self._fill_public_helper)

        self.lbl_ping = QLabel("")
        self.lbl_ping.setObjectName("HintText")
        self.lbl_ping.setWordWrap(True)
        ping_row.addWidget(self.btn_ping)
        ping_row.addWidget(self.btn_public)
        ping_row.addWidget(self.lbl_ping, 1)
        sc_lay.addLayout(ping_row)
        lay.addWidget(srv_card)

        # Card 2: Services
        svc_card = QFrame()
        svc_card.setObjectName("Card")
        vc_lay = QVBoxLayout(svc_card)
        vc_lay.setContentsMargins(14, 12, 14, 12)
        vc_lay.setSpacing(8)

        lbl_v_hdr = QLabel("СЕРВИСЫ")
        lbl_v_hdr.setObjectName("SectionTitle")
        vc_lay.addWidget(lbl_v_hdr)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(6)
        self.chk_chatgpt = SwissCheckBox("ChatGPT / OpenAI")
        self.chk_chatgpt.setChecked(cfg.enable_chatgpt)
        self.chk_claude = SwissCheckBox("Claude / Anthropic")
        self.chk_claude.setChecked(cfg.enable_claude)
        self.chk_instagram = SwissCheckBox("Instagram")
        self.chk_instagram.setChecked(cfg.enable_instagram)
        self.chk_telegram = SwissCheckBox("Telegram")
        self.chk_telegram.setChecked(cfg.enable_telegram)
        self.chk_discord = SwissCheckBox("Discord")
        self.chk_discord.setChecked(cfg.enable_discord_tcp)
        self.chk_books = SwissCheckBox("Flibusta / ntc.party")
        self.chk_books.setChecked(cfg.enable_books_forums)

        grid.addWidget(self.chk_chatgpt, 0, 0)
        grid.addWidget(self.chk_claude, 0, 1)
        grid.addWidget(self.chk_instagram, 1, 0)
        grid.addWidget(self.chk_telegram, 1, 1)
        grid.addWidget(self.chk_discord, 2, 0)
        grid.addWidget(self.chk_books, 2, 1)
        vc_lay.addLayout(grid)

        self.in_extra = QLineEdit(", ".join(cfg.extra_tcp_domains))
        self.in_extra.setPlaceholderText("Свои домены через запятую")
        vc_lay.addWidget(self.in_extra)
        lay.addWidget(svc_card)

        # Action buttons
        btns = QHBoxLayout()
        if on_check_update is not None:
            btn_upd = QPushButton("Обновления")
            btn_upd.setObjectName("GhostBtn")
            btn_upd.setCursor(Qt.CursorShape.PointingHandCursor)
            btn_upd.clicked.connect(lambda: (self.reject(), on_check_update()))
            btns.addWidget(btn_upd)
        btns.addStretch()
        btn_cancel = QPushButton("Отмена")
        btn_cancel.setObjectName("GhostBtn")
        btn_cancel.clicked.connect(self.reject)
        btn_save = QPushButton("Сохранить")
        btn_save.setObjectName("PrimaryBtn")
        btn_save.clicked.connect(self._save)
        btns.addWidget(btn_cancel)
        btns.addWidget(btn_save)
        lay.addLayout(btns)
        self._fade_anim: QPropertyAnimation | None = None

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        self.setWindowOpacity(0.0)
        anim = QPropertyAnimation(self, b"windowOpacity", self)
        anim.setDuration(170)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))
        self._fade_anim = anim
        anim.start()

    def _fill_public_helper(self) -> None:
        self.in_eu.setText(PUBLIC_EU_ENDPOINT)
        self.in_msk.setText("")
        self.in_token.setText(PUBLIC_QUIC_TOKEN)
        self.chk_tls.setChecked(True)
        self.lbl_ping.setStyleSheet("color: #10B981;")
        self.lbl_ping.setText("Встроенный EU-сервер")

    def _run_ping(self) -> None:
        ep = parse_endpoint(self.in_eu.text())
        if not ep:
            self.lbl_ping.setStyleSheet("color: #EF4444;")
            self.lbl_ping.setText("Неверный адрес")
            return
        tok = self.in_token.text().strip()
        if len(tok) < 8 or any(c.isspace() for c in tok):
            self.lbl_ping.setStyleSheet("color: #EF4444;")
            self.lbl_ping.setText("Некорректный токен")
            return
        self.btn_ping.setEnabled(False)
        self.lbl_ping.setStyleSheet("color: #F59E0B;")
        self.lbl_ping.setText("Проверка...")
        is_pub = ep == parse_endpoint(PUBLIC_EU_ENDPOINT) and tok == PUBLIC_QUIC_TOKEN
        spki_pins = PUBLIC_EU_SPKI_PINS if is_pub else ()
        use_tls = True if is_pub else self.chk_tls.isChecked()

        def _worker() -> None:
            ok, msg = test_helper_connection(ep[0], ep[1], tok, use_tls=use_tls, timeout=5.0, spki_pins=spki_pins)
            self._ping_sig.done.emit(ok, msg)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_ping_done(self, ok: bool, msg: str) -> None:
        self.btn_ping.setEnabled(True)
        self.lbl_ping.setStyleSheet("color: #10B981;" if ok else "color: #EF4444;")
        self.lbl_ping.setText(msg)

    def _save(self) -> None:
        eu_raw = self.in_eu.text().strip()
        msk_raw = self.in_msk.text().strip()
        tok = self.in_token.text().strip()
        if eu_raw and not parse_endpoint(eu_raw):
            QMessageBox.warning(self, APP_TITLE, "Некорректный адрес сервера. Пример: 203.0.113.10:8443")
            return
        if msk_raw and not parse_endpoint(msk_raw):
            QMessageBox.warning(self, APP_TITLE, "Некорректный адрес доп. сервера.")
            return
        if eu_raw and (len(tok) < 8 or any(c.isspace() for c in tok)):
            QMessageBox.warning(self, APP_TITLE, "Токен доступа должен быть не короче 8 символов и без пробелов.")
            return
        self.cfg.eu_endpoint = eu_raw
        self.cfg.msk_endpoint = msk_raw
        self.cfg.token = tok
        self.cfg.use_tls = self.chk_tls.isChecked()
        self.cfg.enable_chatgpt = self.chk_chatgpt.isChecked()
        self.cfg.enable_claude = self.chk_claude.isChecked()
        self.cfg.enable_instagram = self.chk_instagram.isChecked()
        self.cfg.enable_telegram = self.chk_telegram.isChecked()
        self.cfg.enable_discord_tcp = self.chk_discord.isChecked()
        self.cfg.enable_books_forums = self.chk_books.isChecked()
        self.cfg.extra_tcp_domains = [
            d.strip().lower() for d in self.in_extra.text().split(",") if d.strip()
        ]
        save_config(self.cfg)
        self.accept()


class EngineSignals(QObject):
    log_line = pyqtSignal(str)
    ready = pyqtSignal(int, str)
    error = pyqtSignal(int, str)
    stop_done = pyqtSignal(int, object)
    update_checked = pyqtSignal(object, bool)
    update_progress = pyqtSignal(int, int)
    update_downloaded = pyqtSignal(str)
    update_failed = pyqtSignal(str)


class UpdateProgressDialog(QDialog):
    def __init__(self, version: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Обновление v{version}")
        self.setFixedWidth(360)
        self.setModal(True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)
        self.lbl = QLabel(f"Загрузка v{version}...")
        self.lbl.setObjectName("HintText")
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        lay.addWidget(self.lbl)
        lay.addWidget(self.bar)

    def set_progress(self, got: int, total: int) -> None:
        if total > 0:
            pct = max(0, min(100, int(got * 100 / total)))
            self.bar.setRange(0, 100)
            self.bar.setValue(pct)
            self.lbl.setText(f"{got / 1048576:.1f} / {total / 1048576:.1f} МБ ({pct}%)")
        else:
            self.bar.setRange(0, 0)
            self.lbl.setText(f"{got / 1048576:.1f} МБ...")


class QuicBrasletWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.setFixedWidth(396)
        self.setWindowIcon(make_qicon("off"))

        self.cfg: AppConfig = load_config()
        self.state: str = "off"
        self.engine: BrasletEngine | None = None
        self._engine_gen: int = 0
        self._tray_hint_shown = False
        self._quitting = False
        self._available_update: UpdateInfo | None = None
        self._has_update_banner = False
        self._notified_update_ver: str = ""
        self._update_dlg: UpdateProgressDialog | None = None
        self._log_open = False
        self._height_anim: QVariantAnimation | None = None

        self.signals = EngineSignals()
        self.signals.log_line.connect(self._append_log)
        self.signals.ready.connect(self._on_engine_ready)
        self.signals.error.connect(self._on_engine_error)
        self.signals.stop_done.connect(self._on_stop_done)
        self.signals.update_checked.connect(self._on_update_checked)
        self.signals.update_progress.connect(self._on_update_progress)
        self.signals.update_downloaded.connect(self._on_update_downloaded)
        self.signals.update_failed.connect(self._on_update_failed)

        self._build_ui()
        self._build_tray()
        self._apply_theme(animate=False)
        self._refresh_mode_ui(animate=False)
        self._refresh_state_ui(animate=False)

        self.stat_timer = QTimer(self)
        self.stat_timer.setInterval(750)
        self.stat_timer.timeout.connect(self._poll_stats)
        self.stat_timer.start()

        QTimer.singleShot(3000, lambda: self._check_updates_async(manual=False))
        self.update_timer = QTimer(self)
        self.update_timer.setInterval(30 * 60 * 1000)
        self.update_timer.timeout.connect(lambda: self._check_updates_async(manual=False))
        self.update_timer.start()

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        main = QVBoxLayout(root)
        main.setContentsMargins(20, 18, 20, 20)
        main.setSpacing(12)

        # Header: Brand + Theme / Log / Settings icon buttons
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        lbl_title = QLabel(APP_TITLE)
        lbl_title.setObjectName("AppTitle")
        hdr.addWidget(lbl_title)
        hdr.addStretch()

        self.btn_theme = AnimatedIconButton("moon")
        self.btn_theme.setToolTip("Сменить тему")
        self.btn_theme.clicked.connect(self._toggle_theme)

        self.btn_log_toggle = AnimatedIconButton("terminal")
        self.btn_log_toggle.setToolTip("Журнал")
        self.btn_log_toggle.clicked.connect(self._toggle_log)

        self.btn_settings = AnimatedIconButton("sliders")
        self.btn_settings.setToolTip("Настройки")
        self.btn_settings.clicked.connect(self._open_settings)

        hdr.addWidget(self.btn_theme)
        hdr.addWidget(self.btn_log_toggle)
        hdr.addWidget(self.btn_settings)
        main.addLayout(hdr)

        # Compact Update Banner (hidden until new release)
        self.update_banner = QFrame()
        self.update_banner.setObjectName("UpdateBanner")
        ub_lay = QHBoxLayout(self.update_banner)
        ub_lay.setContentsMargins(12, 8, 10, 8)
        ub_lay.setSpacing(8)
        self.lbl_update_banner = QLabel("")
        self.lbl_update_banner.setObjectName("UpdateBannerText")
        self.btn_install_update = QPushButton("Обновить")
        self.btn_install_update.setObjectName("PrimaryBtn")
        self.btn_install_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_install_update.clicked.connect(self._prompt_and_install_update)
        ub_lay.addWidget(self.lbl_update_banner, 1)
        ub_lay.addWidget(self.btn_install_update)
        self.update_banner.setVisible(False)
        main.addWidget(self.update_banner)

        # Center Hero: Large power button + Timer only
        main.addStretch(1)
        hero = QVBoxLayout()
        hero.setSpacing(14)
        hero.setAlignment(Qt.AlignmentFlag.AlignHCenter)

        self.btn_power = SwissPowerButton()
        self.btn_power.clicked.connect(self._toggle_connection)
        hero.addWidget(self.btn_power, 0, Qt.AlignmentFlag.AlignHCenter)

        self.lbl_timer = QLabel("00:00:00")
        self.lbl_timer.setObjectName("TimerLabel")
        self.lbl_timer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hero.addWidget(self.lbl_timer, 0, Qt.AlignmentFlag.AlignHCenter)

        main.addLayout(hero)
        main.addStretch(1)

        # Bottom Card 1: Clean Local | Online sliding pill segmented switch
        self.seg_control = SwissSegmentedControl()
        self.seg_control.mode_selected.connect(self._select_mode)
        self.btn_local = self.seg_control.btn_local
        self.btn_online = self.seg_control.btn_online
        main.addWidget(self.seg_control)

        # Bottom Card 2: Single-line compact stats + clickable version
        mini_bar = QFrame()
        mini_bar.setObjectName("MiniBar")
        mb_lay = QHBoxLayout(mini_bar)
        mb_lay.setContentsMargins(14, 10, 14, 10)
        mb_lay.setSpacing(8)

        self.lbl_stat_left = QLabel("")
        self.lbl_stat_left.setObjectName("MiniStat")
        self.lbl_stat_mid = QLabel("")
        self.lbl_stat_mid.setObjectName("MiniStat")
        self.btn_ver = QPushButton(f"v{APP_VERSION}")
        self.btn_ver.setObjectName("VerBtn")
        self.btn_ver.setToolTip("Проверить обновления")
        self.btn_ver.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ver.clicked.connect(lambda: self._check_updates_async(manual=True))

        mb_lay.addWidget(self.lbl_stat_left)
        mb_lay.addStretch(1)
        mb_lay.addWidget(self.lbl_stat_mid)
        mb_lay.addStretch(1)
        mb_lay.addWidget(self.btn_ver)
        main.addWidget(mini_bar)

        # Collapsible log drawer (hidden by default)
        self.log_wrap = QWidget()
        lw_lay = QVBoxLayout(self.log_wrap)
        lw_lay.setContentsMargins(0, 2, 0, 0)
        lw_lay.setSpacing(6)
        self.log_box = QPlainTextEdit()
        self.log_box.setObjectName("LogBox")
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumBlockCount(400)
        self.log_box.setFixedHeight(156)
        lw_lay.addWidget(self.log_box)

        log_btns = QHBoxLayout()
        log_btns.setSpacing(6)
        btn_copy = QPushButton("Копировать")
        btn_copy.setObjectName("GhostBtn")
        btn_copy.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_copy.clicked.connect(self._copy_log)
        btn_clear = QPushButton("Очистить")
        btn_clear.setObjectName("GhostBtn")
        btn_clear.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear.clicked.connect(self.log_box.clear)
        log_btns.addWidget(btn_copy)
        log_btns.addWidget(btn_clear)
        log_btns.addStretch()
        lw_lay.addLayout(log_btns)

        self.log_wrap.setVisible(False)
        main.addWidget(self.log_wrap)

        self._recalc_height()

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(make_qicon("off"), self)
        self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Отключён")

        menu = QMenu()
        act_show = QAction("Открыть", self)
        act_show.triggered.connect(self._restore_from_tray)
        menu.addAction(act_show)

        self.act_toggle = QAction("Включить", self)
        self.act_toggle.triggered.connect(self._toggle_connection)
        menu.addAction(self.act_toggle)

        menu.addSeparator()
        act_local = QAction("Режим: Локальный", self)
        act_local.triggered.connect(lambda: self._select_mode("local"))
        menu.addAction(act_local)

        act_online = QAction("Режим: Онлайн", self)
        act_online.triggered.connect(lambda: self._select_mode("online"))
        menu.addAction(act_online)

        menu.addSeparator()
        act_upd = QAction("Обновления", self)
        act_upd.triggered.connect(lambda: self._check_updates_async(manual=True))
        menu.addAction(act_upd)

        act_exit = QAction("Выход", self)
        act_exit.triggered.connect(self.quit_app)
        menu.addAction(act_exit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.messageClicked.connect(self._on_tray_message_clicked)
        self.tray.show()

    def _is_dark(self) -> bool:
        return self.cfg.theme == "dark"

    def _toggle_theme(self) -> None:
        self.cfg.theme = "light" if self._is_dark() else "dark"
        save_config(self.cfg)
        self.btn_theme.trigger_pop(45.0)
        self._apply_theme(animate=True)
        self._refresh_state_ui(animate=True)

    def _apply_theme(self, animate: bool = True) -> None:
        dark = self._is_dark()
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(DARK_STYLESHEET if dark else LIGHT_STYLESHEET)
        self.btn_theme.set_icon_state("sun" if dark else "moon", dark, active=False)
        self.btn_settings.set_icon_state("sliders", dark, active=False)
        self.btn_log_toggle.set_icon_state("terminal", dark, active=self._log_open)
        self.seg_control.set_dark(dark)
        self.btn_power.set_visual_state(self.state, dark, animate=animate)
        self._update_metrics_labels(self.engine.get_stats() if (self.engine and self.state in ("local", "online")) else None)

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            if self.isVisible():
                self._hide_to_tray()
            else:
                self._restore_from_tray()

    def _hide_to_tray(self) -> None:
        self.stat_timer.stop()
        self.hide()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self.tray.showMessage(
                APP_TITLE,
                "Свёрнуто в трей возле часов.",
                QSystemTrayIcon.MessageIcon.Information,
                2200,
            )

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self._recalc_height(animate=False)
        if not self.stat_timer.isActive():
            self.stat_timer.start()
        self._poll_stats()
        self.activateWindow()
        self.raise_()

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        self._recalc_height(animate=False)
        if not self.stat_timer.isActive():
            self.stat_timer.start()

    def _target_height(self) -> int:
        h = 492
        if self._has_update_banner:
            h += 54
        if self._log_open:
            h += 204
        screen = self.screen() or QApplication.primaryScreen()
        if screen is not None:
            avail_h = screen.availableGeometry().height()
            if avail_h > 300:
                h = min(h, avail_h - 48)
        return h

    def _recalc_height(self, animate: bool = False) -> None:
        target = self._target_height()
        if not animate or not self.isVisible():
            if self._height_anim is not None:
                self._height_anim.stop()
                self._height_anim.deleteLater()
                self._height_anim = None
            self.log_wrap.setVisible(self._log_open)
            self.log_wrap.setMaximumHeight(204 if self._log_open else 0)
            self.setFixedHeight(target)
            return

        start_h = self.height()
        if self._height_anim is not None:
            self._height_anim.stop()
            self._height_anim.deleteLater()
            self._height_anim = None
        if self._log_open:
            self.log_wrap.setMaximumHeight(0)
            self.log_wrap.setVisible(True)

        base_h = target - (204 if self._log_open else 0)
        anim = QVariantAnimation(self)
        anim.setDuration(220)
        anim.setStartValue(float(start_h))
        anim.setEndValue(float(target))
        anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.OutCubic))

        def _step(val: Any) -> None:
            cur = int(round(float(val)))
            self.setFixedHeight(cur)
            drawer_h = max(0, min(204, cur - base_h))
            self.log_wrap.setMaximumHeight(drawer_h)

        def _done() -> None:
            self.setFixedHeight(target)
            if not self._log_open:
                self.log_wrap.setVisible(False)
                self.log_wrap.setMaximumHeight(0)
            else:
                self.log_wrap.setMaximumHeight(204)
            if self._height_anim is anim:
                self._height_anim = None
            anim.deleteLater()

        anim.valueChanged.connect(_step)
        anim.finished.connect(_done)
        self._height_anim = anim
        anim.start()

    def _toggle_log(self) -> None:
        self._log_open = not self._log_open
        self.btn_log_toggle.trigger_pop(12.0)
        self._apply_theme(animate=False)
        self._recalc_height(animate=True)

    def _copy_log(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.log_box.toPlainText())

    def _on_tray_message_clicked(self) -> None:
        if self._available_update is not None:
            self._restore_from_tray()
            self._prompt_and_install_update()

    def _check_updates_async(self, manual: bool = False) -> None:
        if manual:
            self.btn_ver.setEnabled(False)
            self.btn_ver.setText("...")

        def _worker() -> None:
            res = check_for_update_detailed(APP_VERSION)
            self.signals.update_checked.emit(res, manual)

        threading.Thread(target=_worker, daemon=True, name="update-check").start()

    def _on_update_checked(self, res: UpdateCheckResult, manual: bool) -> None:
        self.btn_ver.setEnabled(True)
        self.btn_ver.setText(f"v{APP_VERSION}")
        if res.status == "error":
            if manual:
                QMessageBox.warning(
                    self,
                    APP_TITLE,
                    f"Не удалось проверить обновления ({res.error or 'ошибка сети'}).",
                )
            return
        if res.status != "available" or res.info is None:
            if manual:
                QMessageBox.information(self, APP_TITLE, f"Установлена актуальная версия v{APP_VERSION}.")
            return

        info = res.info
        self._available_update = info
        self._has_update_banner = True
        self.lbl_update_banner.setText(f"Доступна v{info.version}")
        self.update_banner.setVisible(True)
        self._recalc_height()
        self._append_log(f"[ОБНОВЛЕНИЕ] Найдена v{info.version} (текущая v{APP_VERSION}).")

        first_time = info.version != self._notified_update_ver
        if first_time:
            self._notified_update_ver = info.version
            self.tray.showMessage(
                f"{APP_TITLE} v{info.version}",
                "Доступно обновление. Нажми для установки.",
                QSystemTrayIcon.MessageIcon.Information,
                8000,
            )
        if manual or (first_time and self.isVisible()):
            self._prompt_and_install_update()

    def _prompt_and_install_update(self) -> None:
        info = self._available_update
        if info is None:
            return
        size_mb = f"{info.zip_size / 1048576:.1f} МБ" if info.zip_size > 0 else "ZIP"
        msg = f"Новая версия v{info.version} ({size_mb})."
        if info.notes:
            msg += f"\n\n{info.notes}"
        if getattr(sys, "frozen", False):
            msg += "\n\nУстановить и перезапустить?"
        else:
            msg += "\n\nОткрыть релиз в браузере?"

        reply = QMessageBox.question(
            self,
            f"Обновление v{info.version}",
            msg,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        if not getattr(sys, "frozen", False):
            webbrowser.open(info.html_url)
            return

        self._update_dlg = UpdateProgressDialog(info.version, self)
        self._update_dlg.show()

        def _download_worker() -> None:
            try:
                zip_path = download_update_zip(
                    info,
                    progress_cb=lambda got, total: self.signals.update_progress.emit(got, total),
                )
                self.signals.update_downloaded.emit(str(zip_path))
            except Exception as e:
                self.signals.update_failed.emit(str(e))

        threading.Thread(target=_download_worker, daemon=True, name="update-download").start()

    def _on_update_progress(self, got: int, total: int) -> None:
        if self._update_dlg is not None:
            self._update_dlg.set_progress(got, total)

    def _on_update_downloaded(self, zip_path_str: str) -> None:
        if self._update_dlg is not None:
            self._update_dlg.close()
            self._update_dlg.deleteLater()
            self._update_dlg = None
        try:
            self._stop_engine(blocking=True)
            stage_and_launch_windows_updater(Path(zip_path_str))
            self.quit_app()
        except Exception as e:
            QMessageBox.critical(self, f"{APP_TITLE} - Ошибка обновления", str(e))

    def _on_update_failed(self, err: str) -> None:
        if self._update_dlg is not None:
            self._update_dlg.close()
            self._update_dlg.deleteLater()
            self._update_dlg = None
        QMessageBox.warning(self, f"{APP_TITLE} - Ошибка загрузки", err)

    def _open_settings(self) -> bool:
        dlg = ServerSettingsDialog(
            self.cfg,
            self,
            on_check_update=lambda: self._check_updates_async(manual=True),
        )
        try:
            accepted = dlg.exec() == QDialog.DialogCode.Accepted
        finally:
            dlg.deleteLater()
        if accepted:
            self._refresh_mode_ui()
            if self.state in ("local", "online", "connecting"):
                self._append_log("[UI] Настройки обновлены, перезапуск...")
                self._stop_engine(on_done=self._start_engine)
            return True
        return False

    def _append_log(self, line: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.log_box.appendPlainText(f"[{ts}] {line}")
        c = self.log_box.textCursor()
        c.movePosition(QTextCursor.MoveOperation.End)
        self.log_box.setTextCursor(c)

    def _select_mode(self, mode: str) -> None:
        if mode not in ("local", "online") or mode == self.cfg.mode:
            return
        self.cfg.mode = mode
        save_config(self.cfg)
        self._refresh_mode_ui()
        if self.state in ("local", "online", "connecting"):
            self._append_log(f"[UI] Режим: {'Онлайн' if mode == 'online' else 'Локальный'}")
            if mode == "online" and not self.cfg.has_online_server():
                self._stop_engine()
                if not self._open_settings() or not self.cfg.has_online_server():
                    return
                self._start_engine()
                return
            self._stop_engine(on_done=self._start_engine)

    def _refresh_mode_ui(self, animate: bool = True) -> None:
        self.seg_control.set_mode(self.cfg.mode, animate=animate)
        self._update_metrics_labels(
            self.engine.get_stats() if (self.engine and self.state in ("local", "online")) else None
        )

    def _refresh_state_ui(self, animate: bool = True) -> None:
        self.btn_power.set_visual_state(self.state, self._is_dark(), animate=animate)
        icon = make_qicon(self.state)
        self.tray.setIcon(icon)
        self.setWindowIcon(icon)

        if self.state == "off":
            timer_state = "off"
            self.btn_power.setEnabled(True)
            self.lbl_timer.setText("00:00:00")
            self.act_toggle.setText("Включить")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Отключён")
        elif self.state == "connecting":
            timer_state = "connecting"
            self.btn_power.setEnabled(False)
            self.lbl_timer.setText("...")
            self.act_toggle.setText("Запуск...")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Запуск")
        else:
            timer_state = "active"
            self.btn_power.setEnabled(True)
            self.act_toggle.setText("Выключить")
            mode_label = "Онлайн" if self.state == "online" else "Локальный"
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - {mode_label}")

        self.lbl_timer.setProperty("state", timer_state)
        self.lbl_timer.style().unpolish(self.lbl_timer)
        self.lbl_timer.style().polish(self.lbl_timer)

    def _toggle_connection(self) -> None:
        if self.state == "off":
            self._start_engine()
        elif self.state in ("local", "online", "connecting"):
            self._stop_engine()

    def _start_engine(self) -> None:
        if not is_windows_admin():
            QMessageBox.warning(
                self,
                APP_TITLE,
                "Для работы WinDivert нужны права администратора.\nЗапусти QuicBraslet.exe от имени администратора.",
            )
            return
        if self.cfg.mode == "online" and not self.cfg.has_online_server():
            if not self._open_settings() or not self.cfg.has_online_server():
                return
        if self.engine is not None:
            self._stop_engine(on_done=self._start_engine)
            return

        self._engine_gen += 1
        gen = self._engine_gen
        self.state = "connecting"
        self._refresh_state_ui()
        cfg_snap = copy.deepcopy(self.cfg)
        mode = cfg_snap.mode
        try:
            self.engine = BrasletEngine(
                config=cfg_snap,
                log_cb=lambda msg: self.signals.log_line.emit(msg),
            )
            self.engine.start_background(
                on_ready=lambda g=gen, m=mode: self.signals.ready.emit(g, m),
                on_error=lambda err, g=gen: self.signals.error.emit(g, err),
            )
        except Exception as e:
            self._on_engine_error(gen, str(e))

    def _stop_engine(self, blocking: bool = False, on_done: Any = None) -> None:
        self._engine_gen += 1
        gen = self._engine_gen
        eng = self.engine
        self.engine = None
        self.state = "off"
        self._refresh_state_ui()
        self._update_metrics_labels(None)

        if eng is None:
            if on_done is not None:
                on_done()
            return

        if blocking:
            try:
                eng.stop()
            except Exception:
                pass
            self._append_log("[СТОП] Отключено.")
            if on_done is not None:
                on_done()
            return

        def _stopper() -> None:
            try:
                eng.stop()
            except Exception:
                pass
            self.signals.log_line.emit("[СТОП] Отключено.")
            self.signals.stop_done.emit(gen, on_done)

        threading.Thread(target=_stopper, daemon=True, name="engine-stop").start()

    def _on_stop_done(self, gen: int, callback: Any) -> None:
        if callback is not None and gen == self._engine_gen and not self._quitting:
            callback()

    def _on_engine_ready(self, gen: int, mode: str) -> None:
        if gen != self._engine_gen or self.engine is None:
            return
        self.state = mode
        self._refresh_state_ui()
        self._poll_stats()

    def _on_engine_error(self, gen: int, err: str) -> None:
        if gen != self._engine_gen:
            return
        self._append_log(f"[ОШИБКА] {err}")
        self.engine = None
        self.state = "off"
        self._refresh_state_ui()
        if not self._log_open:
            self._toggle_log()
        QMessageBox.critical(self, f"{APP_TITLE} - Ошибка", err)

    def _update_metrics_labels(self, st: dict[str, Any] | None) -> None:
        val_c = "#F4F6FA" if self._is_dark() else "#111318"
        if self.cfg.mode == "online":
            if st:
                if st["direct_kb"] + st["relay_kb"] > 0:
                    left_val = f"{st['direct_pct']:.0f}%"
                elif st["local_tcp_splits"] > 0:
                    left_val = str(st["local_tcp_splits"])
                else:
                    left_val = "0"
                left_lbl = "Прямой" if (st["direct_kb"] + st["relay_kb"] > 0) else "Обход"
                mid_val = format_kb(st["tcp_kb"])
                self.lbl_stat_left.setText(f"{left_lbl} <b style='color:{val_c}'>{left_val}</b>")
                self.lbl_stat_mid.setText(f"EU-мост <b style='color:{val_c}'>{mid_val}</b>")
            else:
                self.lbl_stat_left.setText(f"Обход <b style='color:{val_c}'>0</b>")
                self.lbl_stat_mid.setText(f"EU-мост <b style='color:{val_c}'>0 КБ</b>")
        else:
            if st:
                self.lbl_stat_left.setText(f"Обход <b style='color:{val_c}'>{st['local_tcp_splits']}</b>")
                self.lbl_stat_mid.setText(f"Голос <b style='color:{val_c}'>{st['voice_bypassed']}</b>")
            else:
                self.lbl_stat_left.setText(f"Обход <b style='color:{val_c}'>0</b>")
                self.lbl_stat_mid.setText(f"Голос <b style='color:{val_c}'>0</b>")

    def _poll_stats(self) -> None:
        if self.engine is None or self.state not in ("local", "online"):
            return
        st = self.engine.get_stats()
        self.lbl_timer.setText(format_uptime(st["uptime_s"]))
        self._update_metrics_labels(st)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._quitting or self.state == "off" or not self.tray.isSystemTrayAvailable():
            event.accept()
            self.quit_app()
            return
        event.ignore()
        self._hide_to_tray()

    def quit_app(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        self.stat_timer.stop()
        self.update_timer.stop()
        self.btn_power.stop_animations()
        self._stop_engine(blocking=True)
        self.tray.hide()
        QApplication.quit()


def acquire_single_instance_mutex() -> int | None:
    if sys.platform != "win32":
        return 1
    k32 = ctypes.windll.kernel32
    handle = k32.CreateMutexW(None, False, MUTEX_NAME)
    if not handle:
        return None
    if k32.GetLastError() == 183:
        k32.CloseHandle(handle)
        return None
    return handle


def run_gui() -> int:
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setFont(QFont("Segoe UI", 10))

    mutex = acquire_single_instance_mutex()
    if mutex is None:
        QMessageBox.information(
            None,
            APP_TITLE,
            "QUIC-Браслет уже запущен. Проверь значок в системном трее возле часов.",
        )
        return 0

    win = QuicBrasletWindow()
    win.show()
    try:
        return app.exec()
    finally:
        win._stop_engine(blocking=True)
        if sys.platform == "win32" and mutex:
            ctypes.windll.kernel32.CloseHandle(mutex)
