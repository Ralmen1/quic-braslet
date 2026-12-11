"""Vector icon generator for QuicBraslet (GUI, system tray states, and Windows .ico)."""

from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import QApplication


STATE_COLORS = {
    "off": ("#30363D", "#484F58", "#8B949E"),
    "connecting": ("#9E6A03", "#D29922", "#F2CC60"),
    "online": ("#0E7490", "#22D3EE", "#A5F3FC"),
    "local": ("#1F6F3F", "#3FB950", "#A7F3D0"),
}


def render_icon_pixmap(size: int = 128, state: str = "online") -> QPixmap:
    c_dark, c_main, c_hi = STATE_COLORS.get(state, STATE_COLORS["online"])
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)

    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    pad = size * 0.08
    rect = QRectF(pad, pad, size - 2 * pad, size - 2 * pad)

    # Rounded dark badge background
    bg_grad = QLinearGradient(0, 0, size, size)
    bg_grad.setColorAt(0.0, QColor("#161B22"))
    bg_grad.setColorAt(1.0, QColor("#0B0F14"))
    p.setPen(QPen(QColor(c_main), max(2.0, size * 0.045)))
    p.setBrush(bg_grad)
    p.drawRoundedRect(rect, size * 0.24, size * 0.24)

    # Inner bracelet ring (open arc signifying direct migration bypass)
    ring_pad = size * 0.24
    ring_rect = QRectF(ring_pad, ring_pad, size - 2 * ring_pad, size - 2 * ring_pad)
    ring_grad = QLinearGradient(ring_pad, ring_pad, size - ring_pad, size - ring_pad)
    ring_grad.setColorAt(0.0, QColor(c_hi))
    ring_grad.setColorAt(0.55, QColor(c_main))
    ring_grad.setColorAt(1.0, QColor(c_dark))
    pen = QPen(ring_grad, max(2.5, size * 0.095), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawArc(ring_rect, 45 * 16, 285 * 16)

    # Center fast-forward / direct bolt accent
    cx, cy = size * 0.52, size * 0.50
    s = size * 0.14
    bolt = QPainterPath()
    bolt.moveTo(QPointF(cx - s * 0.55, cy - s * 0.95))
    bolt.lineTo(QPointF(cx + s * 0.75, cy))
    bolt.lineTo(QPointF(cx - s * 0.55, cy + s * 0.95))
    p.setPen(QPen(QColor(c_hi), max(2.0, size * 0.075), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.drawPath(bolt)

    p.end()
    return pm


def make_qicon(state: str = "online") -> QIcon:
    icon = QIcon()
    for sz in (16, 24, 32, 48, 64, 128):
        icon.addPixmap(render_icon_pixmap(sz, state))
    return icon


def export_ico_file(out_path: Path) -> Path:
    """Export crisp multi-resolution Windows .ico file using PIL + PyQt6 QPainter."""
    from PIL import Image
    from PyQt6.QtCore import QBuffer, QIODevice
    import io

    app = QApplication.instance()
    owns_app = app is None
    if owns_app:
        app = QApplication(["icon_gen"])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = [16, 24, 32, 48, 64, 128, 256]
    imgs: list[Image.Image] = []
    for sz in sizes:
        pm = render_icon_pixmap(sz, "online")
        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        pm.save(buf, "PNG")
        imgs.append(Image.open(io.BytesIO(bytes(buf.data()))).convert("RGBA"))

    imgs[-1].save(
        str(out_path),
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=imgs[:-1],
    )
    return out_path
