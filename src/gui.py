"""QuicBraslet - Modern dark PyQt6 desktop GUI with Local/Online switch and Helper Server settings."""

from __future__ import annotations

import ctypes
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QObject, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QCloseEvent, QFont, QTextCursor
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
    PUBLIC_QUIC_TOKEN,
    AppConfig,
    load_config,
    parse_endpoint,
    save_config,
)
from .engine import BrasletEngine
from .relay_client import test_helper_connection
from .updater import UpdateInfo, check_for_update, download_update_zip, stage_and_launch_windows_updater

MUTEX_NAME = "Global\\QuicBrasletOpenSourceSingleInstance"

MODE_INFO = {
    "local": {
        "title": "Локальный (без серверов)",
        "badge": "Только этот ПК - 0 КБ на сервере",
        "desc": (
            "Автономный обход DPI на этом ПК (PAWS + разрез SNI + Discord голос). "
            "Работает сразу без сервера для YouTube, RuTracker, Discord и Flibusta."
        ),
    },
    "online": {
        "title": "Онлайн (QUIC-Браслет + SNI-мост)",
        "badge": "95-98% прямой IP + Zero-MITM IPv4",
        "desc": (
            "YouTube, RuTracker, Discord CDN и X идут на 95-98% напрямую с твоего IP через QUIC-Браслет. "
            "Сайты с геоблоком и TCP-only (Claude, ChatGPT, IG, Flibusta) идут через твой сервер-помощник."
        ),
    },
}

DARK_STYLESHEET = """
QMainWindow, QDialog, QWidget#Root {
    background-color: #0D1117;
    color: #E6EDF3;
    font-family: "Segoe UI", sans-serif;
}
QFrame#Card {
    background-color: #161B22;
    border: 1px solid #30363D;
    border-radius: 14px;
}
QFrame#MetricCard {
    background-color: #161B22;
    border: 1px solid #262C36;
    border-radius: 12px;
}
QFrame#UpdateBanner {
    background-color: #0F2937;
    border: 1px solid #22D3EE;
    border-radius: 12px;
}
QProgressBar {
    background-color: #0D1117;
    border: 1px solid #30363D;
    border-radius: 6px;
    height: 14px;
    text-align: center;
    color: #F0F6FC;
    font-size: 11px;
}
QProgressBar::chunk {
    background-color: #22D3EE;
    border-radius: 5px;
}
QLabel#AppTitle {
    font-size: 20px;
    font-weight: 700;
    color: #F0F6FC;
}
QLabel#AppSub {
    font-size: 12px;
    color: #8B949E;
}
QLabel#VerBadge {
    background-color: #1F2937;
    color: #79C0FF;
    border: 1px solid #30363D;
    border-radius: 8px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#StatusText {
    font-size: 16px;
    font-weight: 700;
    color: #F0F6FC;
}
QLabel#StatusSub {
    font-size: 12px;
    color: #8B949E;
}
QLabel#ModeDesc {
    font-size: 12px;
    color: #9DA7B3;
}
QLabel#MetricTitle {
    font-size: 11px;
    color: #8B949E;
}
QLabel#MetricValue {
    font-size: 15px;
    font-weight: 700;
    color: #F0F6FC;
}
QLabel#MetricHint {
    font-size: 10px;
    color: #6E7681;
}
QLineEdit {
    background-color: #0D1117;
    color: #F0F6FC;
    border: 1px solid #30363D;
    border-radius: 8px;
    padding: 7px 10px;
    font-size: 12px;
}
QLineEdit:focus {
    border-color: #58A6FF;
}
QCheckBox {
    color: #C9D1D9;
    font-size: 12px;
}
QPushButton#ModeBtn {
    background-color: #0D1117;
    color: #8B949E;
    border: 1px solid #30363D;
    border-radius: 10px;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}
QPushButton#ModeBtn:hover {
    border-color: #58A6FF;
    color: #E6EDF3;
}
QPushButton#ModeBtn[selected="true"][mode="online"] {
    background-color: #0F2937;
    color: #79C0FF;
    border: 1px solid #22D3EE;
}
QPushButton#ModeBtn[selected="true"][mode="local"] {
    background-color: #122B1E;
    color: #7EE787;
    border: 1px solid #3FB950;
}
QPushButton#PowerBtn {
    border-radius: 64px;
    font-size: 15px;
    font-weight: 700;
    background-color: #161B22;
    color: #F0F6FC;
    border: 4px solid #30363D;
}
QPushButton#PowerBtn:hover {
    border-color: #58A6FF;
    background-color: #1C232D;
}
QPushButton#PowerBtn[state="connecting"] {
    border: 4px solid #D29922;
    background-color: #271E0B;
    color: #F2CC60;
}
QPushButton#PowerBtn[state="online"] {
    border: 4px solid #22D3EE;
    background-color: #0C2530;
    color: #A5F3FC;
}
QPushButton#PowerBtn[state="local"] {
    border: 4px solid #3FB950;
    background-color: #102A1A;
    color: #A7F3D0;
}
QPushButton#PrimaryBtn {
    background-color: #1F6FEB;
    color: #FFFFFF;
    border: none;
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 12px;
    font-weight: 600;
}
QPushButton#PrimaryBtn:hover {
    background-color: #388BFD;
}
QPushButton#GhostBtn {
    background-color: transparent;
    color: #8B949E;
    border: 1px solid #30363D;
    border-radius: 8px;
    padding: 6px 11px;
    font-size: 12px;
}
QPushButton#GhostBtn:hover {
    color: #E6EDF3;
    border-color: #58A6FF;
}
QPlainTextEdit#LogBox {
    background-color: #0A0D12;
    color: #C9D1D9;
    border: 1px solid #262C36;
    border-radius: 10px;
    font-family: "Consolas", "Cascadia Mono", monospace;
    font-size: 11px;
    padding: 6px;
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


class TestPingSignals(QObject):
    done = pyqtSignal(bool, str)


class ServerSettingsDialog(QDialog):
    def __init__(self, cfg: AppConfig, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Сайты и сервер-помощник (Онлайн)")
        self.setFixedWidth(480)
        self.cfg = cfg
        self._ping_sig = TestPingSignals()
        self._ping_sig.done.connect(self._on_ping_done)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        # Card 1: Helper server connection
        srv_card = QFrame()
        srv_card.setObjectName("Card")
        sc_lay = QVBoxLayout(srv_card)
        sc_lay.setContentsMargins(14, 12, 14, 12)
        sc_lay.setSpacing(8)

        lbl_s_hdr = QLabel("Подключение к серверу-помощнику (helper_server.py)")
        lbl_s_hdr.setObjectName("MetricTitle")
        sc_lay.addWidget(lbl_s_hdr)

        form = QFormLayout()
        form.setSpacing(8)

        self.in_eu = QLineEdit(cfg.eu_endpoint)
        self.in_eu.setPlaceholderText("helper.example.com:8443")
        form.addRow("Основной сервер:", self.in_eu)

        self.in_msk = QLineEdit(cfg.msk_endpoint)
        self.in_msk.setPlaceholderText("опционально, host:8443")
        form.addRow("Доп. сервер (Anycast):", self.in_msk)

        self.in_token = QLineEdit(cfg.token)
        self.in_token.setEchoMode(QLineEdit.EchoMode.Password)
        self.in_token.setPlaceholderText("минимум 8 символов")
        form.addRow("Токен доступа:", self.in_token)

        opts_row = QHBoxLayout()
        self.chk_show = QCheckBox("Показать токен")
        self.chk_show.toggled.connect(
            lambda checked: self.in_token.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )
        self.chk_tls = QCheckBox("TLS")
        self.chk_tls.setChecked(cfg.use_tls)
        opts_row.addWidget(self.chk_show)
        opts_row.addSpacing(12)
        opts_row.addWidget(self.chk_tls)
        opts_row.addStretch()
        form.addRow("", opts_row)
        sc_lay.addLayout(form)

        ping_row = QHBoxLayout()
        self.btn_ping = QPushButton("Проверить связь")
        self.btn_ping.setObjectName("GhostBtn")
        self.btn_ping.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_ping.clicked.connect(self._run_ping)
        self.btn_public = QPushButton("Встроенный (QUIC+ИИ)")
        self.btn_public.setObjectName("GhostBtn")
        self.btn_public.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_public.clicked.connect(self._fill_public_helper)
        self.lbl_ping = QLabel("")
        self.lbl_ping.setObjectName("ModeDesc")
        self.lbl_ping.setWordWrap(True)
        ping_row.addWidget(self.btn_ping)
        ping_row.addWidget(self.btn_public)
        ping_row.addWidget(self.lbl_ping, 1)
        sc_lay.addLayout(ping_row)
        lay.addWidget(srv_card)

        # Card 2: Built-in Zero-MITM services (ChatGPT, Claude, IG, Discord, Flibusta, Custom)
        svc_card = QFrame()
        svc_card.setObjectName("Card")
        vc_lay = QVBoxLayout(svc_card)
        vc_lay.setContentsMargins(14, 12, 14, 12)
        vc_lay.setSpacing(8)

        lbl_v_hdr = QLabel("Какие сайты открывать через Zero-MITM помощник (без VPN)")
        lbl_v_hdr.setObjectName("MetricTitle")
        vc_lay.addWidget(lbl_v_hdr)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(6)
        self.chk_chatgpt = QCheckBox("ChatGPT / OpenAI")
        self.chk_chatgpt.setChecked(cfg.enable_chatgpt)
        self.chk_claude = QCheckBox("Claude / Anthropic")
        self.chk_claude.setChecked(cfg.enable_claude)
        self.chk_instagram = QCheckBox("Instagram")
        self.chk_instagram.setChecked(cfg.enable_instagram)
        self.chk_discord = QCheckBox("Discord (чат и обновления)")
        self.chk_discord.setChecked(cfg.enable_discord_tcp)
        self.chk_books = QCheckBox("Flibusta / ntc.party")
        self.chk_books.setChecked(cfg.enable_books_forums)
        self.chk_telegram = QCheckBox("Telegram (веб / t.me)")
        self.chk_telegram.setChecked(cfg.enable_telegram)

        grid.addWidget(self.chk_chatgpt, 0, 0)
        grid.addWidget(self.chk_claude, 0, 1)
        grid.addWidget(self.chk_instagram, 1, 0)
        grid.addWidget(self.chk_discord, 1, 1)
        grid.addWidget(self.chk_books, 2, 0)
        grid.addWidget(self.chk_telegram, 2, 1)
        vc_lay.addLayout(grid)

        lbl_extra = QLabel("Свои домены (через запятую):")
        lbl_extra.setObjectName("MetricTitle")
        vc_lay.addWidget(lbl_extra)

        self.in_extra = QLineEdit(", ".join(cfg.extra_tcp_domains))
        self.in_extra.setPlaceholderText("gemini.google.com, spotify.com, example.org")
        vc_lay.addWidget(self.in_extra)

        note = QLabel("YouTube, RuTracker, Discord CDN и X идут через QUIC-Браслет (95-98% напрямую).")
        note.setObjectName("MetricHint")
        note.setWordWrap(True)
        vc_lay.addWidget(note)
        lay.addWidget(svc_card)

        btns = QHBoxLayout()
        btns.addStretch()
        btn_cancel = QPushButton("Отмена")
        btn_cancel.setObjectName("GhostBtn")
        btn_cancel.clicked.connect(self.reject)
        btn_save = QPushButton("Сохранить")
        btn_save.setObjectName("PrimaryBtn")
        btn_save.clicked.connect(self._on_save)
        btns.addWidget(btn_cancel)
        btns.addWidget(btn_save)
        lay.addLayout(btns)

    def _fill_public_helper(self) -> None:
        self.in_eu.setText(PUBLIC_EU_ENDPOINT)
        self.in_msk.setText("")
        self.in_token.setText(PUBLIC_QUIC_TOKEN)
        self.chk_tls.setChecked(True)
        self.lbl_ping.setStyleSheet("color: #79C0FF;")
        self.lbl_ping.setText("Подставлен публичный QUIC-помощник")

    def _run_ping(self) -> None:
        ep = parse_endpoint(self.in_eu.text().strip())
        tok = self.in_token.text().strip()
        if not ep:
            self.lbl_ping.setStyleSheet("color: #F85149;")
            self.lbl_ping.setText("Укажи адрес сервера (host:port)")
            return
        if len(tok) < 8:
            self.lbl_ping.setStyleSheet("color: #F85149;")
            self.lbl_ping.setText("Токен короче 8 символов")
            return
        self.btn_ping.setEnabled(False)
        self.lbl_ping.setStyleSheet("color: #D29922;")
        self.lbl_ping.setText("Проверяю связь...")
        use_tls = self.chk_tls.isChecked()

        def _worker() -> None:
            ok, msg = test_helper_connection(ep[0], ep[1], tok, use_tls=use_tls, timeout=5.0)
            self._ping_sig.done.emit(ok, msg)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_ping_done(self, ok: bool, msg: str) -> None:
        self.btn_ping.setEnabled(True)
        self.lbl_ping.setStyleSheet("color: #3FB950;" if ok else "color: #F85149;")
        self.lbl_ping.setText(msg)

    def _on_save(self) -> None:
        eu_raw = self.in_eu.text().strip()
        msk_raw = self.in_msk.text().strip()
        tok = self.in_token.text().strip()
        if eu_raw and not parse_endpoint(eu_raw):
            QMessageBox.warning(self, APP_TITLE, "Некорректный адрес основного сервера. Пример: 203.0.113.10:8443")
            return
        if msk_raw and not parse_endpoint(msk_raw):
            QMessageBox.warning(self, APP_TITLE, "Некорректный адрес доп. сервера. Пример: 198.51.100.5:8443")
            return
        if eu_raw and len(tok) < 8:
            QMessageBox.warning(self, APP_TITLE, "Токен доступа должен быть не короче 8 символов.")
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
    ready = pyqtSignal(str)
    error = pyqtSignal(str)
    update_checked = pyqtSignal(object, bool)
    update_progress = pyqtSignal(int, int)
    update_downloaded = pyqtSignal(str)
    update_failed = pyqtSignal(str)


class UpdateProgressDialog(QDialog):
    def __init__(self, version: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Обновление {APP_TITLE} v{version}")
        self.setFixedWidth(380)
        self.setModal(True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)
        self.lbl = QLabel(f"Скачиваю QuicBraslet v{version}...")
        self.lbl.setObjectName("ModeDesc")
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
            self.lbl.setText(f"Скачивание: {got / 1048576:.1f} / {total / 1048576:.1f} МБ ({pct}%)")
        else:
            self.bar.setRange(0, 0)
            self.lbl.setText(f"Скачивание: {got / 1048576:.1f} МБ...")


class QuicBrasletWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_TITLE} v{APP_VERSION}")
        self.setFixedWidth(476)
        self.setWindowIcon(make_qicon("off"))

        self.cfg: AppConfig = load_config()
        self.state: str = "off"
        self.engine: BrasletEngine | None = None
        self._tray_hint_shown = False
        self._quitting = False
        self._available_update: UpdateInfo | None = None
        self._notified_update_ver: str = ""
        self._update_dlg: UpdateProgressDialog | None = None

        self.signals = EngineSignals()
        self.signals.log_line.connect(self._append_log)
        self.signals.ready.connect(self._on_engine_ready)
        self.signals.error.connect(self._on_engine_error)
        self.signals.update_checked.connect(self._on_update_checked)
        self.signals.update_progress.connect(self._on_update_progress)
        self.signals.update_downloaded.connect(self._on_update_downloaded)
        self.signals.update_failed.connect(self._on_update_failed)

        self._build_ui()
        self._build_tray()
        self._refresh_mode_ui()
        self._refresh_state_ui()

        self.stat_timer = QTimer(self)
        self.stat_timer.setInterval(750)
        self.stat_timer.timeout.connect(self._poll_stats)
        self.stat_timer.start()

        # Automatic update checks: 3s after startup and every 30 minutes (works even while minimized to tray)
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
        main.setContentsMargins(18, 16, 18, 16)
        main.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        hdr_left = QVBoxLayout()
        hdr_left.setSpacing(2)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        lbl_title = QLabel(APP_TITLE)
        lbl_title.setObjectName("AppTitle")
        lbl_ver = QLabel(f"v{APP_VERSION}")
        lbl_ver.setObjectName("VerBadge")
        title_row.addWidget(lbl_title)
        title_row.addWidget(lbl_ver)
        title_row.addStretch()
        self.btn_check_update = QPushButton("Обновления")
        self.btn_check_update.setObjectName("GhostBtn")
        self.btn_check_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_check_update.clicked.connect(lambda: self._check_updates_async(manual=True))
        title_row.addWidget(self.btn_check_update)
        lbl_sub = QLabel("Open-source движок: Локальный DPI + QUIC Connection Migration")
        lbl_sub.setObjectName("AppSub")
        hdr_left.addLayout(title_row)
        hdr_left.addWidget(lbl_sub)
        hdr.addLayout(hdr_left)
        main.addLayout(hdr)

        # Auto-Update Banner (hidden until a newer GitHub release is available)
        self.update_banner = QFrame()
        self.update_banner.setObjectName("UpdateBanner")
        ub_lay = QHBoxLayout(self.update_banner)
        ub_lay.setContentsMargins(12, 8, 12, 8)
        ub_lay.setSpacing(8)
        self.lbl_update_banner = QLabel("")
        self.lbl_update_banner.setStyleSheet("color: #A5F3FC; font-weight: 600; font-size: 12px;")
        self.btn_install_update = QPushButton("Обновить сейчас")
        self.btn_install_update.setObjectName("PrimaryBtn")
        self.btn_install_update.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_install_update.clicked.connect(self._prompt_and_install_update)
        ub_lay.addWidget(self.lbl_update_banner, 1)
        ub_lay.addWidget(self.btn_install_update)
        self.update_banner.setVisible(False)
        main.addWidget(self.update_banner)

        # Mode Selector Card
        mode_card = QFrame()
        mode_card.setObjectName("Card")
        mc_lay = QVBoxLayout(mode_card)
        mc_lay.setContentsMargins(14, 12, 14, 12)
        mc_lay.setSpacing(8)

        m_hdr_row = QHBoxLayout()
        lbl_m_hdr = QLabel("Режим подключения")
        lbl_m_hdr.setObjectName("MetricTitle")
        self.lbl_server_badge = QLabel("")
        self.lbl_server_badge.setObjectName("MetricHint")
        m_hdr_row.addWidget(lbl_m_hdr)
        m_hdr_row.addStretch()
        m_hdr_row.addWidget(self.lbl_server_badge)
        mc_lay.addLayout(m_hdr_row)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.btn_local = QPushButton("Локальный")
        self.btn_local.setObjectName("ModeBtn")
        self.btn_local.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_local.clicked.connect(lambda: self._select_mode("local"))

        self.btn_online = QPushButton("Онлайн")
        self.btn_online.setObjectName("ModeBtn")
        self.btn_online.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_online.clicked.connect(lambda: self._select_mode("online"))

        btn_row.addWidget(self.btn_local)
        btn_row.addWidget(self.btn_online)
        mc_lay.addLayout(btn_row)

        self.lbl_mode_desc = QLabel("")
        self.lbl_mode_desc.setObjectName("ModeDesc")
        self.lbl_mode_desc.setWordWrap(True)
        self.lbl_mode_desc.setMinimumHeight(54)
        mc_lay.addWidget(self.lbl_mode_desc)
        main.addWidget(mode_card)

        # Power Control Card
        pwr_card = QFrame()
        pwr_card.setObjectName("Card")
        pwr_card.setMinimumHeight(220)
        pc_lay = QVBoxLayout(pwr_card)
        pc_lay.setContentsMargins(16, 20, 16, 18)
        pc_lay.setSpacing(10)

        self.btn_power = QPushButton("Включить")
        self.btn_power.setObjectName("PowerBtn")
        self.btn_power.setFixedSize(128, 128)
        self.btn_power.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_power.clicked.connect(self._toggle_connection)
        pc_lay.addWidget(self.btn_power, 0, Qt.AlignmentFlag.AlignHCenter)

        self.lbl_status = QLabel("Отключено")
        self.lbl_status.setObjectName("StatusText")
        self.lbl_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pc_lay.addWidget(self.lbl_status)

        self.lbl_status_sub = QLabel("")
        self.lbl_status_sub.setObjectName("StatusSub")
        self.lbl_status_sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pc_lay.addWidget(self.lbl_status_sub)
        main.addWidget(pwr_card)

        # Metrics Strip
        met_row = QHBoxLayout()
        met_row.setSpacing(8)
        self.metric_cards: list[tuple[QLabel, QLabel, QLabel]] = []
        for _ in range(3):
            card = QFrame()
            card.setObjectName("MetricCard")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(10, 8, 10, 8)
            cl.setSpacing(2)
            t = QLabel("-")
            t.setObjectName("MetricTitle")
            v = QLabel("0")
            v.setObjectName("MetricValue")
            h = QLabel("")
            h.setObjectName("MetricHint")
            cl.addWidget(t)
            cl.addWidget(v)
            cl.addWidget(h)
            met_row.addWidget(card)
            self.metric_cards.append((t, v, h))
        main.addLayout(met_row)

        # Footer controls
        foot = QHBoxLayout()
        foot.setSpacing(6)
        self.btn_log_toggle = QPushButton("Журнал")
        self.btn_log_toggle.setObjectName("GhostBtn")
        self.btn_log_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_log_toggle.clicked.connect(self._toggle_log)

        self.btn_settings = QPushButton("Сайты и сервер")
        self.btn_settings.setObjectName("GhostBtn")
        self.btn_settings.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_settings.clicked.connect(self._open_settings)

        self.btn_tray = QPushButton("В трей")
        self.btn_tray.setObjectName("GhostBtn")
        self.btn_tray.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tray.clicked.connect(self._hide_to_tray)

        self.btn_quit = QPushButton("Выход")
        self.btn_quit.setObjectName("GhostBtn")
        self.btn_quit.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_quit.clicked.connect(self.quit_app)

        foot.addWidget(self.btn_log_toggle)
        foot.addWidget(self.btn_settings)
        foot.addStretch()
        foot.addWidget(self.btn_tray)
        foot.addWidget(self.btn_quit)
        main.addLayout(foot)

        self.log_box = QPlainTextEdit()
        self.log_box.setObjectName("LogBox")
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumBlockCount(400)
        self.log_box.setFixedHeight(170)
        self.log_box.setVisible(False)
        main.addWidget(self.log_box)

        self.setFixedHeight(590)

    def _build_tray(self) -> None:
        self.tray = QSystemTrayIcon(make_qicon("off"), self)
        self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Отключено")

        menu = QMenu()
        act_show = QAction("Открыть окно", self)
        act_show.triggered.connect(self._restore_from_tray)
        menu.addAction(act_show)

        self.act_toggle = QAction("Включить", self)
        self.act_toggle.triggered.connect(self._toggle_connection)
        menu.addAction(self.act_toggle)

        menu.addSeparator()
        act_local = QAction("Режим: Локальный (без серверов)", self)
        act_local.triggered.connect(lambda: self._select_mode("local"))
        menu.addAction(act_local)

        act_online = QAction("Режим: Онлайн (QUIC-Браслет)", self)
        act_online.triggered.connect(lambda: self._select_mode("online"))
        menu.addAction(act_online)

        menu.addSeparator()
        act_upd = QAction("Проверить обновления", self)
        act_upd.triggered.connect(lambda: self._check_updates_async(manual=True))
        menu.addAction(act_upd)

        menu.addSeparator()
        act_exit = QAction("Выход", self)
        act_exit.triggered.connect(self.quit_app)
        menu.addAction(act_exit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.messageClicked.connect(self._on_tray_message_clicked)
        self.tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            if self.isVisible():
                self._hide_to_tray()
            else:
                self._restore_from_tray()

    def _hide_to_tray(self) -> None:
        self.hide()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self.tray.showMessage(
                APP_TITLE,
                "Приложение свернуто в трей. Нажми на значок для возврата или Выхода.",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.activateWindow()
        self.raise_()

    def _recalc_height(self) -> None:
        h = 590
        if self.update_banner.isVisible():
            h += 54
        if self.log_box.isVisible():
            h += 180
        self.setFixedHeight(h)

    def _toggle_log(self) -> None:
        vis = not self.log_box.isVisible()
        self.log_box.setVisible(vis)
        self.btn_log_toggle.setText("Скрыть" if vis else "Журнал")
        self._recalc_height()

    def _on_tray_message_clicked(self) -> None:
        if self._available_update is not None:
            self._restore_from_tray()
            self._prompt_and_install_update()

    def _check_updates_async(self, manual: bool = False) -> None:
        if manual:
            self.btn_check_update.setEnabled(False)
            self.btn_check_update.setText("Проверка...")

        def _worker() -> None:
            info = check_for_update(APP_VERSION)
            self.signals.update_checked.emit(info, manual)

        threading.Thread(target=_worker, daemon=True, name="update-check").start()

    def _on_update_checked(self, info: UpdateInfo | None, manual: bool) -> None:
        self.btn_check_update.setEnabled(True)
        self.btn_check_update.setText("Обновления")
        if info is None:
            if manual:
                QMessageBox.information(self, APP_TITLE, f"Установлена последняя версия v{APP_VERSION}.")
            return

        self._available_update = info
        self.lbl_update_banner.setText(f"Доступно обновление v{info.version}")
        self.update_banner.setVisible(True)
        self._recalc_height()
        self._append_log(f"[ОБНОВЛЕНИЕ] Найдена новая версия v{info.version} (текущая v{APP_VERSION}).")

        first_time = info.version != self._notified_update_ver
        if first_time:
            self._notified_update_ver = info.version
            self.tray.showMessage(
                f"Доступно обновление {APP_TITLE} v{info.version}",
                "Нажми здесь, чтобы скачать и установить новую версию.",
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
        msg = f"Доступна новая версия QuicBraslet v{info.version} (установлена v{APP_VERSION}).\nРазмер: {size_mb}."
        if info.notes:
            msg += f"\n\nЧто нового:\n{info.notes}"
        if getattr(sys, "frozen", False):
            msg += "\n\nСкачать обновление и автоматически перезапустить приложение?"
        else:
            msg += "\n\nОткрыть страницу релиза в браузере?"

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
            self._update_dlg = None
        try:
            self._stop_engine()
            stage_and_launch_windows_updater(Path(zip_path_str))
            self.quit_app()
        except Exception as e:
            QMessageBox.critical(self, f"{APP_TITLE} - Ошибка обновления", str(e))

    def _on_update_failed(self, err: str) -> None:
        if self._update_dlg is not None:
            self._update_dlg.close()
            self._update_dlg = None
        QMessageBox.warning(self, f"{APP_TITLE} - Ошибка загрузки", f"Не удалось скачать обновление:\n{err}")

    def _open_settings(self) -> bool:
        dlg = ServerSettingsDialog(self.cfg, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self._refresh_mode_ui()
            if self.state == "online":
                self._append_log("[UI] Настройки сервера обновлены, перезапускаю Онлайн-режим...")
                self._stop_engine()
                QTimer.singleShot(250, self._start_engine)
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
            self._append_log(f"[UI] Переключаю режим: {MODE_INFO[mode]['title']}...")
            self._stop_engine()
            if mode == "online" and not self.cfg.has_online_server():
                if not self._open_settings():
                    return
            QTimer.singleShot(250, self._start_engine)

    def _refresh_mode_ui(self) -> None:
        mode = self.cfg.mode
        self.btn_online.setProperty("selected", "true" if mode == "online" else "false")
        self.btn_online.setProperty("mode", "online")
        self.btn_local.setProperty("selected", "true" if mode == "local" else "false")
        self.btn_local.setProperty("mode", "local")
        for b in (self.btn_online, self.btn_local):
            b.style().unpolish(b)
            b.style().polish(b)
        self.lbl_mode_desc.setText(
            "YouTube, Instagram, Discord, X, RuTracker, BBC и др. идут напрямую на полной скорости (PAWS + SNI); ИИ, DeepL, Grammarly, Miro, Spotify, Rutor, Flibusta и др. - через встроенный EU-мост."
            if (mode == "online" and self.cfg.is_using_public_helper())
            else MODE_INFO[mode]["desc"]
        )
        if mode == "online":
            if self.cfg.is_using_public_helper():
                self.lbl_server_badge.setText("Встроенный сервер (ИИ + Гео/IP)")
            elif self.cfg.has_online_server():
                self.lbl_server_badge.setText(f"Помощник: {self.cfg.eu_endpoint}")
            else:
                self.lbl_server_badge.setText("Нажми «Сайты и сервер»")
        else:
            self.lbl_server_badge.setText("Сервер не требуется")
        self._update_metrics_labels(None)

    def _refresh_state_ui(self) -> None:
        self.btn_power.setProperty("state", self.state)
        self.btn_power.style().unpolish(self.btn_power)
        self.btn_power.style().polish(self.btn_power)

        icon = make_qicon(self.state)
        self.tray.setIcon(icon)
        self.setWindowIcon(icon)

        if self.state == "off":
            self.btn_power.setText("Включить")
            self.btn_power.setEnabled(True)
            self.lbl_status.setText("Отключено")
            self.lbl_status_sub.setText(MODE_INFO[self.cfg.mode]["badge"])
            self.act_toggle.setText("Включить")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Отключено")
        elif self.state == "connecting":
            self.btn_power.setText("Запуск...")
            self.btn_power.setEnabled(False)
            self.lbl_status.setText("Подключение...")
            self.lbl_status_sub.setText(
                "Подключаюсь к серверу-помощнику..." if self.cfg.mode == "online" else "Включаю локальный WinDivert..."
            )
            self.act_toggle.setText("Подключение...")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Подключение...")
        elif self.state == "online":
            self.btn_power.setText("Выключить")
            self.btn_power.setEnabled(True)
            self.lbl_status.setText("Активно: Онлайн")
            self.lbl_status_sub.setText("QUIC-Браслет + TCP-мост | 00:00:00")
            self.act_toggle.setText("Выключить")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Активно (Онлайн)")
        elif self.state == "local":
            self.btn_power.setText("Выключить")
            self.btn_power.setEnabled(True)
            self.lbl_status.setText("Активно: Локальный")
            self.lbl_status_sub.setText("Без серверов (PAWS + SNI + голос) | 00:00:00")
            self.act_toggle.setText("Выключить")
            self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION} - Активно (Локальный)")

    def _toggle_connection(self) -> None:
        if self.state == "off":
            self._start_engine()
        elif self.state in ("local", "online"):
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
            self._stop_engine()

        self.state = "connecting"
        self._refresh_state_ui()
        mode = self.cfg.mode
        try:
            self.engine = BrasletEngine(
                config=self.cfg,
                log_cb=lambda msg: self.signals.log_line.emit(msg),
            )
            self.engine.start_background(
                on_ready=lambda m=mode: self.signals.ready.emit(m),
                on_error=lambda err: self.signals.error.emit(err),
            )
        except Exception as e:
            self._on_engine_error(str(e))

    def _stop_engine(self) -> None:
        eng = self.engine
        self.engine = None
        if eng is not None:
            try:
                eng.stop()
            except Exception:
                pass
            self._append_log("[СТОП] Отключено. Сеть возвращена в обычный режим.")
        self.state = "off"
        self._refresh_state_ui()
        self._update_metrics_labels(None)

    def _on_engine_ready(self, mode: str) -> None:
        if self.engine is None:
            return
        self.state = mode
        self._refresh_state_ui()

    def _on_engine_error(self, err: str) -> None:
        self._append_log(f"[ОШИБКА] {err}")
        self.engine = None
        self.state = "off"
        self._refresh_state_ui()
        if not self.log_box.isVisible():
            self._toggle_log()
        QMessageBox.critical(self, f"{APP_TITLE} - Ошибка запуска", err)

    def _update_metrics_labels(self, st: dict[str, Any] | None) -> None:
        (t1, v1, h1), (t2, v2, h2), (t3, v3, h3) = self.metric_cards
        if self.cfg.mode == "online":
            t1.setText("Напрямую")
            t2.setText("Браслет")
            t3.setText("TCP-мост")
            if st:
                v1.setText(format_kb(st["direct_kb"]))
                h1.setText(f"{st['direct_pct']:.0f}% твой IP")
                v2.setText(format_kb(st["relay_kb"]))
                h2.setText(f"потоки {st['quic_direct_flows']}/{st['quic_flows']}")
                v3.setText(format_kb(st["tcp_kb"]))
                h3.setText(f"{st['tcp_conns']} соед. | гол {st['voice_bypassed']}")
            else:
                v1.setText("0 КБ")
                h1.setText("прямой IP")
                v2.setText("0 КБ")
                h2.setText("старт QUIC")
                v3.setText("0 КБ")
                h3.setText("Zero-MITM IPv4")
        else:
            t1.setText("TCP-обход")
            t2.setText("Discord голос")
            t3.setText("Сервер")
            if st:
                v1.setText(str(st["local_tcp_splits"]))
                h1.setText(f"QUIC->TCP: {st['local_quic_drops']}")
                v2.setText(str(st["voice_bypassed"]))
                h2.setText("свой decoy")
                v3.setText("0 КБ")
                h3.setText("автономно")
            else:
                v1.setText("0")
                h1.setText("PAWS + SNI")
                v2.setText("0")
                h2.setText("UDP 50000-50100")
                v3.setText("0 КБ")
                h3.setText("без серверов")

    def _poll_stats(self) -> None:
        if self.engine is None or self.state not in ("local", "online"):
            return
        st = self.engine.get_stats()
        up = format_uptime(st["uptime_s"])
        if self.state == "online":
            self.lbl_status_sub.setText(f"QUIC-Браслет + TCP-мост | {up}")
        else:
            self.lbl_status_sub.setText(f"Без серверов (PAWS + SNI + голос) | {up}")
        self._update_metrics_labels(st)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._quitting or self.state == "off":
            self._stop_engine()
            self.tray.hide()
            event.accept()
            return
        event.ignore()
        self._hide_to_tray()

    def quit_app(self) -> None:
        self._quitting = True
        self._stop_engine()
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
    app.setStyleSheet(DARK_STYLESHEET)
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
        win._stop_engine()
        if sys.platform == "win32" and mutex:
            ctypes.windll.kernel32.CloseHandle(mutex)
