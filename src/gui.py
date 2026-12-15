"""QuicBraslet - Swiss Minimal 2.0 PyQt6 desktop GUI (Windows)."""

from __future__ import annotations

import copy
import ctypes
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QEvent, QObject, QPoint, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QCloseEvent, QCursor, QKeyEvent, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from . import APP_TITLE, APP_VERSION
from .app_icon import make_qicon
from .config import (
    BUILTIN_EU_PROFILE_ID,
    AppConfig,
    ServerProfile,
    load_config,
    load_config_detailed,
    save_config,
)
from .engine import BrasletEngine
from .gui_panels import (
    AboutPanel,
    ConsolePanel,
    DisplaySettingsPanel,
    NotificationsSettingsPanel,
    ProfileEditorPanel,
    RingSettingsPanel,
    ServersPanel,
    ServicesPanel,
    SettingsMenuPanel,
    SheetOverlay,
    StatsPanel,
    TrayPopupWidget,
    _icon_pixmap,
)
from .gui_widgets import (
    IconBoxButton,
    SlidingModeSwitch,
    StatusPillButton,
    SwissRingButton,
    ThemePalette,
    ToastOverlay,
    animate_dialog_fade_in,
    attach_smooth_motion,
    get_palette,
    is_reduced_motion_enabled,
)
from .relay_client import test_helper_connection_detailed
from .ui_state import (
    LogStore,
    RingPhaseController,
    TrafficSampler,
    format_latency_ms,
    format_speed_mbps,
)
from .autostart import (
    AUTOSTART_ARG,
    disable_autostart,
    enable_autostart,
    is_autostart_enabled,
    sync_autostart_path,
)
from .updater import (
    UpdateCheckResult,
    UpdateInfo,
    check_for_update_detailed,
    download_update_zip,
    stage_and_launch_windows_updater,
)

MUTEX_NAME = "Global\\QuicBrasletOpenSourceSingleInstance"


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


def _set_windows_titlebar_dark(hwnd: int, dark: bool) -> None:
    if sys.platform != "win32" or not hwnd:
        return
    try:
        val = ctypes.c_int(1 if dark else 0)
        dwmapi = ctypes.windll.dwmapi
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win11/Win10 20H1+), fallback 19
        res = dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(val), ctypes.sizeof(val))
        if res != 0:
            dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(val), ctypes.sizeof(val))
    except Exception:
        pass


class EngineSignals(QObject):
    log = pyqtSignal(int, str)
    ready = pyqtSignal(int, str)
    error = pyqtSignal(int, str)
    stop_done = pyqtSignal(int)
    update_checked = pyqtSignal(object, bool)


class UpdateDownloadDialog(QDialog):
    progress_sig = pyqtSignal(int, int)
    done_sig = pyqtSignal(bool, str)

    def __init__(self, info: UpdateInfo, pal: ThemePalette, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.info = info
        self.setWindowTitle(f"Обновление v{info.version}")
        self.setFixedWidth(360)
        self.setModal(True)
        self.setStyleSheet(
            f"QDialog {{ background-color: {pal.surface}; color: {pal.text}; font-family: 'Segoe UI', sans-serif; }}"
            f"QLabel {{ color: {pal.text}; font-size: 12.5px; }}"
            f"QProgressBar {{ background: {pal.border}; border: none; border-radius: 6px; height: 12px; }}"
            f"QProgressBar::chunk {{ background: {pal.accent}; border-radius: 6px; }}"
        )
        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(10)

        self.lbl = QLabel(f"Загружаю v{info.version}...")
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        lay.addWidget(self.lbl)
        lay.addWidget(self.bar)

        self.progress_sig.connect(self._on_progress)
        self.done_sig.connect(self._on_done)
        animate_dialog_fade_in(self)
        threading.Thread(target=self._worker, daemon=True, name="upd-dl").start()

    def _worker(self) -> None:
        try:
            zpath = download_update_zip(
                self.info,
                progress_cb=lambda got, tot: self.progress_sig.emit(int(got), int(tot)),
            )
            self.done_sig.emit(True, str(zpath))
        except Exception as e:
            self.done_sig.emit(False, str(e))

    def _on_progress(self, got: int, total: int) -> None:
        if total > 0:
            pct = max(0, min(100, int(got * 100 / total)))
            self.bar.setRange(0, 100)
            self.bar.setValue(pct)
            self.lbl.setText(f"{got / 1_048_576:.1f} / {total / 1_048_576:.1f} МБ ({pct}%)")
        else:
            self.bar.setRange(0, 0)
            self.lbl.setText(f"Загружено {got / 1_048_576:.1f} МБ...")

    def _on_done(self, ok: bool, payload: str) -> None:
        self.downloaded_path = payload if ok else ""
        self.error_msg = "" if ok else payload
        self.accept() if ok else self.reject()


class QuicBrasletWindow(QMainWindow):
    def __init__(self, probe_fn: Any = test_helper_connection_detailed, autostart_launch: bool = False) -> None:
        super().__init__()
        self._probe_fn = probe_fn
        self._autostart_launch = autostart_launch
        # Allow tests to monkeypatch load_config cleanly while also surfacing corrupt-file errors when unpatched
        if load_config is _ORIG_LOAD_CONFIG:
            self.cfg, self._config_load_error = load_config_detailed()
            if sys.platform == "win32":
                real_auto = is_autostart_enabled()
                self.cfg.autostart = real_auto
                if real_auto and is_windows_admin():
                    threading.Thread(
                        target=lambda: sync_autostart_path(True),
                        daemon=True,
                        name="autostart-sync",
                    ).start()
        else:
            self.cfg = load_config()
            self._config_load_error = ""

        self.palette = get_palette(self.cfg.theme, self.cfg.ring_color)
        self.phase_ctrl = RingPhaseController(period_s=float(self.cfg.ring_period_s))
        self.traffic_sampler = TrafficSampler(window_seconds=30)
        self.log_store = LogStore(max_entries=1000)

        self.engine: BrasletEngine | None = None
        self._engine_gen = 0
        self._stop_gen = 0
        self._stop_in_flight = False
        self._stop_thread: threading.Thread | None = None
        self._pending_start_cb: Any = None
        self.state = "off"  # "off" | "connecting" | "connected" | "reconnecting" | "error"
        self.active_mode = self.cfg.mode  # actual mode of running session
        self.running_profile_id: str | None = None
        self.running_profile_name: str = ""
        self._prev_working_profile_id: str | None = None
        self._prev_working_mode: str | None = None
        self._last_error_text = ""
        self._last_latency_ms: int | None = None
        self._started_monotonic: float = 0.0
        self._pending_update: UpdateInfo | None = None
        self._update_check_in_flight = False
        self._quitting = False

        self.sig = EngineSignals()
        self.sig.log.connect(self._on_engine_log)
        self.sig.ready.connect(self._on_engine_ready)
        self.sig.error.connect(self._on_engine_error)
        self.sig.stop_done.connect(self._on_stop_done)
        self.sig.update_checked.connect(self._on_update_checked)

        self.setWindowTitle(APP_TITLE)
        self.setWindowIcon(make_qicon("idle"))
        self.setMinimumSize(360, 480)
        self.resize(394, 520)

        # Monotonic 30 FPS ring ticker (auto-paused when hidden/minimized/reduced-motion)
        self._ring_timer = QTimer(self)
        self._ring_timer.setInterval(33)
        self._ring_timer.timeout.connect(self._on_ring_tick)

        # Separate 1-second telemetry & uptime ticker (NEVER touches ring phase!)
        self._stat_timer = QTimer(self)
        self._stat_timer.setInterval(1000)
        self._stat_timer.timeout.connect(self._refresh_stats)

        self._build_ui()
        self._build_tray()
        self._apply_theme_and_sync(animate_ring=False)

        if self._config_load_error:
            self._append_log(f"[ОШИБКА] {self._config_load_error}", category="error")
            self._show_toast("Ошибка чтения settings.json", force=True)

        self._stat_timer.start()

        # Startup silent update check
        QTimer.singleShot(2500, lambda: self._check_updates_async(manual=False))
        if self._autostart_launch and is_windows_admin():
            QTimer.singleShot(800, self._start_engine)
        self._sync_ring_timer()

    # ---------------- UI Construction ----------------

    def _build_ui(self) -> None:
        self._root = QWidget()
        self._root.setObjectName("Root")
        self._root.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setCentralWidget(self._root)

        main = QVBoxLayout(self._root)
        main.setContentsMargins(18, 16, 18, 14)
        main.setSpacing(10)

        # Header: App Title + optional DEV badge + 3 icon buttons (Theme, Console, Settings)
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        self.lbl_title = QLabel(APP_TITLE)
        self.lbl_dev = QLabel("DEV")
        self.lbl_dev.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_dev.setFixedHeight(20)
        self.lbl_dev.setVisible(self.cfg.debug_mode)

        self.btn_theme = IconBoxButton("sun" if self.palette.dark else "moon", size=36)
        self.btn_theme.setToolTip("Сменить тему")
        self.btn_theme.setAccessibleName("Сменить тему")
        self.btn_theme.clicked.connect(self._toggle_theme)

        self.btn_console = IconBoxButton("terminal", size=36)
        self.btn_console.setToolTip("Консоль")
        self.btn_console.setAccessibleName("Открыть консоль")
        self.btn_console.clicked.connect(self.open_console)

        self.btn_settings = IconBoxButton("sliders", size=36)
        self.btn_settings.setToolTip("Настройки")
        self.btn_settings.setAccessibleName("Открыть настройки")
        self.btn_settings.clicked.connect(self.open_settings_menu)

        hdr.addWidget(self.lbl_title)
        hdr.addWidget(self.lbl_dev)
        hdr.addStretch(1)
        hdr.addWidget(self.btn_theme)
        hdr.addWidget(self.btn_console)
        hdr.addWidget(self.btn_settings)
        main.addLayout(hdr)

        # Compact Update Banner (hidden until release available)
        self.update_banner = QFrame()
        self.update_banner.hide()
        ub = QHBoxLayout(self.update_banner)
        ub.setContentsMargins(12, 7, 10, 7)
        ub.setSpacing(8)
        self.lbl_update = QLabel("")
        self.btn_upd_now = QPushButton("Обновить")
        self.btn_upd_now.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_upd_now.clicked.connect(self._prompt_install_pending_update)
        ub.addWidget(self.lbl_update, 1)
        ub.addWidget(self.btn_upd_now)
        main.addWidget(self.update_banner)

        main.addStretch(1)

        # Status Pill -> opens Servers
        self.btn_status_pill = StatusPillButton()
        self.btn_status_pill.clicked.connect(self.open_servers_direct)
        main.addWidget(self.btn_status_pill)

        # Hero Power Ring (~174px)
        ring_row = QHBoxLayout()
        ring_row.addStretch(1)
        self.btn_power = SwissRingButton(self.phase_ctrl, diameter=174, interactive=True)
        self.btn_power.clicked.connect(self.toggle_connection)
        ring_row.addWidget(self.btn_power)
        ring_row.addStretch(1)
        main.addLayout(ring_row)

        # Session Timer
        self.lbl_timer = QLabel("00:00:00")
        self.lbl_timer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        main.addWidget(self.lbl_timer)

        main.addStretch(1)

        # Mode Switcher ('Локальный' | 'Онлайн')
        self.mode_switch = SlidingModeSwitch()
        self.mode_switch.mode_changed.connect(self._select_mode)
        main.addWidget(self.mode_switch)

        # Bottom Metrics Row (clickable -> opens Session Stats)
        self.btn_metrics = QPushButton()
        self.btn_metrics.setFlat(True)
        self.btn_metrics.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_metrics.setFixedHeight(34)
        self.btn_metrics.setAccessibleName("Открыть статистику сеанса")
        self.btn_metrics.clicked.connect(self.open_stats)

        ml = QHBoxLayout(self.btn_metrics)
        ml.setContentsMargins(4, 2, 4, 2)
        ml.setSpacing(6)
        self.lbl_rx = QLabel("↓ —")
        self.lbl_rx.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.div_m1 = QFrame()
        self.div_m1.setFixedSize(1, 14)
        self.lbl_tx = QLabel("↑ —")
        self.lbl_tx.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.div_m2 = QFrame()
        self.div_m2.setFixedSize(1, 14)

        lat_wrap = QWidget()
        lw = QHBoxLayout(lat_wrap)
        lw.setContentsMargins(0, 0, 0, 0)
        lw.setSpacing(4)
        lw.addStretch(1)
        self._ico_bars = QLabel()
        self._ico_bars.setFixedSize(13, 13)
        self.lbl_lat = QLabel("—")
        self._ico_up = QLabel()
        self._ico_up.setFixedSize(11, 11)
        lw.addWidget(self._ico_bars)
        lw.addWidget(self.lbl_lat)
        lw.addWidget(self._ico_up)
        lw.addStretch(1)

        ml.addWidget(self.lbl_rx, 1)
        ml.addWidget(self.div_m1)
        ml.addWidget(self.lbl_tx, 1)
        ml.addWidget(self.div_m2)
        ml.addWidget(lat_wrap, 1)
        main.addWidget(self.btn_metrics)

        # Compact fallback stats button when user hides metrics in "Главный экран"
        self.btn_stats_compact = QPushButton("Статистика сеанса  ^")
        self.btn_stats_compact.setFlat(True)
        self.btn_stats_compact.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_stats_compact.setFixedHeight(30)
        self.btn_stats_compact.clicked.connect(self.open_stats)
        self.btn_stats_compact.hide()
        main.addWidget(self.btn_stats_compact)

        # Overlay Sheet + Toast (children of central widget so they float above cleanly)
        self.sheet = SheetOverlay(self._root)
        self.sheet.closed.connect(self._on_sheet_closed)
        self.sheet.page_changed.connect(self._on_sheet_page_changed)
        self.toast = ToastOverlay(self._root)
        self._root.setFocus()

    def _build_tray(self) -> None:
        self.tray_popup = TrayPopupWidget()
        self.tray_popup.toggle_clicked.connect(self.toggle_connection)
        self.tray_popup.mode_selected.connect(self._select_mode)
        self.tray_popup.open_clicked.connect(self._restore_from_tray)
        self.tray_popup.updates_clicked.connect(lambda: self._check_updates_async(manual=True))
        self.tray_popup.quit_clicked.connect(self.quit_app)

        self.tray: QSystemTrayIcon | None = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(make_qicon("idle"), self)
        self.tray.setToolTip(f"{APP_TITLE} v{APP_VERSION}")

        menu = QMenu()
        self.act_open = QAction("Открыть окно", self)
        self.act_open.triggered.connect(self._restore_from_tray)
        self.act_toggle = QAction("Подключить", self)
        self.act_toggle.triggered.connect(self.toggle_connection)
        self.act_local = QAction("Режим: Локальный", self)
        self.act_local.setCheckable(True)
        self.act_local.triggered.connect(lambda: self._select_mode("local"))
        self.act_online = QAction("Режим: Онлайн", self)
        self.act_online.setCheckable(True)
        self.act_online.triggered.connect(lambda: self._select_mode("online"))
        self.act_upd = QAction("Проверить обновления", self)
        self.act_upd.triggered.connect(lambda: self._check_updates_async(manual=True))
        self.act_quit = QAction("Выход", self)
        self.act_quit.triggered.connect(self.quit_app)

        menu.addAction(self.act_open)
        menu.addAction(self.act_toggle)
        menu.addSeparator()
        menu.addAction(self.act_local)
        menu.addAction(self.act_online)
        menu.addSeparator()
        menu.addAction(self.act_upd)
        menu.addAction(self.act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._restore_from_tray()
        elif reason == QSystemTrayIcon.ActivationReason.Trigger:
            self._show_tray_popup()

    def _show_tray_popup(self) -> None:
        self._sync_tray_state()
        self.tray_popup.adjustSize()
        pos = QCursor.pos()
        screen = QApplication.screenAt(pos) or QApplication.primaryScreen()
        if screen is not None:
            ag = screen.availableGeometry()
            x = min(max(ag.left() + 8, pos.x() - self.tray_popup.width() // 2), ag.right() - self.tray_popup.width() - 8)
            y = ag.bottom() - self.tray_popup.height() - 10
            self.tray_popup.show_animated(QPoint(x, y))
        else:
            self.tray_popup.show()
        self.tray_popup.raise_()
        self.tray_popup.activateWindow()

    def _restore_from_tray(self) -> None:
        self.tray_popup.hide()
        self.showNormal()
        self.raise_()
        self.activateWindow()
        self.phase_ctrl.resume()
        self._sync_ring_timer()
        if not self._stat_timer.isActive():
            self._stat_timer.start()

    # ---------------- Window Events & Ring Clock ----------------

    def resizeEvent(self, event: object) -> None:
        super().resizeEvent(event)  # type: ignore[arg-type]
        if self.sheet.isVisible():
            self.sheet.sync_geometry()
        if self.toast.isVisible():
            self.toast.sync_geometry()

    def keyPressEvent(self, event: QKeyEvent | None) -> None:
        if event is not None and event.key() == Qt.Key.Key_Escape and self.sheet.isVisible():
            self.sheet.request_back()
            event.accept()
            return
        super().keyPressEvent(event)

    def changeEvent(self, event: QEvent | None) -> None:
        if event is not None and event.type() == QEvent.Type.WindowStateChange:
            if self.isMinimized():
                self.phase_ctrl.pause()
                self._sync_ring_timer()
            else:
                self.phase_ctrl.resume()
                self._sync_ring_timer()
        super().changeEvent(event)

    def hideEvent(self, event: object) -> None:
        self.phase_ctrl.pause()
        self._sync_ring_timer()
        super().hideEvent(event)  # type: ignore[arg-type]

    def showEvent(self, event: object) -> None:
        super().showEvent(event)  # type: ignore[arg-type]
        _set_windows_titlebar_dark(int(self.winId()), self.palette.dark)
        self.phase_ctrl.resume()
        self._sync_ring_timer()

    def closeEvent(self, event: QCloseEvent | None) -> None:
        if self._quitting or self.state == "off" or self.tray is None:
            self.quit_app()
            if event:
                event.accept()
            return
        if event:
            event.ignore()
        self.hide()
        if self._stat_timer.isActive():
            self._stat_timer.stop()
        if self.tray and self.tray.isVisible():
            self.tray.showMessage(
                APP_TITLE,
                "Работает в фоне. Нажми на значок в трее, чтобы управлять подключением.",
                QSystemTrayIcon.MessageIcon.Information,
                2200,
            )

    def _sync_ring_timer(self) -> None:
        cur_page = self.sheet.current_page() if hasattr(self, "sheet") else None
        should_run = (
            self.isVisible()
            and not self.isMinimized()
            and self.cfg.ring_animate
            and not is_reduced_motion_enabled()
            and (self.state != "off" or isinstance(cur_page, RingSettingsPanel))
        )
        if should_run:
            if not self._ring_timer.isActive():
                self.phase_ctrl.resume()
                self._ring_timer.start()
        else:
            if self._ring_timer.isActive():
                self._ring_timer.stop()
                self.phase_ctrl.pause()

    def _on_ring_tick(self) -> None:
        self.phase_ctrl.tick()
        self.btn_power.update()
        cur = self.sheet.current_page()
        if isinstance(cur, RingSettingsPanel):
            cur.preview_ring.update()

    # ---------------- Theme, Status & Sync ----------------

    def _apply_theme_and_sync(self, animate_ring: bool = True) -> None:
        pal = get_palette(self.cfg.theme, self.cfg.ring_color)
        self.palette = pal
        self._root.setStyleSheet(
            f"QWidget#Root {{ background-color: {pal.bg}; color: {pal.text}; font-family: 'Segoe UI', sans-serif; }}"
        )
        if self.isVisible():
            _set_windows_titlebar_dark(int(self.winId()), pal.dark)

        self.lbl_title.setStyleSheet(f"color: {pal.text}; font-size: 18px; font-weight: 800; background: transparent;")
        self.lbl_dev.setStyleSheet(
            f"color: {pal.warn}; background: {pal.surface_alt}; border: 1px solid {pal.warn}; "
            f"border-radius: 6px; padding: 0 6px; font-size: 10px; font-weight: 800;"
        )
        self.lbl_dev.setVisible(self.cfg.debug_mode)

        self.btn_theme.set_kind("sun" if pal.dark else "moon")
        self.btn_theme.set_palette(pal)
        self.btn_console.set_palette(pal, active=isinstance(self.sheet.current_page(), ConsolePanel))
        self.btn_settings.set_palette(
            pal,
            active=(self.sheet.isVisible() and not isinstance(self.sheet.current_page(), (ConsolePanel, StatsPanel))),
        )

        self.update_banner.setStyleSheet(
            f"QFrame {{ background-color: {pal.surface}; border: 1px solid {pal.accent}; border-radius: 12px; }}"
        )
        self.lbl_update.setStyleSheet(f"color: {pal.accent}; font-size: 12px; font-weight: 700; background: transparent;")
        self.btn_upd_now.setStyleSheet(
            f"QPushButton {{ background-color: {pal.primary_bg}; color: {pal.primary_text}; border: none; "
            f"border-radius: 8px; padding: 4px 10px; font-size: 11.5px; font-weight: 700; }}"
        )
        attach_smooth_motion(self.btn_upd_now, radius=8.0, dark=pal.dark)

        self.btn_power.apply_appearance(
            self.state, pal, self.cfg.ring_width, self.cfg.ring_animate, self.cfg.ring_glow, animate_color=animate_ring
        )

        timer_col = (
            pal.accent if self.state == "connected"
            else pal.warn if self.state in ("connecting", "reconnecting")
            else pal.danger if self.state == "error"
            else pal.muted
        )
        self.lbl_timer.setStyleSheet(
            f"color: {timer_col}; font-family: 'Cascadia Code', Consolas, monospace; font-size: 18px; font-weight: 700; background: transparent;"
        )
        self.lbl_timer.setVisible(self.cfg.show_timer)

        self.mode_switch.set_palette(pal)
        self.mode_switch.set_mode(self.cfg.mode, animate=animate_ring)

        m_style = f"color: {pal.text}; font-family: 'Cascadia Code', Consolas, monospace; font-size: 12px; font-weight: 700; background: transparent;"
        self.lbl_rx.setStyleSheet(m_style)
        self.lbl_tx.setStyleSheet(m_style)
        self.lbl_lat.setStyleSheet(m_style)
        self.div_m1.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self.div_m2.setStyleSheet(f"background-color: {pal.divider}; border: none;")
        self._ico_bars.setPixmap(_icon_pixmap("bars", 13, pal.muted, stroke=1.6))
        self._ico_up.setPixmap(_icon_pixmap("chevron_up", 11, pal.muted, stroke=1.7))
        self.btn_metrics.setStyleSheet(
            f"QPushButton {{ background: transparent; border: none; border-radius: 10px; }}"
        )
        attach_smooth_motion(self.btn_metrics, radius=10.0, dark=pal.dark)
        self.btn_stats_compact.setStyleSheet(
            f"QPushButton {{ background-color: {pal.surface}; color: {pal.muted}; border: 1px solid {pal.border}; border-radius: 10px; font-size: 12px; font-weight: 600; }}"
            f"QPushButton:hover {{ color: {pal.text}; }}"
        )
        attach_smooth_motion(self.btn_stats_compact, radius=10.0, dark=pal.dark)
        self.btn_metrics.setVisible(self.cfg.show_metrics)
        self.btn_stats_compact.setVisible(not self.cfg.show_metrics)

        self.sheet.set_palette(pal)
        self.toast.set_palette(pal)
        self._sync_status_pill()
        self._sync_tray_state()
        self._sync_ring_timer()

    def _status_summary(self) -> tuple[str, str, str, str]:
        """Return (dot_hex, short_status_word, target_label, tooltip)."""
        pal = self.palette
        saved_prof = self.cfg.active_profile()
        if self.state == "connected":
            dot = pal.accent
            word = "Подключено"
            if self.active_mode == "local":
                target = "Локально"
                tip = "Активен локальный режим (без серверов)"
            else:
                target = self.running_profile_name or saved_prof.name
                if self.running_profile_id and self.running_profile_id != saved_prof.id:
                    tip = f"В сеансе: {target}\nВыбран для следующего запуска: {saved_prof.name}"
                else:
                    tip = f"Подключено через профиль: {target}"
        elif self.state == "connecting":
            dot = pal.warn
            word = "Подключение"
            target = "Локально" if self.cfg.mode == "local" else saved_prof.name
            tip = f"Подключение ({target}). Нажми на кольцо для отмены."
        elif self.state == "reconnecting":
            dot = pal.warn
            word = "Переподключение"
            target = "Локально" if self.cfg.mode == "local" else saved_prof.name
            tip = f"Переподключение ({target})"
        elif self.state == "error":
            dot = pal.danger
            word = "Ошибка"
            target = "Локально" if self.cfg.mode == "local" else saved_prof.name
            tip = self._last_error_text or "Ошибка подключения"
        else:
            dot = pal.muted
            word = "Отключено"
            target = "Локально" if self.cfg.mode == "local" else saved_prof.name
            tip = f"Готово к запуску ({target}). Нажми, чтобы выбрать сервер."
        return dot, word, target, tip

    def _sync_status_pill(self) -> None:
        dot, word, target, tip = self._status_summary()
        self.btn_status_pill.set_status(dot, f"{word} · {target}", tip, self.palette)

    def _sync_tray_state(self) -> None:
        _, word, target, _ = self._status_summary()
        uptime_txt = self.lbl_timer.text()
        self.tray_popup.update_state(
            self.palette,
            self.state,
            f"{word} · {target}",
            self.cfg.mode,
            uptime_txt,
            self._last_latency_ms if self.state == "connected" else None,
        )
        if self.tray is None:
            return
        icon_mode = "local" if (self.state == "connected" and self.active_mode == "local") else (
            "online" if self.state == "connected" else "idle"
        )
        self.tray.setIcon(make_qicon(icon_mode))
        self.setWindowIcon(make_qicon(icon_mode))
        self.tray.setToolTip(f"{APP_TITLE}: {word} ({target})")
        self.act_toggle.setText("Отключить" if self.state in ("connected", "connecting", "reconnecting") else "Подключить")
        self.act_local.setChecked(self.cfg.mode == "local")
        self.act_online.setChecked(self.cfg.mode == "online")

    def _show_toast(self, message: str, force: bool = False) -> None:
        if not force and not self.isVisible():
            return
        self.toast.show_toast(message, duration_ms=2300)

    def _append_log(self, msg: str, category: str | None = None) -> None:
        self.log_store.append(msg, category=category, secrets=self.cfg.all_custom_secrets())
        cur = self.sheet.current_page()
        if isinstance(cur, ConsolePanel):
            cur.reload_entries(preserve_scroll=True)

    # ---------------- Connection State Machine ----------------

    def _save_cfg(self) -> None:
        try:
            save_config(self.cfg)
        except Exception as e:
            self._append_log(f"[ОШИБКА] Не удалось сохранить настройки: {e}", category="error")
            self._show_toast("Ошибка сохранения настроек", force=True)

    def _toggle_theme(self) -> None:
        self.cfg.theme = "light" if self.cfg.theme == "dark" else "dark"
        self._save_cfg()
        self._apply_theme_and_sync(animate_ring=False)
        self.btn_theme.spin_once(-90.0)

    def _select_mode(self, mode: str) -> None:
        norm = "online" if mode == "online" else "local"
        if self.cfg.mode == norm:
            return
        self.cfg.mode = norm
        self._save_cfg()
        self.mode_switch.set_mode(norm, animate=True)
        self._sync_status_pill()
        self._sync_tray_state()
        if self.cfg.notify_mode_change:
            self._show_toast(f"Режим: {'Онлайн' if norm == 'online' else 'Локальный'}")

        if self.state in ("connected", "connecting", "reconnecting"):
            if norm == "online" and not self.cfg.has_online_server():
                self._stop_engine(blocking=False)
                self.open_servers_direct()
                return
            self._reconnect_current()

    def toggle_connection(self) -> None:
        if self.state in ("off", "error"):
            self._start_engine()
        else:
            was_connecting = self.state in ("connecting", "reconnecting")
            self._stop_engine(blocking=False)
            if self.cfg.notify_disconnect:
                self._show_toast("Подключение отменено" if was_connecting else "Отключено")

    def _reconnect_current(self) -> None:
        self.state = "reconnecting"
        self._apply_theme_and_sync(animate_ring=True)
        self._stop_engine(blocking=False, on_done=self._start_engine)

    def _start_engine(self) -> None:
        if self.cfg.mode == "online" and not self.cfg.has_online_server():
            self._last_error_text = "Профиль сервера не настроен."
            self.state = "error"
            self._apply_theme_and_sync(animate_ring=True)
            self.open_servers_direct()
            return
        if not is_windows_admin():
            QMessageBox.warning(
                self,
                "Нужны права администратора",
                "Для запуска WinDivert требуется запуск от имени администратора.",
            )
            return
        if self._stop_in_flight:
            # Wait for in-flight async stop to finish before binding WinDivert / loopback ports
            self._pending_start_cb = self._start_engine
            if self.state != "reconnecting":
                self.state = "connecting"
            self._apply_theme_and_sync(animate_ring=True)
            return

        self._engine_gen += 1
        gen = self._engine_gen
        self._pending_start_cb = None
        self._last_error_text = ""
        self._last_latency_ms = None
        self._started_monotonic = 0.0
        self.traffic_sampler.reset()
        if self.state != "reconnecting":
            self.state = "connecting"
        self.active_mode = self.cfg.mode
        prof = self.cfg.active_profile()
        self.running_profile_id = prof.id if self.cfg.mode == "online" else None
        self.running_profile_name = prof.name if self.cfg.mode == "online" else "Локально"
        self._apply_theme_and_sync(animate_ring=True)

        snap = copy.deepcopy(self.cfg)
        self._append_log(
            f"Подключение · {'Онлайн (' + prof.name + ')' if snap.mode == 'online' else 'Локальный'}",
            category="info",
        )
        eng = BrasletEngine(snap, log_cb=lambda m, g=gen: self.sig.log.emit(g, m))
        self.engine = eng
        eng.start_background(
            on_ready=lambda g=gen, m=snap.mode: self.sig.ready.emit(g, m),
            on_error=lambda err, g=gen: self.sig.error.emit(g, err),
        )

    def _stop_engine(self, blocking: bool = False, on_done: Any = None) -> None:
        self._engine_gen += 1
        eng = self.engine
        self.engine = None
        self._pending_start_cb = on_done
        self._started_monotonic = 0.0
        self._last_latency_ms = None
        self.running_profile_id = None
        self.running_profile_name = ""
        if on_done is None:
            self.state = "off"
            self.lbl_timer.setText("00:00:00")
            self.lbl_rx.setText("↓ —")
            self.lbl_tx.setText("↑ —")
            self.lbl_lat.setText("—")
            self.traffic_sampler.reset()
            self._apply_theme_and_sync(animate_ring=True)

        if eng is None:
            if blocking:
                prev_t = self._stop_thread
                if prev_t is not None and prev_t.is_alive():
                    prev_t.join(timeout=5.0)
                self._stop_in_flight = False
                self._stop_thread = None
                cb = self._pending_start_cb
                self._pending_start_cb = None
                if cb is not None:
                    cb()
                return
            if self._stop_in_flight:
                # Keep pending callback queued until active background stop completes
                return
            cb = self._pending_start_cb
            self._pending_start_cb = None
            if cb is not None:
                cb()
            return

        if blocking:
            prev_t = self._stop_thread
            if prev_t is not None and prev_t.is_alive():
                prev_t.join(timeout=5.0)
            self._stop_in_flight = False
            self._stop_thread = None
            try:
                eng.stop()
            except Exception:
                pass
            cb = self._pending_start_cb
            self._pending_start_cb = None
            if cb is not None:
                cb()
            return

        prev_t = self._stop_thread
        self._stop_gen += 1
        sgen = self._stop_gen
        self._stop_in_flight = True

        def _bg_stop() -> None:
            if prev_t is not None and prev_t.is_alive():
                prev_t.join(timeout=5.0)
            try:
                eng.stop()
            except Exception:
                pass
            self.sig.stop_done.emit(sgen)

        t = threading.Thread(target=_bg_stop, daemon=True, name="engine-stop")
        self._stop_thread = t
        t.start()

    def _on_stop_done(self, sgen: int) -> None:
        if sgen != self._stop_gen:
            return
        self._stop_in_flight = False
        self._stop_thread = None
        cb = self._pending_start_cb
        self._pending_start_cb = None
        if cb is not None:
            cb()

    def _on_engine_log(self, gen: int, msg: str) -> None:
        if gen != self._engine_gen:
            return
        self._append_log(msg)

    def _on_engine_ready(self, gen: int, mode: str) -> None:
        if gen != self._engine_gen:
            return
        self.state = "connected"
        self.active_mode = mode
        self._started_monotonic = time.monotonic()
        if mode == "online":
            self._prev_working_profile_id = self.running_profile_id
            self._prev_working_mode = "online"
        else:
            self._prev_working_mode = "local"
        self._append_log(f"Подключено · {'Онлайн' if mode == 'online' else 'Локальный'}", category="success")
        if self.cfg.notify_connect:
            self._show_toast(f"Подключено · {self.running_profile_name or 'Локально'}")
        self._apply_theme_and_sync(animate_ring=True)
        self._refresh_stats()

    def _on_engine_error(self, gen: int, err: str) -> None:
        if gen != self._engine_gen:
            return
        prev_prof_id = self._prev_working_profile_id
        failed_prof_id = self.running_profile_id
        self.engine = None
        self.state = "error"
        self._started_monotonic = 0.0
        self._last_latency_ms = None
        self.running_profile_id = None
        self._last_error_text = err
        self._append_log(f"[ОШИБКА] {err}", category="error")
        self._apply_theme_and_sync(animate_ring=True)

        # Rollback failed Online profile switch to previous working configuration!
        if (
            self.cfg.mode == "online"
            and prev_prof_id
            and failed_prof_id
            and prev_prof_id != failed_prof_id
            and self.cfg.get_profile(prev_prof_id) is not None
        ):
            self.cfg.select_profile(prev_prof_id)
            self._save_cfg()
            self._apply_theme_and_sync(animate_ring=False)
            prev_name = self.cfg.active_profile().name
            ans = QMessageBox.question(
                self,
                "Ошибка применения профиля",
                f"Не удалось подключиться к новому профилю:\n{err}\n\n"
                f"Возвращена прежняя конфигурация («{prev_name}»). Восстановить сеанс?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._start_engine()
            return
        self._show_toast(f"Ошибка: {err[:70]}", force=True)

    # ---------------- Live 1s Telemetry ----------------

    def _refresh_stats(self) -> None:
        if self.state == "connected" and self.engine is not None:
            st = self.engine.get_stats()
            uptime_s = int(max(0.0, time.monotonic() - self._started_monotonic)) if self._started_monotonic > 0 else int(st.get("uptime_s", 0))
            uptime_str = format_uptime(uptime_s)
            self.lbl_timer.setText(uptime_str)

            lat = st.get("latency_ms")
            self._last_latency_ms = int(lat) if lat is not None else None
            sample = self.traffic_sampler.record(
                st.get("rx_bytes"),
                st.get("tx_bytes"),
                self._last_latency_ms,
            )
            self.lbl_rx.setText(f"↓ {format_speed_mbps(sample.rx_mbps)}")
            self.lbl_tx.setText(f"↑ {format_speed_mbps(sample.tx_mbps)}")
            self.lbl_lat.setText(format_latency_ms(self._last_latency_ms))

            cur_stats = self.sheet.current_page()
            if isinstance(cur_stats, StatsPanel):
                bridge_lbl = "EU-мост" if (self.active_mode == "online" and self.cfg.is_using_public_helper()) else "Мост"
                bridge_val = int(st.get("bridge_bytes", 0)) if self.active_mode == "online" else None
                cur_stats.update_data(
                    samples=self.traffic_sampler.samples,
                    mode_text="Онлайн" if self.active_mode == "online" else "Локальный",
                    uptime_text=uptime_str,
                    bypass_count=int(st.get("local_tcp_splits", 0)),
                    bridge_label=bridge_lbl,
                    bridge_bytes=bridge_val,
                    latency_ms=self._last_latency_ms,
                    scope_label=str(st.get("traffic_scope", "")),
                )
        else:
            if self.state == "off":
                self.lbl_timer.setText("00:00:00")
            elif self.state in ("connecting", "reconnecting"):
                self.lbl_timer.setText("...")
            self.lbl_rx.setText("↓ —")
            self.lbl_tx.setText("↑ —")
            self.lbl_lat.setText("—")
            cur_stats = self.sheet.current_page()
            if isinstance(cur_stats, StatsPanel):
                cur_stats.update_data(
                    samples=self.traffic_sampler.samples,
                    mode_text="Онлайн" if self.cfg.mode == "online" else "Локальный",
                    uptime_text=self.lbl_timer.text(),
                    bypass_count=0,
                    bridge_label="EU-мост" if self.cfg.is_using_public_helper() else "Мост",
                    bridge_bytes=None,
                    latency_ms=None,
                    scope_label="Не подключено",
                )
        self._sync_tray_state()

    # ---------------- Overlay Panels Navigation ----------------

    def _on_sheet_closed(self) -> None:
        self._apply_theme_and_sync(animate_ring=False)

    def _on_sheet_page_changed(self) -> None:
        self._sync_ring_timer()

    def open_settings_menu(self) -> None:
        menu = SettingsMenuPanel(self.cfg, self.palette, on_select=self._open_settings_section)
        self.sheet.open_root(menu)
        self._apply_theme_and_sync(animate_ring=False)

    def open_servers_direct(self) -> None:
        panel = self._make_servers_panel(show_back=False)
        self.sheet.open_root(panel)
        self._apply_theme_and_sync(animate_ring=False)

    def _open_settings_section(self, key: str) -> None:
        if key == "servers":
            self.sheet.push_page(self._make_servers_panel(show_back=True))
        elif key == "services":
            self.sheet.push_page(ServicesPanel(self.cfg, self.palette, on_saved=self._on_services_saved))
        elif key == "ring":
            rp = RingSettingsPanel(self.cfg, self.palette, self.phase_ctrl, on_changed=self._on_ring_changed)
            self.sheet.push_page(rp)
            self._sync_ring_timer()
        elif key == "display":
            self.sheet.push_page(DisplaySettingsPanel(self.cfg, self.palette, on_changed=self._on_display_changed))
        elif key == "alerts":
            self.sheet.push_page(
                NotificationsSettingsPanel(
                    self.cfg,
                    self.palette,
                    on_changed=self._on_notifications_changed,
                    on_test_toast=lambda: self._show_toast(f"Проверка · {APP_TITLE}", force=True),
                )
            )
        elif key == "about":
            self.sheet.push_page(
                AboutPanel(
                    self.cfg,
                    self.palette,
                    on_check_updates=lambda: self._check_updates_async(manual=True),
                    on_debug_toggled=self._on_debug_toggled,
                )
            )

    def _make_servers_panel(self, show_back: bool) -> ServersPanel:
        p = ServersPanel(
            cfg=self.cfg,
            pal=self.palette,
            running_profile_id=self.running_profile_id if self.state == "connected" else None,
            on_add=lambda: self._open_profile_editor(None),
            on_edit=self._open_profile_editor,
            on_apply=self._apply_server_profile,
            on_import=self._on_profile_imported,
            probe_fn=self._probe_fn,
        )
        p.show_back = show_back
        return p

    def _on_profile_imported(self, prof: ServerProfile) -> None:
        existing = next(
            (p for p in self.cfg.profiles if not p.builtin and p.eu_endpoint.lower() == prof.eu_endpoint.lower()),
            None,
        )
        if existing is not None:
            prof.id = existing.id
        self.cfg.upsert_profile(prof)
        self.cfg.select_profile(prof.id)
        self._save_cfg()
        if isinstance(self.sheet.current_page(), ServersPanel):
            was_back = self.sheet.current_page().show_back  # type: ignore[union-attr]
            self.sheet.replace_top(self._make_servers_panel(show_back=was_back))
        self._apply_theme_and_sync(animate_ring=False)
        self._show_toast(f"Сервер «{prof.name}» добавлен", force=True)

    def _open_profile_editor(self, profile_id: str | None) -> None:
        prof = self.cfg.get_profile(profile_id) if profile_id else None
        if prof is not None and prof.builtin:
            return
        ed = ProfileEditorPanel(
            cfg=self.cfg,
            pal=self.palette,
            editing_profile=prof,
            on_saved=self._on_profile_saved,
            on_deleted=self._on_profile_deleted,
            probe_fn=self._probe_fn,
        )
        self.sheet.push_page(ed)

    def _on_profile_saved(self, prof: ServerProfile) -> None:
        old = self.cfg.get_profile(prof.id)
        was_active_in_session = (self.state == "connected" and self.active_mode == "online" and self.running_profile_id == prof.id)
        network_fields_changed = old is not None and (
            old.eu_endpoint != prof.eu_endpoint
            or old.msk_endpoint != prof.msk_endpoint
            or old.token != prof.token
            or old.use_tls != prof.use_tls
            or old.server_spki_pin != prof.server_spki_pin
        )
        self.cfg.upsert_profile(prof)
        if was_active_in_session and not network_fields_changed:
            # Rename only -> update visible label without restarting the network!
            self.running_profile_name = prof.name
        self._save_cfg()
        self._show_toast(f"Профиль «{prof.name}» сохранён")
        # Return to refreshed ServersPanel
        self.sheet.request_back()
        if isinstance(self.sheet.current_page(), ServersPanel):
            was_back = self.sheet.current_page().show_back  # type: ignore[union-attr]
            self.sheet.replace_top(self._make_servers_panel(show_back=was_back))
        self._apply_theme_and_sync(animate_ring=False)

        if was_active_in_session and network_fields_changed:
            ans = QMessageBox.question(
                self,
                "Применить изменения",
                f"Параметры активного профиля «{prof.name}» изменены. Переподключиться сейчас?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._reconnect_current()

    def _on_profile_deleted(self, profile_id: str) -> None:
        was_running = (self.state == "connected" and self.active_mode == "online" and self.running_profile_id == profile_id)
        self.cfg.delete_profile(profile_id, fallback_profile_id=BUILTIN_EU_PROFILE_ID)
        self._save_cfg()
        self._show_toast("Профиль удалён")
        self.sheet.request_back()
        if isinstance(self.sheet.current_page(), ServersPanel):
            was_back = self.sheet.current_page().show_back  # type: ignore[union-attr]
            self.sheet.replace_top(self._make_servers_panel(show_back=was_back))
        self._apply_theme_and_sync(animate_ring=False)
        if was_running:
            ans = QMessageBox.question(
                self,
                "Активный профиль удалён",
                "Переподключиться через «Встроенный EU» сейчас?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._reconnect_current()

    def _apply_server_profile(self, profile_id: str) -> None:
        prof = self.cfg.get_profile(profile_id)
        if prof is None or not prof.is_valid():
            return
        if self.state == "connected" and self.active_mode == "online" and self.running_profile_id != profile_id:
            ans = QMessageBox.question(
                self,
                "Смена сервера",
                f"Сейчас активен онлайн-сеанс («{self.running_profile_name}»).\n"
                f"Переподключиться к профилю «{prof.name}»?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Yes,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            self._prev_working_profile_id = self.running_profile_id
            self.cfg.select_profile(profile_id)
            self._save_cfg()
            self.sheet.force_close(animate=True)
            self._reconnect_current()
            return

        self.cfg.select_profile(profile_id)
        self._save_cfg()
        self._show_toast(f"Выбран профиль «{prof.name}»")
        self.sheet.force_close(animate=True)
        self._apply_theme_and_sync(animate_ring=False)

    def _on_services_saved(self, patch: dict[str, Any]) -> None:
        if not self.cfg.update_active_profile_services(patch):
            self._show_toast("Настройки встроенного сервера нельзя изменить")
            return
        self._save_cfg()
        self._show_toast(f"Настройки профиля «{self.cfg.active_profile().name}» сохранены")
        self.sheet.request_back()
        if isinstance(self.sheet.current_page(), SettingsMenuPanel):
            self.sheet.replace_top(SettingsMenuPanel(self.cfg, self.palette, on_select=self._open_settings_section))
        self._apply_theme_and_sync(animate_ring=False)
        if self.state == "connected" and self.active_mode == "online":
            ans = QMessageBox.question(
                self,
                "Применить правила доменов",
                "Переподключить онлайн-сеанс для применения новых настроек профиля?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self._reconnect_current()

    def _on_ring_changed(self, patch: dict[str, Any]) -> None:
        if "ring_period_s" in patch:
            self.cfg.ring_period_s = max(10, min(100, int(patch["ring_period_s"])))
            # Smooth continuous speed update: commits elapsed dt with old period first!
            self.phase_ctrl.set_period(float(self.cfg.ring_period_s))
        if "ring_width" in patch:
            self.cfg.ring_width = max(1, min(6, int(patch["ring_width"])))
        if "ring_color" in patch:
            self.cfg.ring_color = str(patch["ring_color"])
        if "ring_animate" in patch:
            self.cfg.ring_animate = bool(patch["ring_animate"])
        if "ring_glow" in patch:
            self.cfg.ring_glow = bool(patch["ring_glow"])
        self._save_cfg()
        self._apply_theme_and_sync(animate_ring=False)

    def _on_display_changed(self, patch: dict[str, Any]) -> None:
        if "autostart" in patch:
            want = bool(patch["autostart"])
            if sys.platform == "win32" and load_config is _ORIG_LOAD_CONFIG:
                if want and not is_windows_admin():
                    cur = self.sheet.current_page()
                    if isinstance(cur, DisplaySettingsPanel):
                        cur.set_autostart_checked_silent(self.cfg.autostart)
                    self._show_toast("Для автозапуска без UAC запусти от администратора", force=True)
                    return
                ok, err = enable_autostart() if want else disable_autostart()
                if not ok:
                    cur = self.sheet.current_page()
                    if isinstance(cur, DisplaySettingsPanel):
                        cur.set_autostart_checked_silent(self.cfg.autostart)
                    self._show_toast(f"Ошибка автозапуска: {err[:55]}", force=True)
                    return
                self._show_toast("Автозапуск с Windows включён (в трей без UAC)" if want else "Автозапуск с Windows отключён")
            self.cfg.autostart = want
            self._save_cfg()
            return
        for k, v in patch.items():
            setattr(self.cfg, k, v)
        self._save_cfg()
        self._apply_theme_and_sync(animate_ring=False)

    def _on_notifications_changed(self, patch: dict[str, Any]) -> None:
        for k, v in patch.items():
            setattr(self.cfg, k, v)
        self._save_cfg()

    def _on_debug_toggled(self, on: bool) -> None:
        self.cfg.debug_mode = bool(on)
        self._save_cfg()
        self._apply_theme_and_sync(animate_ring=False)

    def open_console(self) -> None:
        cp = ConsolePanel(
            self.log_store,
            self.palette,
            on_copy=lambda m: self._show_toast(m, force=True),
            on_clear=self.log_store.clear,
        )
        self.sheet.open_root(cp)
        self._apply_theme_and_sync(animate_ring=False)

    def open_stats(self) -> None:
        sp = StatsPanel(self.palette, on_check_updates=lambda: self._check_updates_async(manual=True))
        self.sheet.open_root(sp)
        self._refresh_stats()
        self._apply_theme_and_sync(animate_ring=False)

    # ---------------- Auto-Update ----------------

    def _check_updates_async(self, manual: bool = False) -> None:
        if self._update_check_in_flight:
            if manual:
                self._show_toast("Проверка обновлений уже выполняется", force=True)
            return
        self._update_check_in_flight = True
        if manual:
            self._show_toast("Проверяю обновления...", force=True)

        def _worker() -> None:
            res = check_for_update_detailed(APP_VERSION)
            self.sig.update_checked.emit(res, manual)

        threading.Thread(target=_worker, daemon=True, name="upd-check").start()

    def _on_update_checked(self, res: object, manual: bool) -> None:
        self._update_check_in_flight = False
        if not isinstance(res, UpdateCheckResult):
            return
        if res.status == "available" and res.info is not None:
            self._pending_update = res.info
            self.lbl_update.setText(f"Доступна v{res.info.version}")
            self.update_banner.show()
            if manual:
                self._prompt_install_pending_update()
        elif res.status == "error":
            if manual:
                self._show_toast(f"Ошибка проверки: {res.error[:50]}", force=True)
        elif manual:
            self._show_toast(f"Актуальная версия v{APP_VERSION}", force=True)

    def _prompt_install_pending_update(self) -> None:
        info = self._pending_update
        if info is None:
            return
        if not getattr(sys, "frozen", False):
            ans = QMessageBox.question(
                self,
                f"Доступна v{info.version}",
                f"Открыть страницу релиза v{info.version} в браузере?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans == QMessageBox.StandardButton.Yes:
                webbrowser.open(info.html_url)
            return
        size_mb = f" ({info.zip_size / 1_048_576:.1f} МБ)" if info.zip_size > 0 else ""
        ans = QMessageBox.question(
            self,
            f"Обновление v{info.version}",
            f"Скачать и установить QuicBraslet v{info.version}{size_mb}?\n\n{info.notes[:450]}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        dlg = UpdateDownloadDialog(info, self.palette, self)
        ok = dlg.exec() == QDialog.DialogCode.Accepted
        zpath = getattr(dlg, "downloaded_path", "")
        err = getattr(dlg, "error_msg", "")
        dlg.deleteLater()
        if not ok or not zpath:
            QMessageBox.warning(self, "Ошибка загрузки", err or "Не удалось загрузить обновление.")
            return
        try:
            self._stop_engine(blocking=True)
            exe_path = Path(sys.executable).resolve()
            stage_and_launch_windows_updater(Path(zpath), exe_path.parent, exe_path)
            self.quit_app()
        except Exception as e:
            QMessageBox.warning(self, "Ошибка установки", str(e))

    def quit_app(self) -> None:
        self._quitting = True
        self._ring_timer.stop()
        self._stat_timer.stop()
        self._stop_engine(blocking=True)
        self.tray_popup.hide()
        if self.tray:
            self.tray.hide()
        QApplication.quit()


_ORIG_LOAD_CONFIG = load_config


def run_gui(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    autostart_launch = (AUTOSTART_ARG in args) or ("--minimized" in args)
    mutex = None
    if sys.platform == "win32":
        mutex = ctypes.windll.kernel32.CreateMutexW(None, False, MUTEX_NAME)
        if ctypes.windll.kernel32.GetLastError() == 183:
            return 0
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName(APP_TITLE)
    win = QuicBrasletWindow(autostart_launch=autostart_launch)
    if autostart_launch and win.tray is not None:
        win.hide()
    else:
        win.show()
    rc = app.exec()
    if mutex and sys.platform == "win32":
        ctypes.windll.kernel32.CloseHandle(mutex)
    return rc


main = run_gui


if __name__ == "__main__":
    raise SystemExit(run_gui())
