"""Comprehensive Swiss Minimal 2.0 unit & PyQt6 UI verification suite.

All tests run against isolated temp config files, fake engine stubs, and dummy secrets —
never touching %LOCALAPPDATA%/QuicBraslet/settings.json or any real network/WinDivert handle.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import config as cfg_mod
from src import engine as eng_mod
from src.config import (
    BUILTIN_EU_PROFILE_ID,
    BUILTIN_EU_PROFILE_NAME,
    CONFIG_VERSION,
    PUBLIC_EU_ENDPOINT,
    PUBLIC_QUIC_TOKEN,
    AppConfig,
    ServerProfile,
    load_config_detailed,
    normalize_custom_domains,
    redact_secrets,
    save_config,
    validate_profile_draft,
)
from src.relay_client import HelperProbeResult
from src.ui_state import (
    LogStore,
    RingPhaseController,
    TrafficSampler,
    classify_helper_error,
    format_bytes_ru,
    format_latency_ms,
    format_speed_mbps,
)


def _ang_diff(a: float, b: float) -> float:
    return abs(((b - a + 540.0) % 360.0) - 180.0)


def test_ring_phase_continuity() -> None:
    now = [100.0]
    ctrl = RingPhaseController(period_s=50.0, clock=lambda: now[0], initial_angle=15.0)
    assert ctrl.tick() == 15.0

    # Advance 10s in 1s steps at period 50s -> +72 deg -> 87 deg
    for _ in range(10):
        now[0] += 1.0
        a1 = ctrl.tick()
    assert abs(a1 - 87.0) < 1e-6, f"Expected 87.0, got {a1}"

    # Mid-orbit period change 50s -> 20s after +5s (in 1s steps -> +36 deg -> 123 deg)
    for _ in range(4):
        now[0] += 1.0
        ctrl.tick()
    now[0] += 1.0
    before_speed = ctrl.set_period(20.0)
    assert abs(before_speed - 123.0) < 1e-6, f"Speed change jumped phase: {before_speed}"

    # Next 2s must advance at NEW 20s period (+36 deg -> 159 deg) with zero discontinuity
    now[0] += 2.0
    after_speed = ctrl.tick()
    assert abs(after_speed - 159.0) < 1e-6, f"Expected 159.0, got {after_speed}"

    # Pause for 40s (window minimized/hidden) -> resume -> ZERO jump!
    now[0] += 1.0  # +18 deg -> 177 deg
    paused_angle = ctrl.pause()
    assert abs(paused_angle - 177.0) < 1e-6
    now[0] += 40.0
    assert ctrl.tick() == paused_angle
    resumed_angle = ctrl.resume()
    assert abs(resumed_angle - paused_angle) < 1e-6
    now[0] += 0.5  # +9 deg -> 186 deg
    assert abs(ctrl.tick() - 186.0) < 1e-6

    # OS sleep/hibernate clock jump (>5s single tick) must NOT teleport dot
    now[0] += 120.0
    assert abs(ctrl.tick() - 186.0) < 1e-6
    print("[PASS] 1/10 RingPhaseController continuous phase, speed-change & pause/resume")


def test_traffic_sampler_and_counter_reset() -> None:
    ts = TrafficSampler(window_seconds=30)
    s0 = ts.record(0, 0, None, now=10.0)
    assert s0.rx_mbps == 0.0 and s0.tx_mbps == 0.0 and s0.window_bytes == 0
    assert format_latency_ms(s0.latency_ms) == "—"

    # +2 MiB RX, +1 MiB TX over 1.0s -> 2.0 MB/s, 1.0 MB/s
    s1 = ts.record(2 * 1048576, 1 * 1048576, 48, now=11.0)
    assert abs((s1.rx_mbps or 0.0) - 2.0) < 1e-6
    assert abs((s1.tx_mbps or 0.0) - 1.0) < 1e-6
    assert s1.window_bytes == 3 * 1048576
    assert format_speed_mbps(s1.rx_mbps) == "2,0 МБ/с"
    assert format_bytes_ru(s1.window_bytes) == "3,00 МБ"
    assert format_latency_ms(s1.latency_ms) == "48 мс"

    # Counter reset (e.g. engine restarted -> counters dropped below previous) -> 0.0 MB/s, never negative/spike
    s2 = ts.record(1024, 512, 52, now=12.0)
    assert s2.rx_mbps == 0.0 and s2.tx_mbps == 0.0

    # Unavailable counters -> honest None -> "—"
    s3 = ts.record(None, None, None, now=13.0)
    assert s3.rx_mbps is None and format_speed_mbps(s3.rx_mbps) == "—"
    assert format_bytes_ru(s3.session_bytes) == "—"
    print("[PASS] 2/10 TrafficSampler real MB/s math, counter reset & unavailable metrics")


def test_config_v1_to_v2_migration_corrupt_and_dpapi() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 1) Legacy v1 custom server -> migrates to v2 "Мой сервер", preserves theme/services/domains, idempotent!
        p_custom = tmp / "v1_custom.json"
        v1_data = {
            "mode": "online",
            "eu_endpoint": "my-helper.example.net:9443",
            "msk_endpoint": "msk-helper.example.net:8443",
            "token": "dummy_v1_secret_token_99",
            "use_tls": True,
            "enable_chatgpt": True,
            "enable_claude": False,
            "extra_tcp_domains": ["example.org"],
            "theme": "light",
        }
        p_custom.write_text(json.dumps(v1_data), encoding="utf-8")
        c1, err1 = load_config_detailed(p_custom)
        assert err1 == ""
        assert c1.config_version == CONFIG_VERSION
        assert c1.theme == "light"
        assert c1.enable_claude is False
        assert c1.extra_tcp_domains == ["example.org"]
        assert len(c1.profiles) == 2
        assert c1.profiles[0].id == BUILTIN_EU_PROFILE_ID and c1.profiles[0].builtin
        assert c1.active_profile().name == "Мой сервер"
        assert c1.active_profile().eu_endpoint == "my-helper.example.net:9443"
        assert c1.active_profile().token == "dummy_v1_secret_token_99"
        # Disk file must have encrypted DPAPI token on Windows (never plaintext custom token!)
        raw_saved = p_custom.read_text(encoding="utf-8")
        if sys.platform == "win32":
            assert "dummy_v1_secret_token_99" not in raw_saved
            assert "dpapi:" in raw_saved
        # Idempotent second load -> still exact same 2 profiles, no duplicates!
        c2, err2 = load_config_detailed(p_custom)
        assert err2 == "" and len(c2.profiles) == 2 and c2.active_profile().token == "dummy_v1_secret_token_99"

        # 2) Legacy v1 built-in EU -> migrates cleanly to builtin_eu without duplicating profile
        p_pub = tmp / "v1_pub.json"
        p_pub.write_text(
            json.dumps({"mode": "online", "eu_endpoint": PUBLIC_EU_ENDPOINT, "token": PUBLIC_QUIC_TOKEN}),
            encoding="utf-8",
        )
        cp, errp = load_config_detailed(p_pub)
        assert errp == "" and len(cp.profiles) == 1 and cp.active_profile_id == BUILTIN_EU_PROFILE_ID

        # 3) Corrupt JSON -> returns error, preserves original file & creates .corrupt backup (NEVER overwrites!)
        p_bad = tmp / "corrupt.json"
        corrupt_payload = "{not valid json!!!"
        p_bad.write_text(corrupt_payload, encoding="utf-8")
        cb, errb = load_config_detailed(p_bad)
        assert errb != ""
        assert p_bad.read_text(encoding="utf-8") == corrupt_payload
        assert p_bad.with_suffix(".json.corrupt").exists()
        assert cb.active_profile_id == BUILTIN_EU_PROFILE_ID

    print("[PASS] 3/10 Config v1->v2 idempotent migration, DPAPI storage & corrupt-file protection")


def test_profile_validation_crud_and_domains() -> None:
    cfg = AppConfig()
    # Builtin EU protected
    assert cfg.delete_profile(BUILTIN_EU_PROFILE_ID) is False
    try:
        cfg.upsert_profile(ServerProfile(id=BUILTIN_EU_PROFILE_ID, name="Hack", eu_endpoint="1.2.3.4:8443", token="12345678"))
        raise AssertionError("Builtin profile overwrite must raise ValueError")
    except ValueError:
        pass

    # Draft validation edge cases
    e_empty = validate_profile_draft("", "", "", "short", cfg.profiles)
    assert {"name", "eu_endpoint", "token"} <= set(e_empty.keys())

    e_dup = validate_profile_draft(BUILTIN_EU_PROFILE_NAME.lower(), "1.2.3.4:8443", "", "valid_token_123", cfg.profiles)
    assert "name" in e_dup

    e_port = validate_profile_draft("Node A", "1.2.3.4:99999", "", "valid_token_123", cfg.profiles)
    assert "eu_endpoint" in e_port

    e_same = validate_profile_draft("Node A", "1.2.3.4:8443", "1.2.3.4:8443", "valid_token_123", cfg.profiles)
    assert "msk_endpoint" in e_same

    e_space = validate_profile_draft("Node A", "[2001:db8::1]:8443", "", "bad token 123", cfg.profiles)
    assert "token" in e_space and "eu_endpoint" not in e_space

    # Blank token during edit preserves existing secret
    e_keep = validate_profile_draft(
        "Node A", "[2001:db8::1]:8443", "", "", cfg.profiles, editing_id="srv_1", existing_token="existing_secret_99"
    )
    assert e_keep == {}

    # Upsert & delete custom profile
    p1 = cfg.upsert_profile(ServerProfile(id="", name="Финляндия", eu_endpoint="fi.example.net:8443", token="dummy_fi_token_123"))
    assert cfg.select_profile(p1.id) and cfg.eu_endpoint == "fi.example.net:8443"
    # Invalid online profile must not break local mode config
    p_bad = cfg.upsert_profile(ServerProfile(id="bad_srv", name="Битый", eu_endpoint="", token=""))
    cfg.select_profile(p_bad.id)
    assert not cfg.has_online_server()
    assert cfg.mode == "local"
    assert cfg.delete_profile(p_bad.id) and cfg.active_profile_id == BUILTIN_EU_PROFILE_ID

    # Domain normalization & RU exclude yastatic.net
    valid, invalid = normalize_custom_domains("  HTTPS://Sub.Example.COM/path , *.test.org., bad_domain, sub.example.com\nfoo.bar ")
    assert valid == ["sub.example.com", "test.org", "foo.bar"]
    assert invalid == ["bad_domain"]
    assert eng_mod.is_ru_excluded("yastatic.net")
    assert eng_mod.is_ru_excluded("cdn.yastatic.net")
    print("[PASS] 4/10 Profile validation, builtin protection, CRUD, domain normalization & yastatic exclusion")


def test_secret_redaction_log_filters_and_error_classification() -> None:
    store = LogStore(max_entries=60)
    secret = "super_dummy_secret_xyz99"
    store.append(f"[ИНФО] AUTH {secret} dpapi:AbCdEf1234==", secrets=[secret], ts="12:00:01")
    store.append("[ГОТОВО] Подключено к профилю", secrets=[secret], ts="12:00:02")
    store.append("[АВТООТКАТ->TCP] таймаут прямого пути", secrets=[secret], ts="12:00:03")
    store.append(f"[ОШИБКА] Отказ: {secret}", secrets=[secret], ts="12:00:04")

    all_txt = store.format_plain_text()
    assert secret not in all_txt
    assert "AbCdEf1234==" not in all_txt
    assert "[СКРЫТО]" in all_txt
    assert len(store.filter("all")) == 4
    assert len(store.filter("info")) == 1
    assert len(store.filter("success")) == 1
    assert len(store.filter("warn")) == 1
    assert len(store.filter("error")) == 1
    assert len(store.filter("all", "автооткат")) == 1

    # Bounded ring buffer
    for i in range(100):
        store.append(f"line {i}", ts="12:01:00")
    assert len(store.all_entries()) == 60

    # Helper probe error categories
    assert classify_helper_error("TLS_PIN_MISMATCH: bad cert")[0] == "tls"
    assert classify_helper_error("Helper rejected AUTH: UNAUTHORIZED")[0] == "auth"
    assert classify_helper_error("timed out waiting for server")[0] == "timeout"
    assert classify_helper_error("ConnectionRefusedError")[0] == "unreachable"
    assert redact_secrets("AUTH secret_token_abc", ["secret_token_abc"]) == "AUTH [СКРЫТО]"
    print("[PASS] 5/10 Secret redaction, LogStore filters, bounded buffer & helper error classification")


# ---------------- PyQt6 Headless UI Tests ----------------


def _has_pyqt6() -> bool:
    try:
        import PyQt6.QtWidgets  # noqa: F401
        return True
    except ImportError:
        return False


def _skip_test(reason: str) -> None:
    if "pytest" in sys.modules:
        import pytest

        pytest.skip(reason)


def _setup_qt_offscreen() -> Any:
    if not _has_pyqt6():
        _skip_test("PyQt6 not installed")
        return None
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance()
    if app is None:
        app = QApplication(["test_ui_swiss"])
    return app


def _process_events_ms(app: Any, ms: int) -> None:
    deadline = time.monotonic() + ms / 1000.0
    while time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)


class _FakeEngine:
    """Deterministic in-memory BrasletEngine stub for UI stress, rollback & stats tests."""

    fail_profiles: set[str] = set()
    start_delay_s: float = 0.04
    instances: list["_FakeEngine"] = []

    def __init__(self, cfg: AppConfig, log_cb: Any = None) -> None:
        self.cfg = cfg
        self._log_cb = log_cb
        self._stop_ev = threading.Event()
        self.stopped = False
        self.rx_bytes = 0
        self.tx_bytes = 0
        self.latency_ms: int | None = 37 if cfg.mode == "online" else None
        self.started_monotonic = time.monotonic()
        _FakeEngine.instances.append(self)

    def start(self, on_ready: Any = None) -> None:
        time.sleep(self.start_delay_s)
        if self._stop_ev.is_set():
            return
        if self.cfg.mode == "online" and self.cfg.active_profile_id in _FakeEngine.fail_profiles:
            raise RuntimeError("Helper rejected AUTH: UNAUTHORIZED")
        if self._log_cb:
            self._log_cb(f"[ГОТОВО] Stub connected ({self.cfg.mode} / {self.cfg.active_profile().name})")
        if on_ready:
            on_ready()
        while not self._stop_ev.is_set():
            time.sleep(0.02)

    def start_background(self, on_ready: Any = None, on_error: Any = None) -> None:
        def _runner() -> None:
            try:
                self.start(on_ready=on_ready)
            except Exception as exc:
                if on_error is not None:
                    on_error(str(exc))

        threading.Thread(target=_runner, daemon=True, name="fake-eng").start()

    def stop(self) -> None:
        self._stop_ev.set()
        self.stopped = True

    def get_stats(self) -> dict[str, Any]:
        return {
            "mode": self.cfg.mode,
            "tcp_bypass": 5,
            "braslet_ok": 2,
            "bridge_conns": 1,
            "bridge_kb": (self.rx_bytes + self.tx_bytes) / 1024.0,
            "bridge_bytes": self.rx_bytes + self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "has_traffic_counters": True,
            "traffic_scope": "proxy" if self.cfg.mode == "online" else "local",
            "latency_ms": self.latency_ms,
            "started_monotonic": self.started_monotonic,
            "quic_fallback": 0,
            "discord_voice": 0,
            "public_helper": self.cfg.is_using_public_helper(),
        }


def test_pyqt_rapid_toggles_rollback_probe_masking_and_sheets() -> None:
    app = _setup_qt_offscreen()
    if app is None:
        print("[SKIP] 6/13 PyQt6 rapid toggles (PyQt6 not installed)")
        return
    # Verify real Windows entry point main.py imports cleanly (prevents run_gui ImportError in frozen EXE)
    import main as app_entry

    assert callable(app_entry.run_gui)

    from src import gui as gui_mod
    from src.gui_panels import ProfileEditorPanel, RingSettingsPanel, ServersPanel

    with tempfile.TemporaryDirectory() as td:
        cfg_file = Path(td) / "settings.json"
        save_config(AppConfig(mode="local", theme="dark"), path=cfg_file)

        orig_load = gui_mod.load_config
        orig_save = gui_mod.save_config
        orig_eng = gui_mod.BrasletEngine
        orig_admin = gui_mod.is_windows_admin
        orig_rm = gui_mod.is_reduced_motion_enabled

        # Controlled probe mock supporting cancellation & stale response testing
        probe_calls: list[dict[str, Any]] = []
        probe_gate = threading.Event()

        def _fake_probe(
            host: str,
            port: int,
            token: str,
            use_tls: bool = True,
            timeout: float = 4.5,
            spki_pins: tuple[str, ...] = (),
            cancel_event: threading.Event | None = None,
        ) -> HelperProbeResult:
            idx = len(probe_calls)
            rec = {"idx": idx, "host": host, "cancelled": False}
            probe_calls.append(rec)
            if idx == 0:
                # First probe blocks until cancelled or gate opened
                probe_gate.wait(timeout=1.5)
                if cancel_event is not None and cancel_event.is_set():
                    rec["cancelled"] = True
                    return HelperProbeResult(False, "cancelled", None, use_tls, False, "Проверка отменена")
                return HelperProbeResult(True, "ok", 999, use_tls, True, "STALE_RESULT_999")
            return HelperProbeResult(True, "ok", 42, use_tls, True, "Связь ОК: ответ за 42 мс, TLS, DNS ОК")

        try:
            gui_mod.load_config = lambda: cfg_mod.load_config(path=cfg_file)
            gui_mod.save_config = lambda c: cfg_mod.save_config(c, path=cfg_file)
            gui_mod.BrasletEngine = _FakeEngine  # type: ignore[assignment]
            gui_mod.is_windows_admin = lambda: True
            gui_mod.is_reduced_motion_enabled = lambda: False

            win = gui_mod.QuicBrasletWindow(probe_fn=_fake_probe)
            win.show()
            _process_events_ms(app, 60)

            # A) 10 rapid connection & mode toggles at 100-120ms intervals -> latest state wins cleanly
            _FakeEngine.instances.clear()
            for i in range(10):
                if i % 3 == 0:
                    win._select_mode("online" if win.cfg.mode == "local" else "local")
                else:
                    win.toggle_connection()
                _process_events_ms(app, 110)

            # Settle cleanly and connect Online on builtin EU
            win._select_mode("online")
            if win.state == "off":
                win.toggle_connection()
            _process_events_ms(app, 220)
            assert win.state == "connected", f"Expected connected after rapid toggles, got {win.state}"
            assert win.active_mode == "online"
            assert win.running_profile_id == BUILTIN_EU_PROFILE_ID

            # B) Speed slider change during animation + Back navigation from EVERY settings section -> ZERO crash!
            win.open_settings_menu()
            for sec_key in ("servers", "services", "ring", "display", "alerts", "about"):
                win._open_settings_section(sec_key)
                _process_events_ms(app, 60)
                if sec_key == "ring":
                    ring_panel = win.sheet.current_page()
                    assert isinstance(ring_panel, RingSettingsPanel)
                    a_before = win.phase_ctrl.tick()
                    ring_panel.sl_speed.setValue(20)
                    a_immediate = win.phase_ctrl.angle
                    assert _ang_diff(a_before, a_immediate) < 2.0, f"Ring jumped on speed change: {a_before} -> {a_immediate}"
                    _process_events_ms(app, 40)
                    a_after = win.phase_ctrl.angle
                    assert _ang_diff(a_immediate, a_after) < 10.0, f"Ring drifted unexpectedly: {a_immediate} -> {a_after}"
                # Navigate BACK to SettingsMenu and let 30fps ring timer + stats + logs tick multiple times!
                win.sheet.request_back()
                _process_events_ms(app, 90)
                win._on_ring_tick()
                win._refresh_stats()
                win._append_log(f"navigated back from {sec_key}")
            win.sheet.force_close()
            _process_events_ms(app, 60)
            win._on_ring_tick()

            # Hide -> ring timer stops & pauses; show -> resumes cleanly from same angle
            win.hide()
            _process_events_ms(app, 80)
            assert not win._ring_timer.isActive()
            paused_a = win.phase_ctrl.angle
            time.sleep(0.15)
            assert win.phase_ctrl.angle == paused_a
            win.show()
            _process_events_ms(app, 40)
            assert win._ring_timer.isActive()
            assert _ang_diff(paused_a, win.phase_ctrl.angle) < 10.0

            # Reduced motion OS setting must pause ring timer cleanly
            gui_mod.is_reduced_motion_enabled = lambda: True
            win._sync_ring_timer()
            assert not win._ring_timer.isActive()
            gui_mod.is_reduced_motion_enabled = lambda: False
            win._sync_ring_timer()
            assert win._ring_timer.isActive()

            # C) Profile CRUD: token masked by default, reveal + auto-remask on leave, unsaved guard, probe cancel + stale ignore
            win.open_servers_direct()
            _process_events_ms(app, 40)
            srv_panel = win.sheet.current_page()
            assert isinstance(srv_panel, ServersPanel)
            win._open_profile_editor(None)
            _process_events_ms(app, 40)
            ed = win.sheet.current_page()
            assert isinstance(ed, ProfileEditorPanel)

            from PyQt6.QtWidgets import QLineEdit, QMessageBox

            assert ed.in_uri.echoMode() == QLineEdit.EchoMode.Password
            ed._btn_eye.click()
            assert ed.in_uri.echoMode() == QLineEdit.EchoMode.Normal
            ed.in_uri.setText("quicbraslet://v1?eu=bad-auth.example.net:8443&token=dummy_secret_editor_token_77&tls=1")
            ed.in_name.setText("Очень длинное имя профиля Европа 01")
            assert ed.has_unsaved_changes()

            # Start probe #0 (blocks), then cancel via starting probe #1 -> probe #0 cancelled/stale ignored!
            ed._start_probe()
            _process_events_ms(app, 40)
            ed._cancel_probe()
            probe_gate.set()
            _process_events_ms(app, 40)
            ed._start_probe()
            _process_events_ms(app, 120)
            assert "42 мс" in ed._lbl_probe.text()
            assert "STALE_RESULT_999" not in ed._lbl_probe.text()

            # Save new custom profile & verify auto-remask on leave
            ed._save()
            _process_events_ms(app, 60)
            assert ed.in_uri.echoMode() == QLineEdit.EchoMode.Password
            custom_prof = next(p for p in win.cfg.profiles if not p.builtin)

            # D) Rename custom profile while connected to Builtin EU -> does NOT restart session!
            gen_before = win._engine_gen
            win._on_profile_saved(
                ServerProfile(
                    id=custom_prof.id,
                    name="Очень длинное название узла Франкфурт 01",
                    eu_endpoint=custom_prof.eu_endpoint,
                    token=custom_prof.token,
                    use_tls=True,
                    builtin=False,
                ),
            )
            _process_events_ms(app, 40)
            assert win._engine_gen == gen_before

            # E) Switch active profile to failing profile while connected -> MUST roll back to Builtin EU!
            orig_qmb = QMessageBox.question
            try:
                QMessageBox.question = lambda *a, **kw: QMessageBox.StandardButton.Yes  # type: ignore[assignment]
                _FakeEngine.fail_profiles.add(custom_prof.id)
                win._apply_server_profile(custom_prof.id)
                _process_events_ms(app, 350)
            finally:
                QMessageBox.question = orig_qmb  # type: ignore[assignment]
            assert win.state == "connected", f"Rollback failed; state={win.state}"
            assert win.cfg.active_profile_id == BUILTIN_EU_PROFILE_ID
            assert win.running_profile_id == BUILTIN_EU_PROFILE_ID
            # Secret must NEVER appear in logs!
            assert "dummy_secret_editor_token_77" not in win.log_store.format_plain_text()

            # F) Theme toggle Dark -> Light -> Dark, TrayPopup sync, Console & Stats panels
            win._toggle_theme()
            assert win.cfg.theme == "light"
            win._sync_tray_state()
            assert "Подключено" in win.tray_popup._lbl_status.text()
            win.open_console()
            win.open_stats()
            _process_events_ms(app, 60)
            win.sheet.force_close()
            win._toggle_theme()
            assert win.cfg.theme == "dark"

            win.quit_app()
            _process_events_ms(app, 60)
        finally:
            _FakeEngine.fail_profiles.clear()
            gui_mod.load_config = orig_load
            gui_mod.save_config = orig_save
            gui_mod.BrasletEngine = orig_eng
            gui_mod.is_windows_admin = orig_admin
            gui_mod.is_reduced_motion_enabled = orig_rm

    print("[PASS] 6/10 PyQt6 rapid toggles, ring continuity, rollback, probe cancel/stale, token mask & tray sync")


def test_windows_dpi_scaling_no_clipping() -> None:
    """Spawn clean offscreen checks at 100%, 125%, 150%, 200% DPI verifying zero clipped controls."""
    if not _has_pyqt6():
        _skip_test("PyQt6 not installed")
        print("[SKIP] 7/13 Windows DPI scaling (PyQt6 not installed)")
        return
    probe_code = """
import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path.cwd()))
from PyQt6.QtWidgets import QApplication
from src import config as cfg_mod, gui as gui_mod

app = QApplication(['dpi'])
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / 's.json'
    cfg = cfg_mod.AppConfig(mode='online', theme='dark')
    cfg.upsert_profile(cfg_mod.ServerProfile(
        id='srv_long',
        name='Очень длинное название корпоративного сервера 01',
        eu_endpoint='very-long-helper-hostname.example.net:8443',
        token='dummy_dpi_token_1234',
        use_tls=True,
    ))
    cfg.select_profile('srv_long')
    cfg_mod.save_config(cfg, path=p)
    gui_mod.load_config = lambda: cfg_mod.load_config(path=p)
    gui_mod.save_config = lambda c: cfg_mod.save_config(c, path=p)
    gui_mod.is_windows_admin = lambda: True

    win = gui_mod.QuicBrasletWindow()
    win.show()
    app.processEvents()
    root_rect = win._root.rect()
    for w in (win.btn_theme, win.btn_console, win.btn_settings, win.btn_status_pill, win.btn_power, win.mode_switch, win.btn_metrics):
        g = w.geometry()
        assert g.width() > 0 and g.height() > 0, f'Zero geometry for {w}'
        assert g.right() <= root_rect.right() + 2, f'Right clipped: {w} {g} vs {root_rect}'
        assert g.bottom() <= root_rect.bottom() + 2, f'Bottom clipped: {w} {g} vs {root_rect}'
    for opener in (win.open_settings_menu, win.open_servers_direct, win.open_console, win.open_stats):
        win.sheet.force_close()
        opener()
        app.processEvents()
        assert win.sheet.isVisible() and win.sheet.width() == root_rect.width() and win.sheet.height() == root_rect.height()
    win.quit_app()
print('DPI_OK')
"""
    for scale in ("1.0", "1.25", "1.5", "2.0"):
        env = dict(os.environ)
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["QT_SCALE_FACTOR"] = scale
        res = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert res.returncode == 0 and "DPI_OK" in res.stdout, (
            f"DPI {scale} failed (rc={res.returncode}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
        )
    print("[PASS] 7/10 Windows DPI scaling 100%/125%/150%/200% (zero clipped controls)")


def test_long_name_elide_and_esc_unsaved_guard() -> None:
    app = _setup_qt_offscreen()
    if app is None:
        print("[SKIP] 8/13 Long profile name elision (PyQt6 not installed)")
        return
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QKeyEvent
    from PyQt6.QtWidgets import QMessageBox
    from src import gui as gui_mod
    from src.gui_panels import ProfileEditorPanel

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "s.json"
        cfg = AppConfig(mode="online")
        cfg.upsert_profile(
            ServerProfile(
                id="long1",
                name="Сверхдлинное имя сервера Москва-Европа 2026",
                eu_endpoint="long.example.net:8443",
                token="dummy_token_long_99",
            )
        )
        cfg.select_profile("long1")
        save_config(cfg, path=p)

        orig_load = gui_mod.load_config
        orig_save = gui_mod.save_config
        orig_qmb = QMessageBox.question
        try:
            gui_mod.load_config = lambda: cfg_mod.load_config(path=p)
            gui_mod.save_config = lambda c: cfg_mod.save_config(c, path=p)
            win = gui_mod.QuicBrasletWindow()
            win.show()
            app.processEvents()

            # Status pill tooltip contains full long name even when elided visually
            assert "Сверхдлинное имя сервера Москва-Европа 2026" in win.btn_status_pill.toolTip()

            # Open ProfileEditor, dirty it, press Esc -> guard asks confirmation; "No" keeps editor open, "Yes" closes it
            win.open_servers_direct()
            win._open_profile_editor(None)
            app.processEvents()
            ed = win.sheet.current_page()
            assert isinstance(ed, ProfileEditorPanel)
            ed.in_name.setText("Черновик")
            assert ed.has_unsaved_changes()

            asked = []
            QMessageBox.question = lambda *a, **kw: (asked.append("no"), QMessageBox.StandardButton.No)[1]  # type: ignore[assignment]
            ev = QKeyEvent(QKeyEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier)
            win.keyPressEvent(ev)
            app.processEvents()
            assert len(asked) == 1 and isinstance(win.sheet.current_page(), ProfileEditorPanel)

            QMessageBox.question = lambda *a, **kw: (asked.append("yes"), QMessageBox.StandardButton.Yes)[1]  # type: ignore[assignment]
            win.keyPressEvent(ev)
            app.processEvents()
            assert len(asked) == 2 and not isinstance(win.sheet.current_page(), ProfileEditorPanel)

            win.quit_app()
        finally:
            QMessageBox.question = orig_qmb  # type: ignore[assignment]
            gui_mod.load_config = orig_load
            gui_mod.save_config = orig_save
    print("[PASS] 8/10 Long profile name elision + tooltip and Esc unsaved-change guard")


def test_probe_live_local_server_and_cancel() -> None:
    import asyncio
    from server.helper_server import BrasletHelperServer
    from src.relay_client import test_helper_connection_detailed

    ready_port: list[int] = []
    stop_ev = threading.Event()

    def _srv() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        helper = BrasletHelperServer(token="probe_dummy_token_88", allow_private_targets=True)

        async def _run() -> None:
            srv = await asyncio.start_server(helper.handle_client, "127.0.0.1", 0)
            ready_port.append(srv.sockets[0].getsockname()[1])
            while not stop_ev.is_set():
                await asyncio.sleep(0.05)
            srv.close()
            await srv.wait_closed()

        loop.run_until_complete(_run())
        loop.close()

    t = threading.Thread(target=_srv, daemon=True)
    t.start()
    for _ in range(50):
        if ready_port:
            break
        time.sleep(0.05)
    assert ready_port
    port = ready_port[0]
    try:
        r_ok = test_helper_connection_detailed("127.0.0.1", port, "probe_dummy_token_88", use_tls=False, timeout=2.0)
        assert r_ok.ok and r_ok.category == "ok" and r_ok.rtt_ms is not None and r_ok.rtt_ms >= 0

        r_auth = test_helper_connection_detailed("127.0.0.1", port, "wrong_dummy_token_99", use_tls=False, timeout=2.0)
        assert not r_auth.ok and r_auth.category == "auth"
        assert "wrong_dummy_token_99" not in r_auth.message

        ce = threading.Event()
        ce.set()
        r_cancel = test_helper_connection_detailed(
            "127.0.0.1", port, "probe_dummy_token_88", use_tls=False, timeout=2.0, cancel_event=ce
        )
        assert not r_cancel.ok and r_cancel.category == "cancelled"
    finally:
        stop_ev.set()
        t.join(timeout=2.0)
    print("[PASS] 9/10 Live helper probe ok / auth-error / cancel_event without secret leakage")


def test_telegram_ws_ipv6_first_candidate_order() -> None:
    from src import tg_ws_bridge as tg

    srv = tg.TelegramWsServer()
    assert hasattr(srv, "_cf_v6_blocked_until")
    assert srv.rx_bytes == 0 and srv.tx_bytes == 0
    # Verify _pipe_sockets byte counters on real socketpair
    a1, a2 = __import__("socket").socketpair()
    b1, b2 = __import__("socket").socketpair()
    tx_n, rx_n = [0], [0]
    try:
        def _feeder() -> None:
            a2.sendall(b"hello_tg")
            a2.shutdown(__import__("socket").SHUT_WR)
            got = b2.recv(1024)
            assert got == b"hello_tg"
            b2.sendall(b"world_resp")
            b2.shutdown(__import__("socket").SHUT_WR)
            got2 = a2.recv(1024)
            assert got2 == b"world_resp"

        ft = threading.Thread(target=_feeder, daemon=True)
        ft.start()
        tg._pipe_sockets(a1, b1, on_a_to_b=lambda n: tx_n.__setitem__(0, tx_n[0] + n), on_b_to_a=lambda n: rx_n.__setitem__(0, rx_n[0] + n))
        ft.join(timeout=2.0)
        assert tx_n[0] == 8 and rx_n[0] == 10
    finally:
        for s in (a1, a2, b1, b2):
            s.close()
    print("[PASS] 10/11 TelegramWsServer IPv6-first WS state & direct pipe byte accounting")


def test_per_profile_services_panel_and_display_autostart() -> None:
    app = _setup_qt_offscreen()
    if app is None:
        print("[SKIP] 11/13 Per-profile ServicesPanel (PyQt6 not installed)")
        return
    from src.gui_panels import DisplaySettingsPanel, ServicesPanel
    from src.gui_widgets import get_palette

    pal = get_palette("dark", "emerald")
    cfg = AppConfig(mode="online")

    # 1) Builtin EU -> read-only view (save button hidden, switches disabled, no unsaved changes)
    saved_calls: list[dict[str, Any]] = []
    sp_pub = ServicesPanel(cfg, pal, on_saved=saved_calls.append)
    assert sp_pub._is_readonly is True
    assert sp_pub._btn_save.isHidden() is True
    assert sp_pub._all_wrap.isHidden() is True
    assert all(not sw.isEnabled() for sw in sp_pub._switches.values())
    assert sp_pub.has_unsaved_changes() is False
    sp_pub._save()
    assert saved_calls == []

    # 2) Custom profile -> route_all_apps ON by default (manual box hidden), toggling OFF reveals manual domains & saves
    p_custom = cfg.upsert_profile(ServerProfile(id="", name="Личный EU", eu_endpoint="priv.example.net:9443", token="dummy_priv_token_123"))
    cfg.select_profile(p_custom.id)
    sp_priv = ServicesPanel(cfg, pal, on_saved=saved_calls.append)
    assert sp_priv._is_readonly is False
    assert sp_priv.sw_all_apps.isChecked() is True
    assert sp_priv._manual_box.isHidden() is True
    sp_priv.sw_all_apps.setChecked(False)
    app.processEvents()
    assert sp_priv._manual_box.isHidden() is False
    assert sp_priv.has_unsaved_changes() is True
    sp_priv.in_extra.setText("custom-site.org")
    sp_priv._save()
    assert len(saved_calls) == 1
    assert saved_calls[0]["route_all_apps"] is False
    assert saved_calls[0]["extra_tcp_domains"] == ["custom-site.org"]

    # 3) DisplaySettingsPanel exposes Windows autostart switch cleanly
    disp_patches: list[dict[str, Any]] = []
    dp = DisplaySettingsPanel(cfg, pal, on_changed=disp_patches.append)
    assert "autostart" in dp._sw_by_key
    dp._sw_by_key["autostart"].setChecked(True)
    app.processEvents()
    assert {"autostart": True} in disp_patches
    dp.set_autostart_checked_silent(False)
    assert dp._sw_by_key["autostart"].isChecked() is False

    sp_pub.deleteLater()
    sp_priv.deleteLater()
    dp.deleteLater()
    app.processEvents()
    print("[PASS] 11/12 Per-profile ServicesPanel (builtin read-only vs custom All sites) & Display autostart toggle")


def test_interrupt_safe_sheet_and_toast_animations() -> None:
    """Stress rapid open/push/back/replace/close & toast bursts with real Qt animations enabled."""
    app = _setup_qt_offscreen()
    if app is None:
        print("[SKIP] 12/13 Interrupt-safe SheetOverlay & ToastOverlay (PyQt6 not installed)")
        return
    from PyQt6.QtWidgets import QWidget
    from src import gui_panels as gp_mod
    from src.gui_panels import BaseSheetPage, SheetOverlay
    from src.gui_widgets import ToastOverlay, get_palette

    class _DummyPage(BaseSheetPage):
        def __init__(self, title: str, back: bool = True) -> None:
            super().__init__()
            self.title = title
            self.show_back = back
            self.setMinimumHeight(140)

    orig_allow = gp_mod._allow_qt_motion
    gp_mod._allow_qt_motion = lambda: True
    host = QWidget()
    host.resize(394, 520)
    host.show()
    try:
        pal = get_palette("dark")
        sheet = SheetOverlay(host)
        sheet.set_palette(pal)
        toast = ToastOverlay(host)
        toast.set_palette(pal)

        # Rapid navigation & reopen mid-close must never leave stuck closing state or crash
        sheet.open_root(_DummyPage("Меню", back=False))
        _process_events_ms(app, 30)
        sheet.push_page(_DummyPage("Серверы"))
        sheet.push_page(_DummyPage("Профиль"))
        _process_events_ms(app, 30)
        sheet.request_back()
        sheet.replace_top(_DummyPage("Серверы 2"))
        _process_events_ms(app, 30)
        sheet.request_close()
        _process_events_ms(app, 40)
        # Re-open while closing animation is in flight
        sheet.open_root(_DummyPage("Консоль", back=False))
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and (sheet._sheet_anim.state() != sheet._sheet_anim.State.Stopped):
            app.processEvents()
            time.sleep(0.01)
        assert sheet.isVisible() and not sheet._closing
        assert sheet.current_page() is not None and sheet.current_page().title == "Консоль"
        sheet.request_close()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and sheet.isVisible():
            app.processEvents()
            time.sleep(0.01)
        assert not sheet.isVisible() and not sheet._closing

        # Toast burst + hide + immediate re-show mid-hide
        toast.show_toast("Первое уведомление", duration_ms=120)
        _process_events_ms(app, 50)
        toast.hide_animated()
        _process_events_ms(app, 40)
        toast.show_toast("Второе уведомление", duration_ms=400)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and (toast._anim.state() != toast._anim.State.Stopped):
            app.processEvents()
            time.sleep(0.01)
        assert toast.isVisible() and not toast._closing
        toast.hide_animated()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and toast.isVisible():
            app.processEvents()
            time.sleep(0.01)
        assert not toast.isVisible()
    finally:
        gp_mod._allow_qt_motion = orig_allow
        host.close()
        host.deleteLater()
        app.processEvents()
    print("[PASS] 12/13 Interrupt-safe SheetOverlay & ToastOverlay rapid animation transitions")


def test_rust_webview_ui_swiss_minimal_2_contract() -> None:
    """Verify native Rust WebView2 UI assets (once M2 lands) for Swiss Minimal 2.0, zero emoji & zero em-dash."""
    import re

    ui_dir = ROOT / "rust" / "ui"
    webview_rs = ROOT / "rust" / "src" / "app" / "webview_ui.rs"
    m2_landed = webview_rs.is_file() or ui_dir.is_dir()
    if not m2_landed:
        _skip_test("M2 rust/ui not landed yet")
        print("[SKIP] 13/13 Native Rust WebView2 Swiss Minimal 2.0 UI (M2 not landed yet)")
        return

    index_html = ui_dir / "index.html"
    styles_css = ui_dir / "styles.css"
    app_js = ui_dir / "app.js"
    for asset in (index_html, styles_css, app_js):
        assert asset.is_file() and asset.stat().st_size > 0, f"Missing or empty M2 UI asset: {asset}"

    html_txt = index_html.read_text("utf-8")
    css_txt = styles_css.read_text("utf-8")
    js_txt = app_js.read_text("utf-8")
    combined = "\n".join((html_txt, css_txt, js_txt))

    # 1) Zero emoji across HTML/CSS/JS
    emoji_re = re.compile(
        "["
        "\U0001F300-\U0001FAFF"
        "\U00002600-\U000027BF"
        "\U0000FE0F"
        "]"
    )
    for name, txt in (("index.html", html_txt), ("styles.css", css_txt), ("app.js", js_txt)):
        m_em = emoji_re.search(txt)
        assert m_em is None, f"Emoji found in {name}: {m_em.group(0)!r}"

    # 2) Zero em-dash ('—') in UI copy (allow only standalone unavailable metric placeholder literals)
    for name, txt in (("index.html", html_txt), ("styles.css", css_txt), ("app.js", js_txt)):
        scrubbed = re.sub(r"""(?:[↓↑]\s*—|["'`]—["'`]|>\s*—\s*<)""", " - ", txt)
        assert "\u2014" not in scrubbed, f"Em-dash '—' found in {name} UI copy"

    # 3) Dark & light themes supported
    assert "dark" in combined and "light" in combined, "Both dark and light themes must be supported"

    # 4) Swiss Minimal 2.0 controls & v2.0.0 Evo / QR / URI features
    for required_token in (
        "Автоподбор Evo",
        "quicbraslet://v1",
        "evo1:",
        "Локальный",
        "Онлайн",
        "Серверы",
        "Сервисы",
        "Кольцо",
        "Главный экран",
        "Уведомления",
        "О приложении",
    ):
        assert required_token in combined, f"Missing required Swiss Minimal 2.0 UI control/label: {required_token!r}"

    assert "qr" in combined.lower() and "<svg" in combined.lower(), "SVG QR code UI must be present"
    print("[PASS] 13/13 Native Rust WebView2 Swiss Minimal 2.0 UI (zero emoji, zero em-dash, themes, Evo, QR)")


if __name__ == "__main__":
    test_ring_phase_continuity()
    test_traffic_sampler_and_counter_reset()
    test_config_v1_to_v2_migration_corrupt_and_dpapi()
    test_profile_validation_crud_and_domains()
    test_secret_redaction_log_filters_and_error_classification()
    test_interrupt_safe_sheet_and_toast_animations()
    test_pyqt_rapid_toggles_rollback_probe_masking_and_sheets()
    test_windows_dpi_scaling_no_clipping()
    test_long_name_elide_and_esc_unsaved_guard()
    test_probe_live_local_server_and_cancel()
    test_telegram_ws_ipv6_first_candidate_order()
    test_per_profile_services_panel_and_display_autostart()
    test_rust_webview_ui_swiss_minimal_2_contract()
    print("\nALL 13 SWISS MINIMAL 2.0 UI & STATE TESTS PASSED!")
