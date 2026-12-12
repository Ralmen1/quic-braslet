"""Pure-Python UI state engines for QuicBraslet (ring phase, traffic history, structured logs, probe errors).

Zero PyQt6 dependency so all state math and regression checks run identically in headless unit tests.
"""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Sequence

from .config import redact_secrets


class RingPhaseController:
    """Single monotonic-clock orbital phase source for the power ring.

    Guarantees continuous angle motion with zero jumps across state/mode/theme/speed changes
    and across hide/minimize pause-resume cycles.
    """

    def __init__(
        self,
        period_s: float = 50.0,
        clock: Callable[[], float] = time.monotonic,
        initial_angle: float = 0.0,
    ) -> None:
        self._clock = clock
        self._period_s = max(10.0, min(100.0, float(period_s)))
        self._angle = float(initial_angle) % 360.0
        self._last_ts: float | None = None
        self._paused = False

    @property
    def angle(self) -> float:
        return self._angle

    @property
    def period_s(self) -> float:
        return self._period_s

    @property
    def paused(self) -> bool:
        return self._paused

    def tick(self, now: float | None = None) -> float:
        ts = self._clock() if now is None else float(now)
        if self._paused:
            self._last_ts = ts
            return self._angle
        if self._last_ts is None:
            self._last_ts = ts
            return self._angle
        dt = ts - self._last_ts
        self._last_ts = ts
        if dt > 0.0:
            # Clamp absurd clock stalls (e.g. OS sleep/hibernate) to at most 1s so dot never teleports
            if dt > 5.0:
                dt = 0.0
            else:
                self._angle = (self._angle + 360.0 * dt / self._period_s) % 360.0
        return self._angle

    def set_period(self, new_period_s: float, now: float | None = None) -> float:
        """Commit elapsed time using the OLD period before switching to the new period."""
        self.tick(now)
        self._period_s = max(10.0, min(100.0, float(new_period_s)))
        return self._angle

    def pause(self, now: float | None = None) -> float:
        if not self._paused:
            self.tick(now)
            self._paused = True
        return self._angle

    def resume(self, now: float | None = None) -> float:
        ts = self._clock() if now is None else float(now)
        self._paused = False
        self._last_ts = ts
        return self._angle


@dataclass(frozen=True)
class TrafficSample:
    ts: float
    rx_mbps: float | None
    tx_mbps: float | None
    total_mbps: float | None
    window_bytes: int | None
    session_bytes: int | None
    latency_ms: int | None


class TrafficSampler:
    """Computes real RX/TX speeds (MB/s) and 30-second sliding traffic volume from monotonic byte counters.

    Handles counter resets cleanly without producing negative or synthetic values.
    """

    def __init__(self, window_seconds: int = 30) -> None:
        self._window_s = max(5, int(window_seconds))
        self._samples: deque[TrafficSample] = deque(maxlen=self._window_s + 1)
        self._deltas: deque[tuple[float, int]] = deque(maxlen=self._window_s + 4)
        self._prev_ts: float | None = None
        self._prev_rx: int | None = None
        self._prev_tx: int | None = None

    def reset(self) -> None:
        self._samples.clear()
        self._deltas.clear()
        self._prev_ts = None
        self._prev_rx = None
        self._prev_tx = None

    @property
    def samples(self) -> list[TrafficSample]:
        return list(self._samples)

    @property
    def latest(self) -> TrafficSample | None:
        return self._samples[-1] if self._samples else None

    def record(
        self,
        rx_bytes: int | None,
        tx_bytes: int | None,
        latency_ms: int | None,
        now: float | None = None,
    ) -> TrafficSample:
        ts = time.monotonic() if now is None else float(now)
        if rx_bytes is None or tx_bytes is None:
            self._prev_ts = None
            self._prev_rx = None
            self._prev_tx = None
            sample = TrafficSample(
                ts=ts,
                rx_mbps=None,
                tx_mbps=None,
                total_mbps=None,
                window_bytes=None,
                session_bytes=None,
                latency_ms=latency_ms,
            )
            self._samples.append(sample)
            return sample

        rx_i = max(0, int(rx_bytes))
        tx_i = max(0, int(tx_bytes))
        session_total = rx_i + tx_i

        if self._prev_ts is None or self._prev_rx is None or self._prev_tx is None:
            rx_mbps = 0.0
            tx_mbps = 0.0
            delta_total = 0
        else:
            dt = ts - self._prev_ts
            if dt <= 0.01 or rx_i < self._prev_rx or tx_i < self._prev_tx:
                # Counter reset or duplicate timestamp -> re-baseline cleanly without spikes
                rx_mbps = 0.0
                tx_mbps = 0.0
                delta_total = 0
            else:
                d_rx = rx_i - self._prev_rx
                d_tx = tx_i - self._prev_tx
                delta_total = d_rx + d_tx
                rx_mbps = (d_rx / dt) / 1_048_576.0
                tx_mbps = (d_tx / dt) / 1_048_576.0

        self._prev_ts = ts
        self._prev_rx = rx_i
        self._prev_tx = tx_i

        self._deltas.append((ts, delta_total))
        cutoff = ts - float(self._window_s)
        while self._deltas and self._deltas[0][0] < cutoff:
            self._deltas.popleft()
        window_total = sum(b for _, b in self._deltas)

        sample = TrafficSample(
            ts=ts,
            rx_mbps=rx_mbps,
            tx_mbps=tx_mbps,
            total_mbps=rx_mbps + tx_mbps,
            window_bytes=window_total,
            session_bytes=session_total,
            latency_ms=latency_ms,
        )
        self._samples.append(sample)
        return sample


def format_speed_mbps(val: float | None) -> str:
    if val is None or math.isnan(val) or math.isinf(val):
        return "—"
    if val >= 100.0:
        return f"{val:.0f} МБ/с".replace(".", ",")
    return f"{val:.1f} МБ/с".replace(".", ",")


def format_bytes_ru(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "—"
    b = max(0, int(num_bytes))
    if b >= 1024 * 1024 * 1024:
        return f"{b / (1024.0 * 1024.0 * 1024.0):.2f} ГБ".replace(".", ",")
    if b >= 1024 * 1024:
        return f"{b / (1024.0 * 1024.0):.2f} МБ".replace(".", ",")
    if b >= 1024:
        return f"{b / 1024.0:.0f} КБ"
    return f"{b} Б"


def format_latency_ms(ms: int | None) -> str:
    if ms is None or ms < 0:
        return "—"
    return f"{int(ms)} мс"


@dataclass(frozen=True)
class LogEntry:
    seq: int
    ts: str
    category: str  # "info" | "success" | "warn" | "error"
    text: str


CATEGORY_LABELS_RU: dict[str, str] = {
    "all": "Все",
    "info": "Инфо",
    "success": "Успех",
    "warn": "Внимание",
    "error": "Ошибки",
}


def classify_log_category(msg: str) -> str:
    up = msg.upper()
    if any(tok in up for tok in ("[ОШИБКА]", "ERROR", "FAIL", "TLS_PIN_MISMATCH", "UNAUTHORIZED")):
        return "error"
    if any(tok in up for tok in ("[АВТООТКАТ", "[DNS/DOH]", "[СБРОС-КЭША]", "WARN", "ВНИМАНИЕ", "ПОВТОР")):
        return "warn"
    if any(tok in up for tok in ("[ГОТОВО]", "[НАПРЯМУЮ]", "ПОДКЛЮЧЕНО", "СВЯЗЬ ОК", "ОТВЕТ ЗА")):
        return "success"
    return "info"


class LogStore:
    """Bounded structured log buffer with automatic secret redaction and filtering."""

    def __init__(self, max_entries: int = 1000) -> None:
        self._entries: deque[LogEntry] = deque(maxlen=max(50, int(max_entries)))
        self._seq = 0

    def append(
        self,
        raw_msg: str,
        category: str | None = None,
        secrets: Sequence[str] = (),
        ts: str | None = None,
    ) -> LogEntry:
        clean = redact_secrets(str(raw_msg).strip(), secrets)
        cat = category if category in ("info", "success", "warn", "error") else classify_log_category(clean)
        stamp = ts if ts is not None else time.strftime("%H:%M:%S")
        self._seq += 1
        entry = LogEntry(seq=self._seq, ts=stamp, category=cat, text=clean)
        self._entries.append(entry)
        return entry

    def clear(self) -> None:
        self._entries.clear()

    def all_entries(self) -> list[LogEntry]:
        return list(self._entries)

    def filter(self, category: str = "all", query: str = "") -> list[LogEntry]:
        q = query.strip().lower()
        out: list[LogEntry] = []
        for e in self._entries:
            if category != "all" and e.category != category:
                continue
            if q and q not in e.text.lower() and q not in e.ts.lower():
                continue
            out.append(e)
        return out

    def format_plain_text(self, category: str = "all", query: str = "") -> str:
        return "\n".join(f"[{e.ts}] [{CATEGORY_LABELS_RU.get(e.category, e.category)}] {e.text}" for e in self.filter(category, query))


def classify_helper_error(message: str) -> tuple[str, str]:
    """Map raw helper connection error into (category, user-friendly Russian label without secrets)."""
    low = (message or "").lower()
    if any(k in low for k in ("tls_pin_mismatch", "ssl", "certificate", "handshake", "tls", "wrong_version", "отпечаток")):
        if "tls_pin_mismatch" in low or "отпечаток" in low:
            return "tls", "Ошибка TLS: отпечаток ключа сервера не совпал"
        return "tls", "Ошибка TLS при подключении к серверу"
    if any(k in low for k in ("unauthorized", "rejected auth", "rate_limited", "bad_auth", "токен")):
        if "rate_limited" in low:
            return "auth", "Отказ авторизации: слишком много попыток"
        return "auth", "Отказ авторизации: неверный токен"
    if any(k in low for k in ("timed out", "timeout", "таймаут")):
        return "timeout", "Таймаут ожидания ответа от сервера"
    return "unreachable", "Сервер недоступен или отклонил подключение"
