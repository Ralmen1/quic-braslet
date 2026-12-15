"""Practical live Russian-network smoke verification for QuicBraslet (Windows + Android ADB).

Measures real data transfer (not just HTTP status):
  - Real YouTube playback in Chrome via CDP (thumbnails, player API, decoded frames,
    googlevideo.com video bytes, stalls, and served GGC IP check for EU misassignment).
  - Real HTTPS payload transfer for RU/Twitch direct bypass and key foreign services.
  - Optional Android ADB checks (active BrasletVpnService, APK version, logcat error scan,
    and Chrome playback on the connected phone).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

DEFAULT_CLIPS = ("jNQXAC9IVRw", "aqz-KE-bpKQ", "M7lc1UVf-VE")
MIB = 1024 * 1024

# Known EU Google GGC prefixes frequently assigned when youtubei.googleapis.com leaks via EU
EU_GGC_PREFIXES = ("173.194.", "74.125.")


class VideoMeter:
    """Tracks genuine googlevideo.com video bytes & served GGC hosts/IPs via Chrome CDP."""

    def __init__(self) -> None:
        self.ids: set[str] = set()
        self.received: int = 0
        self.rejected: int = 0
        self.ggc_hosts: set[str] = set()
        self.ggc_ips: set[str] = set()

    def response(self, event: dict[str, Any]) -> None:
        rid = event["requestId"]
        self.ids.discard(rid)
        resp = event["response"]
        url = urlsplit(resp["url"])
        host = (url.hostname or "").lower()
        if host.endswith(".googlevideo.com") and url.path == "/videoplayback":
            self.ggc_hosts.add(host)
            rip = resp.get("remoteIPAddress") or ""
            if rip:
                self.ggc_ips.add(rip.strip("[]"))
            if resp["status"] >= 400:
                self.rejected += 1
        if (
            url.scheme == "https"
            and host.endswith(".googlevideo.com")
            and url.path == "/videoplayback"
            and resp["status"] in (200, 206)
            and (
                resp["mimeType"].startswith("video/")
                or resp["mimeType"] in ("application/vnd.yt-ump", "application/octet-stream")
            )
            and resp.get("securityDetails")
            and not resp.get("fromDiskCache")
            and not resp.get("fromServiceWorker")
        ):
            self.ids.add(rid)

    def chunk(self, event: dict[str, Any]) -> None:
        if event["requestId"] in self.ids:
            self.received += max(0, int(event.get("encodedDataLength", 0)))


PLAYER_JS = """id => {
  const p = document.getElementById('movie_player');
  const v = document.querySelector('video.html5-main-video');
  const info = p?.getPlayerResponse?.();
  if (!v || !p || p.classList.contains('ad-showing') ||
      info?.videoDetails?.videoId !== id || info?.playabilityStatus?.status !== 'OK' ||
      !info?.streamingData || v.playbackRate !== 1) return null;
  const q = v.getVideoPlaybackQuality();
  return [v.currentTime, q.totalVideoFrames - q.droppedVideoFrames,
          v.webkitVideoDecodedByteCount || 0, v.paused, v.readyState];
}"""


@dataclass
class CheckResult:
    layer: str
    name: str
    ok: bool
    detail: str
    warn: bool = False


@dataclass
class LiveSummary:
    results: list[CheckResult] = field(default_factory=list)

    def add(self, layer: str, name: str, ok: bool, detail: str, warn: bool = False) -> None:
        self.results.append(CheckResult(layer=layer, name=name, ok=ok, detail=detail, warn=warn))
        tag = "WARN" if warn else ("PASS" if ok else "BLOCK")
        print(f"[{tag}] {layer:10s} {name:24s} {detail}", flush=True)

    @property
    def failed(self) -> list[CheckResult]:
        return [r for r in self.results if not r.ok]


def _parse_http_probe_buffer(buf: bytes, min_bytes: int) -> tuple[bool, str, int]:
    """Strictly evaluate an HTTP/1.x response buffer: reject 4xx/5xx and header-only responses."""
    body_sep = buf.find(b"\r\n\r\n")
    head_raw = buf[:body_sep] if body_sep >= 0 else buf[:256]
    head_lines = head_raw.decode("latin1", errors="ignore").splitlines()
    status_line = head_lines[0] if head_lines else "EMPTY"
    body_len = len(buf) - (body_sep + 4) if body_sep >= 0 else 0
    m = re.match(r"^HTTP/1\.[01]\s+(\d{3})\b", status_line)
    if not m or body_sep < 0:
        return False, status_line, body_len
    code = int(m.group(1))
    if not (200 <= code < 400):
        return False, status_line, body_len
    if code in (204, 304):
        return True, status_line, body_len
    return body_len >= min_bytes, status_line, body_len


def _https_probe(host: str, path: str = "/", timeout: float = 8.0, min_bytes: int = 256) -> tuple[bool, str]:
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        ip = infos[0][4][0]
        with socket.create_connection((ip, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                tls.settimeout(timeout)
                req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: Mozilla/5.0 QuicBraslet-Preflight\r\n"
                    f"Accept-Encoding: identity\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                tls.sendall(req)
                buf = bytearray()
                max_read = max(65536, min_bytes + 16384)
                while len(buf) < max_read:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    sep = buf.find(b"\r\n\r\n")
                    if sep >= 0:
                        st_line = bytes(buf[: min(sep, 64)]).decode("latin1", errors="ignore").splitlines()[0]
                        m = re.match(r"^HTTP/1\.[01]\s+(\d{3})\b", st_line)
                        code = int(m.group(1)) if m else 0
                        if code in (204, 304) or code >= 400:
                            break
                        if len(buf) - (sep + 4) >= min_bytes:
                            break
        ms = int((time.monotonic() - t0) * 1000)
        ok, status_line, body_len = _parse_http_probe_buffer(bytes(buf), min_bytes)
        return ok, f"{status_line} ({body_len}B body, {ms}ms, ip={ip})"
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return False, f"{type(exc).__name__}: {exc} ({ms}ms)"


def probe_http_services(summary: LiveSummary, mode: str) -> None:
    """Verify real TLS + payload bytes for bypass and blocked services."""
    checks: list[tuple[str, str, str, str, bool]] = [
        ("bypass", "ya.ru", "ya.ru", "/", True),
        ("bypass", "twitch.tv", "www.twitch.tv", "/", True),
        ("youtube", "i.ytimg.com", "i.ytimg.com", "/vi/jNQXAC9IVRw/hqdefault.jpg", True),
        ("youtube", "youtube.com", "www.youtube.com", "/generate_204", True),
        ("tcp_local", "discord.com", "discord.com", "/", True),
        ("tcp_local", "instagram.com", "www.instagram.com", "/", True),
        ("tcp_bridge", "rutracker.org", "rutracker.org", "/forum/index.php", mode != "local"),
        ("tcp_bridge", "chatgpt.com", "chatgpt.com", "/", mode != "local"),
    ]
    for layer, name, host, path, required in checks:
        min_b = 64 if path == "/generate_204" else 256
        ok, detail = _https_probe(host, path, timeout=8.0, min_bytes=min_b)
        if not ok and not required:
            summary.add(layer, name, True, f"optional in local mode ({detail})", warn=True)
        else:
            summary.add(layer, name, ok, detail)


def _measure_clip(page: Any, video_id: str, duration_s: int, prepare: bool) -> dict[str, Any]:
    t0 = time.monotonic()
    page.goto(f"https://i.ytimg.com/vi/{video_id}/hqdefault.jpg", wait_until="load", timeout=15000)
    natural_w = page.evaluate("document.images[0]?.naturalWidth || 0")
    if natural_w < 320:
        raise RuntimeError(f"thumbnail_not_decoded (width={natural_w})")
    preview_ms = int((time.monotonic() - t0) * 1000)

    cdp = page.context.new_cdp_session(page)
    meter = VideoMeter()
    cdp.on("Network.responseReceived", meter.response)
    cdp.on("Network.dataReceived", meter.chunk)
    cdp.send("Network.enable")
    cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
    cdp.send("Network.setBypassServiceWorker", {"bypass": True})

    t_start = time.monotonic()
    page.goto(f"https://www.youtube.com/watch?v={video_id}", wait_until="domcontentloaded", timeout=20000)
    if prepare:
        print(f"  [--prepare] Close any YouTube dialog/consent for {video_id} and press Enter...", flush=True)
        input()

    page.wait_for_function(PLAYER_JS, arg=video_id, timeout=15000)
    page.evaluate("document.querySelector('video.html5-main-video').muted = true")
    page.wait_for_timeout(1200)

    if page.locator("tp-yt-paper-dialog[aria-modal=true]:visible, [role=dialog][aria-modal=true]:visible").count():
        raise RuntimeError("interactive_dialog_visible (re-run with --prepare)")

    state = page.evaluate(PLAYER_JS, video_id)
    if state and state[3]:
        play_btn = page.locator("button.ytp-play-button").first
        if play_btn.is_visible():
            play_btn.click(timeout=3000)
        else:
            page.evaluate("document.getElementById('movie_player')?.playVideo?.()")

    page.wait_for_function(
        f"id => {{ const s = ({PLAYER_JS})(id); return s && !s[3] && s[0] > 0.1; }}",
        arg=video_id,
        timeout=10000,
    )
    startup_ms = int((time.monotonic() - t_start) * 1000)

    cur0, frames0, dec0, _, _ = page.evaluate(PLAYER_JS, video_id)
    last_t = cur0
    t_begin = t_progress = time.monotonic()
    max_stall_ms = 0

    while (time.monotonic() - t_begin) < duration_s:
        page.wait_for_timeout(500)
        st = page.evaluate(PLAYER_JS, video_id)
        if not st:
            continue
        cur, _, _, paused, _ = st
        now = time.monotonic()
        if cur > last_t + 0.05 and not paused:
            stall = int((now - t_progress) * 1000)
            if stall > max_stall_ms:
                max_stall_ms = stall
            last_t = cur
            t_progress = now
        else:
            stall = int((now - t_progress) * 1000)
            if stall > max_stall_ms:
                max_stall_ms = stall

    cur1, frames1, dec1, _, _ = page.evaluate(PLAYER_JS, video_id)
    played_ms = int(max(0.0, cur1 - cur0) * 1000)
    frames = max(0, int(frames1 - frames0))
    decoded_delta = max(0, int(dec1 - dec0))
    video_bytes = min(meter.received, decoded_delta) if decoded_delta > 0 else meter.received

    return {
        "video": video_id,
        "preview_ms": preview_ms,
        "startup_ms": startup_ms,
        "played_ms": played_ms,
        "frames": frames,
        "video_bytes": video_bytes,
        "net_bytes": meter.received,
        "rejected": meter.rejected,
        "max_stall_ms": max_stall_ms,
        "ggc_ips": sorted(meter.ggc_ips),
        "ggc_hosts": sorted(meter.ggc_hosts)[:3],
    }


def probe_youtube_chrome(
    summary: LiveSummary,
    *,
    mode: str,
    clips: int = 1,
    seconds: int = 20,
    android: bool = False,
    prepare: bool = False,
) -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        summary.add("youtube", "playwright", False, "playwright not installed (pip install playwright)")
        return

    raw_ids = os.environ.get("QB_VIDEOS", "").strip()
    video_ids = [v.strip() for v in raw_ids.split(",") if v.strip()] if raw_ids else list(DEFAULT_CLIPS)
    video_ids = video_ids[: max(1, min(3, clips))]

    with sync_playwright() as pw:
        browser = None
        context = None
        try:
            if android:
                browser = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
                context = browser.contexts[0] if browser.contexts else browser.new_context()
                page = context.new_page()
            else:
                browser = pw.chromium.launch(
                    channel="chrome",
                    headless=not prepare,
                    args=["--autoplay-policy=no-user-gesture-required"],
                )
                context = browser.new_context(viewport={"width": 1280, "height": 720})
                page = context.new_page()

            for idx, vid in enumerate(video_ids, start=1):
                try:
                    m = _measure_clip(page, vid, duration_s=seconds, prepare=prepare and idx == 1)
                    eu_ips = [ip for ip in m["ggc_ips"] if ip.startswith(EU_GGC_PREFIXES)]
                    min_bytes = MIB if seconds >= 20 else 512 * 1024
                    min_frames = max(60, seconds * 5)
                    ok = (
                        m["preview_ms"] <= 2500
                        and m["startup_ms"] <= 8000
                        and m["played_ms"] >= int(seconds * 700)
                        and m["frames"] >= min_frames
                        and m["video_bytes"] >= min_bytes
                        and m["max_stall_ms"] <= 2500
                    )
                    detail = (
                        f"preview={m['preview_ms']}ms start={m['startup_ms']}ms "
                        f"played={m['played_ms']}ms frames={m['frames']} "
                        f"video={m['video_bytes'] / MIB:.2f}MiB stall={m['max_stall_ms']}ms "
                        f"ggc={','.join(m['ggc_ips'][:3]) or '-'}"
                    )
                    if mode == "eu" and eu_ips:
                        if not ok:
                            detail += f" [EU_GGC_DETECTED:{','.join(eu_ips)}]"
                        else:
                            summary.add("youtube", f"clip{idx}:{vid}:ggc", True, f"EU GGC served ({','.join(eu_ips)}), verify local youtubei", warn=True)
                    summary.add("youtube", f"clip{idx}:{vid}", ok, detail)
                except Exception as exc:
                    summary.add("youtube", f"clip{idx}:{vid}", False, f"{type(exc).__name__}: {exc}")
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass


def probe_android_adb(summary: LiveSummary) -> bool:
    def adb(*args: str) -> str:
        return subprocess.check_output(["adb", *args], stderr=subprocess.PIPE, timeout=20).decode("utf-8", "replace").strip()

    try:
        state = adb("get-state")
        if state != "device":
            summary.add("android", "adb_device", False, f"unexpected state={state}")
            return False
    except Exception as exc:
        summary.add("android", "adb_device", False, f"phone not connected via ADB ({exc})")
        return False

    pkg = "com.quicbraslet.android"
    dumpsys_pkg = adb("shell", "dumpsys", "package", pkg)
    m_code = re.search(r"versionCode=(\d+)", dumpsys_pkg)
    m_name = re.search(r"versionName=([^\s]+)", dumpsys_pkg)
    summary.add(
        "android",
        "apk_installed",
        bool(m_code and m_name),
        f"v{m_name.group(1) if m_name else '?'} (versionCode={m_code.group(1) if m_code else '?'})",
    )

    services = adb("shell", "dumpsys", "activity", "services", pkg)
    vpn_up = ("BrasletVpnService" in services) and ("isForeground=true" in services)
    summary.add("android", "vpn_service", vpn_up, "BrasletVpnService foreground" if vpn_up else "VPN service not running")

    logs = adb("logcat", "-d", "-t", "200")
    bad_fallbacks = len(re.findall(r"\[АВТООТКАТ->TCP\]", logs))
    bad_strats = len(re.findall(r"ALL-STRAT-FAIL", logs))
    eu_ggc_hits = len(re.findall(r"173\.194\.\d+\.\d+", logs))
    summary.add(
        "android",
        "logcat_health",
        bad_strats == 0 and bad_fallbacks <= 2,
        f"fallbacks={bad_fallbacks} all_strat_fail={bad_strats} eu_173_194_refs={eu_ggc_hits}",
        warn=(bad_fallbacks > 0 or eu_ggc_hits > 0),
    )

    forwards = adb("forward", "--list")
    has_cdp = "tcp:9222 localabstract:chrome_devtools_remote" in forwards
    if not has_cdp:
        try:
            adb("forward", "tcp:9222", "localabstract:chrome_devtools_remote")
            has_cdp = True
        except Exception:
            has_cdp = False
    summary.add("android", "chrome_cdp", has_cdp, "adb forward tcp:9222 active" if has_cdp else "failed to forward tcp:9222")
    return vpn_up and has_cdp


def run_live(
    *,
    mode: str = "eu",
    clips: int = 1,
    seconds: int = 20,
    android: bool = False,
    prepare: bool = False,
) -> int:
    print(f"=== QuicBraslet LIVE RU SMOKE (platform={'android' if android else 'windows'}, mode={mode}) ===", flush=True)
    summary = LiveSummary()

    if android:
        ready = probe_android_adb(summary)
        if ready:
            probe_youtube_chrome(summary, mode=mode, clips=clips, seconds=seconds, android=True, prepare=prepare)
    else:
        probe_http_services(summary, mode=mode)
        probe_youtube_chrome(summary, mode=mode, clips=clips, seconds=seconds, android=False, prepare=prepare)

    failed = summary.failed
    print("", flush=True)
    if failed:
        layers = ", ".join(sorted({f.layer for f in failed}))
        print(f"VERDICT: PREFLIGHT LIVE BLOCKED ({len(failed)} failed: {layers})", flush=True)
        return 1
    print(f"VERDICT: PREFLIGHT LIVE PASS ({len(summary.results)} checks ok)", flush=True)
    return 0
