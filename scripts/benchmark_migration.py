"""Reproducible live RFC 9000 QUIC Connection Migration benchmark for QuicBraslet.

Spins up an isolated QuicBoosterProxy on 127.0.0.4:443 (does not touch WinDivert or any running
QuicBraslet instance), drives real Google Chrome / Edge HTTP/3 downloads through the proxy, and
prints exact measured wire bytes (Helper Ignition vs Direct post-migration), native RU RTT,
and Zero-MITM TCP bridge setup latencies.

Usage:
    python scripts/benchmark_migration.py
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.config import PUBLIC_EU_ENDPOINT, PUBLIC_EU_SPKI_PINS, PUBLIC_QUIC_TOKEN, parse_endpoint
from src.quic_proxy import QuicBoosterProxy
from src.relay_client import TokenRelayClient, _connect_helper_socket


def find_chromium() -> str:
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    raise FileNotFoundError("Chrome or Edge executable not found for HTTP/3 benchmark.")


def run_h3_dump(
    chrome: str,
    proxy: QuicBoosterProxy,
    domain: str,
    url: str,
    listen_ip: str = "127.0.0.4",
    timeout_s: float = 25.0,
) -> dict[str, object]:
    b = (
        proxy.totals.relay_tx,
        proxy.totals.relay_rx,
        proxy.totals.direct_tx,
        proxy.totals.direct_rx,
        proxy.total_switched_direct,
        proxy.total_fallbacks,
    )
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as ud:
        cmd = [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            f"--user-data-dir={ud}\\prof",
            f"--origin-to-force-quic-on={domain}:443",
            f"--host-resolver-rules=MAP {domain} {listen_ip}",
            "--enable-quic",
            "--dump-dom",
            url,
        ]
        res = subprocess.run(cmd, capture_output=True, timeout=timeout_s)
    dt = time.perf_counter() - t0
    a = (
        proxy.totals.relay_tx,
        proxy.totals.relay_rx,
        proxy.totals.direct_tx,
        proxy.totals.direct_rx,
        proxy.total_switched_direct,
        proxy.total_fallbacks,
    )
    r_b = (a[0] - b[0]) + (a[1] - b[1])
    d_b = (a[2] - b[2]) + (a[3] - b[3])
    tot = r_b + d_b
    return {
        "domain": domain,
        "wall_s": round(dt, 2),
        "body_bytes": len(res.stdout),
        "relay_bytes": r_b,
        "direct_bytes": d_b,
        "wire_total_bytes": tot,
        "direct_pct": round((d_b / tot * 100.0), 2) if tot > 0 else 0.0,
        "savings_x": round((tot / r_b), 1) if r_b > 0 else 0.0,
        "switched": a[4] - b[4],
        "fallbacks": a[5] - b[5],
    }


def main() -> int:
    chrome = find_chromium()
    host, port = parse_endpoint(PUBLIC_EU_ENDPOINT)
    print(f"Browser: {Path(chrome).name}")
    print(f"Helper:  {PUBLIC_EU_ENDPOINT} (TLS + SPKI pin)")

    relay = TokenRelayClient("EU", host, port, PUBLIC_QUIC_TOKEN, use_tls=True, spki_pins=PUBLIC_EU_SPKI_PINS)
    print(f"EU Helper handshake (TLS+SPKI+AUTH): {relay.connect_rtt_ms} ms\n")

    proxy = QuicBoosterProxy(listen_ip="127.0.0.4", listen_port=443, log_cb=lambda m: print(" ", m, flush=True))
    proxy.start_with_relays(relay, background=True)

    scenarios = [
        (
            "Babylon.js (~6.9 MB JS / ~1.6 MB brotli wire)",
            "cdnjs.cloudflare.com",
            "https://cdnjs.cloudflare.com/ajax/libs/babylonjs/7.36.0/babylon.js",
        ),
        (
            "Plotly.js (~4.5 MB JS / ~1.2 MB brotli wire)",
            "cdnjs.cloudflare.com",
            "https://cdnjs.cloudflare.com/ajax/libs/plotly.js/2.35.2/plotly.min.js",
        ),
        (
            "Monaco Editor (~3.9 MB JS / ~750 KB brotli wire)",
            "cdnjs.cloudflare.com",
            "https://cdnjs.cloudflare.com/ajax/libs/monaco-editor/0.52.0/min/vs/editor/editor.main.js",
        ),
        (
            "PDF.js worker (~1.4 MB JS / ~340 KB brotli wire)",
            "cdnjs.cloudflare.com",
            "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/4.4.168/pdf.worker.min.mjs",
        ),
        (
            "Cloudflare QUIC page (128 KB HTML)",
            "cloudflare-quic.com",
            "https://cloudflare-quic.com/",
        ),
    ]

    print("=== 1. RFC 9000 QUIC Connection Migration (Live Chrome HTTP/3) ===")
    for title, dom, url in scenarios:
        res = run_h3_dump(chrome, proxy, dom, url)
        print(
            f"[{title}] body={res['body_bytes']/1048576:.2f}MB | "
            f"helper={res['relay_bytes']/1024:.1f}KB | "
            f"direct={res['direct_bytes']/1024:.1f}KB ({res['direct_bytes']/1048576:.2f}MB) | "
            f"direct_share={res['direct_pct']:.2f}% | "
            f"vs_VPN={res['savings_x']:.1f}x less server traffic | "
            f"sw={res['switched']} fb={res['fallbacks']} ({res['wall_s']}s)",
            flush=True,
        )

    print("\n=== 2. Native RU Services Direct TCP Connect (Bypassed / Zero Detour) ===")
    for ru in ("ya.ru", "vk.com", "ozon.ru"):
        t0 = time.perf_counter()
        s = socket.create_connection((ru, 443), timeout=5)
        ms = int((time.perf_counter() - t0) * 1000)
        s.close()
        print(f"  {ru:12s} -> {ms} ms (direct)")

    print("\n=== 3. Zero-MITM TCP Bridge Setup Latency (via Public EU Helper) ===")
    for target in ("chatgpt.com", "claude.ai", "gemini.google.com", "grok.com", "rutracker.org", "flibusta.is"):
        t0 = time.perf_counter()
        s = _connect_helper_socket(host, port, use_tls=True, spki_pins=PUBLIC_EU_SPKI_PINS, timeout=6.0)
        s.sendall(f"AUTH {PUBLIC_QUIC_TOKEN} TCP_BRIDGE {target} 443\n".encode("ascii"))
        buf = b""
        while b"\n" not in buf and len(buf) < 256:
            ch = s.recv(256)
            if not ch:
                break
            buf += ch
        line = buf.split(b"\n", 1)[0].decode("ascii", "replace").strip()
        ms = int((time.perf_counter() - t0) * 1000)
        s.close()
        print(f"  {target:20s} -> {line} ({ms} ms)")

    proxy.stop()
    relay.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
