<div align="center">

[Русский](README.md) | **English**

# QuicBraslet

**Open-source client implementation of RFC 9000 QUIC Connection Migration (QUICstep / Stork) for Windows and Android (no root)**  
Only the initial 5-16 KB handshake traverses a lightweight helper server while bulk media migrates directly back to your native IP: orders of magnitude lighter than a full VPN, with native gaming latency, zero broken local banking apps, standalone zero-server local mode, and transparent proxy-free Telegram bypass

[![Release](https://img.shields.io/github/v/release/Ralmen1/quic-braslet?label=Download&color=00df9a&style=for-the-badge)](https://github.com/Ralmen1/quic-braslet/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-Channel%20%26%20Chat-26A5E4?style=for-the-badge)](https://t.me/quicbraslet)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-1f6feb?style=for-the-badge)](#windows-quick-start)
[![Android](https://img.shields.io/badge/Android-8--15%20%2F%20TV%20%28no%20root%29-3fb950?style=for-the-badge)](#android-no-root)
[![RFC 9000](https://img.shields.io/badge/Protocol-RFC%209000%20QUIC%20Migration-00df9a?style=for-the-badge)](#core-technique-rfc-9000-quic-connection-migration-quicstep--stork)
[![Zero MITM](https://img.shields.io/badge/Zero--MITM-No%20TLS%20Interception-3fb950?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-30363d?style=for-the-badge)](LICENSE)

<br />

<img src="docs/how_it_works_en.png" alt="Architecture comparison: Traditional VPN vs Local DPI tools vs QuicBraslet RFC 9000 QUIC Migration" width="880" />

</div>

---

## Core Technique: RFC 9000 QUIC Connection Migration (QUICstep / Stork)

Recent 2025-2026 networking research introduced a new class of lightweight circumvention without full VPN tunneling: **QUICstep** (Princeton University, PoPETs 2026) and **Stork** ([arXiv:2610.06179](https://arxiv.org/abs/2610.06179)). **QuicBraslet v2.0.0** brings this design into a native daily-driver desktop and mobile app written from scratch in **Rust** (Windows) and **Kotlin** (Android) — not a fork or GUI wrapper around `winws`/Zapret.

Whereas a traditional VPN routes **100% of your traffic** through a remote server (throttling bandwidth, adding gaming ping, overloading VPS capacity, and breaking local banking/government services), **QuicBraslet decouples the handshake from the bulk transfer:**

1. **Handshake ignition via helper (5-16 KB):** When initiating a QUIC connection (e.g., YouTube video on `googlevideo.com`), the client parses only the public RFC 9001 Initial header (Zero-MITM, zero certificate substitution) and relays the initial handshake packets through a tiny helper server (`server/helper_server.py`, Python 3.10+ stdlib only).
2. **Instant connection migration back to native IP (RFC 9000):** Once the session is established (with `Post-Header` and `Ping-Pong` support for chunked video), the client migrates the UDP socket directly onto the host physical network interface. Per **RFC 9000 (Connection Migration / NAT Rebinding)**, the remote server validates the new client address without dropping the connection.
3. **Direct full-speed media transfer:** 95-98% of migrated QUIC media volume flows directly at full ISP speed with zero helper bandwidth load. If the direct path stalls, automatic fallback triggers within `1.0 s`.

In the same client, QuicBraslet also includes:
- **Zero-MITM TCP bridge** for IP geo-blocked services (ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, etc.).
- **Zero-server Local mode** on Windows (native Rust + WinDivert + `SPLIT_0300_0304` + `Evo-Engine` + `StallBreak` + Discord Voice decoy) and non-root Android (adaptive 8-strategy engine + `Evo-Engine`).
- **4-layer auto-encrypted DNS (DoT/DoH with `SPLIT_0300_0304` + DNS-over-TCP:53 + helper DNS):** automatically bypasses ISP UDP:53 DNS blocking and poisoning.
- **DNS-Ignition (`q.rutrakcer.com`):** fallback QUIC ignition over DNS when direct UDP to the helper is blocked.
- **Transparent zero-VPS Telegram bypass** (no proxy setup inside Telegram): direct IPv6/IPv4 DC with post-SYN validation -> Cloudflare WSS with TLS ClientHello split.

---

## Architectural Comparison

| Property | Traditional VPN | Local DPI Desync (Zapret / ByeDPI) | **QuicBraslet (Hybrid: RFC 9000 + Local Engine)** |
|---|---|---|---|
| **Traffic routed through server** | **100% of all traffic** | 0% | **5-16 KB handshake only** (QUIC) or **0%** (Local mode) |
| **Heavy video throughput (4K YouTube)** | Capped by VPN server & exit load | Full ISP speed | **Full ISP speed directly** |
| **Online gaming latency** | Higher due to VPN detour | Unchanged | **Unchanged (games & local subnets untouched)** |
| **Local banks & regional services** | Often break / require split-tunneling | Direct | **Direct (automatic exclusions on Windows & Android)** |
| **Self-hosted VPS bandwidth cost** | Terabytes / high-bandwidth VPS | None | **Minimal (runs comfortably on the cheapest VPS)** |
| **Non-root Android UX** | Yes | Manual CLI flags (ByeDPI) | **One-click with 6-strategy auto-selection** |
| **Telegram without in-app proxy config** | Yes | Requires separate proxy | **Transparent on Windows & Android (0 KB VPS load)** |
| **IP geo-blocked AI/web services** | Yes | No | **Yes (Zero-MITM TCP bridge in Online mode)** |

---

## Verified Live Benchmarks (Reproducible)

Real wire measurements captured with stock Google Chrome (HTTP/3, RFC 9000) through `QuicBoosterProxy` and the EU helper (`2026-12-12`, Windows 11, residential ISP). Anyone can reproduce these exact tests locally via `python scripts/benchmark_migration.py`.

| Scenario (Live Chrome HTTP/3) | Payload | Helper Ignition | Direct Post-Migration | Direct Share | vs Full VPN | Fallbacks |
|---|---:|---:|---:|---:|---:|---:|
| `Babylon.js` (`cdnjs.cloudflare.com`) | 6.09 MB (brotli ~0.92 MB) | **9.1 KB** | **931.9 KB** | **99.03%** | **103.4x less** | `0` |
| `Plotly.js` (`cdnjs.cloudflare.com`) | 4.52 MB (brotli ~0.97 MB) | **10.3 KB** | **981.7 KB** | **98.96%** | **96.6x less** | `0` |
| `Monaco Editor` (`cdnjs.cloudflare.com`) | 3.68 MB (brotli ~0.74 MB) | **9.1 KB** | **745.9 KB** | **98.79%** | **82.9x less** | `0` |
| `PDF.js worker` (`cdnjs.cloudflare.com`) | 1.32 MB (brotli ~0.33 MB) | **9.2 KB** | **331.6 KB** | **97.31%** | **37.2x less** | `0` |
| `cloudflare-quic.com` (HTML) | 128 KB (brotli ~29 KB) | **10.2 KB** | **19.1 KB** | **65.06%** | **2.9x less** | `0` |

- **Constant ~9-10 KB helper overhead per flow:** As stream size grows, direct share climbs rapidly (>100x lower server bandwidth than a VPN at ~1 MB wire size, approaching 99.9% on long video streams).
- **Direct regional latency (no EU detour of `226 ms`):** In the same run, direct local TCP connects remained native (`29-39 ms`).
- **Zero-MITM TCP bridge setup via EU helper:** `chatgpt.com` `207 ms`, `gemini.google.com` `215 ms`, `claude.ai` `240 ms`, `rutracker.org` `248 ms`, `grok.com` `255 ms`, `flibusta.is` `269 ms`.

---

## Swiss Minimal 2.0 UI (Windows & Android)

<p align="center">
  <img src="docs/preview_online.png" alt="QuicBraslet - Dark theme, Online mode" width="270" />
  &nbsp;
  <img src="docs/preview_local.png" alt="QuicBraslet - Light theme, Local mode" width="270" />
  &nbsp;
  <img src="docs/preview_stats.png" alt="QuicBraslet - Live 30s speed and traffic chart" width="270" />
</p>

<p align="center">
  <img src="docs/preview_settings.png" alt="Settings overview" width="210" />
  &nbsp;
  <img src="docs/preview_ring.png" alt="Customizable power ring" width="210" />
  &nbsp;
  <img src="docs/preview_servers.png" alt="Multi-profile v2 server list" width="210" />
  &nbsp;
  <img src="docs/preview_console.png" alt="Structured event console with filters" width="210" />
</p>

- **Unified minimal interface** across Windows (native **Rust + WebView2**, `~1.7 MB` portable zip, zero Python runtime) and native Android (Kotlin, `~1.6 MB` APK): Dark & Light themes, customizable continuous-orbit power ring (5 palettes, 1-6 px stroke, orbit period, glow, OS Reduce Motion support).
- **Multi-profile servers (v2):** Built-in SPKI-pinned community EU helper + arbitrary self-hosted VPS profiles, cancellable connection probe with live RTT, safe rollback on switch failure, OS-encrypted tokens (**Windows DPAPI** / **Android Keystore AES-256-GCM**).
- **Real-time telemetry & console:** Live 30-second dual-series speed/volume chart, searchable structured console with 5 category filters and automatic secret redaction before buffering.
- **Quick controls:** Windows system tray, Android home screen widget, and Quick Settings tile.
- **Verifiable builds & Beta opt-in channel:** Open-source MIT code built transparently in GitHub Actions; in-app updater enforces `SHA256SUMS.txt` verification on both platforms. Users can opt into **Beta pre-release updates** in `Settings -> About`.

<p align="center">
  <img src="docs/preview_tray.png" alt="Windows system tray popup" width="260" />
</p>

---

## Operating Modes

| Mode | Server | Capabilities | Notes |
|---|---|---|---|
| **Online (Built-in EU)** | Included out-of-the-box (SPKI TLS-pinned) | **RFC 9000 QUIC handshake migration** + ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker, Flibusta + transparent Telegram | Public helper enforces `64 KB / 15 s` QUIC ignition cap and strict domain allowlist; shared IP may see captchas under heavy load |
| **Online (Self-Hosted VPS)** | Your Linux VPS in 1 command (`helper_server.py`) | Everything above + **Instagram**, Facebook, arbitrary custom domains, custom SPKI pin, optional secondary helper for Anycast PoP matching | Dedicated private IP; migrated QUIC media stays direct while geo-blocked TCP sites use the Zero-MITM TCP bridge |
| **Local** | None (0 KB VPS load) | YouTube, Discord (chat + voice), RuTracker, Flibusta, X, transparent Telegram | Fully autonomous: Windows WinDivert PAWS/SNI + non-root Android 6-strategy auto-picker |

---

## Quick Start

### Windows Quick Start
1. Download **`QuicBraslet-windows-x64.zip`** from **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** and extract to any folder.
2. Run **`QuicBraslet.exe`** (approve UAC Administrator prompt for the WinDivert driver).
3. Select **`Онлайн`** (Online) or **`Локальный`** (Local) and click the central power ring.

### Android (no root)
1. Download **`QuicBraslet-android.apk`** (`~1.6 MB`) from **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** and install on phone or TV box (Android 8-15 / Android TV, no root required).
2. Approve the local Android `VpnService` profile (`hev-socks5-tunnel`).
3. Choose **Online** or **Local** and tap the ring (D-pad remote supported on TV boxes; optional home widget and Quick Settings tile available).

### Self-Hosted Helper Server (1 Minute, Optional)
Run `server/helper_server.py` on any Linux VPS with Python 3.10+ (zero external pip dependencies):

```bash
# 1. Generate a strong ASCII base64url token
TOKEN=$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=')

# 2. Launch helper server (auto-generates self-signed TLS cert via openssl)
python3 server/helper_server.py --listen 0.0.0.0 --port 8443 --token "$TOKEN"

# 3. Print a ready-to-import quicbraslet:// subscription URI and terminal QR code (with SPKI pin)
python3 server/helper_server.py --port 8443 --token "$TOKEN" --print-uri YOUR_SERVER_IP --uri-name "My Server" --qr
```

Scan the QR code with your phone camera or tap **Paste** in `Servers` (Windows / Android) for 1-tap import.

Optionally extract the SHA-256 SPKI fingerprint for strict TLS pinning in the client:

```bash
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 | awk '{print $2}'
```

Then open **Settings -> Servers -> `+`** in the app, enter `YOUR_IP:8443` and token (plus optional SPKI pin), test connectivity, and activate the profile. A hardened systemd unit is provided in [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

---

## Build From Source & Automated Tests

### Windows (Rust 1.85+ / MSVC)
```powershell
git clone https://github.com/Ralmen1/quic-braslet.git
cd quic-braslet
python scripts/fetch_windivert.py

# Native Rust engine & updater tests
cd rust
cargo test

# Build portable QuicBraslet-windows-x64.zip (~1.7 MB)
cd ..
python scripts/package_windows.py --build --no-fetch
```

### Android (JDK 17 + Android SDK 35)
```bash
python scripts/fetch_android_deps.py
cd android
./gradlew testDebugUnitTest
./gradlew assembleRelease
```

---

## Security, Changelog & Third-Party Licenses

- Security model & responsible disclosure: [SECURITY.md](SECURITY.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- `QuicBraslet` source code: [MIT License](LICENSE).
- [WinDivert 2.2.2](https://github.com/basil00/WinDivert): dual-licensed GNU LGPLv3 / GPLv2 (fetched with SHA-256 verification via `scripts/fetch_windivert.py`).
- [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel): MIT License (fetched with SHA-256 verification via `scripts/fetch_android_deps.py`).
- [wry / tao](https://github.com/tauri-apps/wry): Apache-2.0 / MIT (used in the native Windows WebView2 UI).
