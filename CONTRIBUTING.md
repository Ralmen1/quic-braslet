# Contributing to QuicBraslet

Thank you for your interest in contributing to **QuicBraslet**! Contributions, bug reports, protocol improvements, and documentation fixes are welcome.

## Development Setup

### Windows (Python 3.12+)

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python scripts/fetch_windivert.py
```

### Android (JDK 17 + Android SDK)

```bash
python scripts/fetch_android_deps.py
cd android
./gradlew testDebugUnitTest
```

## Running Verification Checks

Before opening a pull request, run the built-in preflight checks:

```bash
python -m preflight auto
```

This verifies:
- Python syntax compilation across all modules
- Source privacy scan (no hardcoded tokens, secrets, or private endpoints)
- SHA-256 verification of cached WinDivert drivers
- Core protocol, UI, and regression test suites

## Pull Request Guidelines

1. Keep changes focused and minimal: one bug fix or feature per pull request.
2. Add or update unit tests for any protocol, routing, or UI state change.
3. Never commit secrets, personal server endpoints, tokens, keystores, or build artifacts.
4. Preserve the Zero-MITM architecture (no root CA installation or TLS decryption).
5. Ensure both `python -m preflight auto` and `./gradlew testDebugUnitTest` (if touching Android) pass cleanly.

## Reporting Bugs

Use the issue templates in `.github/ISSUE_TEMPLATE/` and include:
- Platform (Windows / Android) and app version
- Mode (Online / Local) and network type (Wi-Fi / 4G / IPv6)
- Exact symptoms and sanitized logs (never share tokens or personal IPs)
