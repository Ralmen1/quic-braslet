<div align="center">

**Русский** | [English](README.en.md)

# QuicBraslet

**Открытая клиентская реализация академической техники QUIC Connection Migration (RFC 9000 / QUICstep / Stork) для Windows и Android (без root)**  
Через сервер-помощник проходят только стартовые 5-16 КБ рукопожатия, остальной трафик идёт напрямую на ваш IP: в сотни раз легче обычного VPN, без поломки банков РФ, Госуслуг и игр + автономный Локальный режим и прозрачный Telegram без прокси

[![Release](https://img.shields.io/github/v/release/Ralmen1/quic-braslet?label=%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C&color=00df9a&style=for-the-badge)](https://github.com/Ralmen1/quic-braslet/releases/latest)
[![Telegram](https://img.shields.io/badge/Telegram-%D0%9A%D0%B0%D0%BD%D0%B0%D0%BB%20%D0%B8%20%D1%87%D0%B0%D1%82-26A5E4?style=for-the-badge)](https://t.me/quicbraslet)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-1f6feb?style=for-the-badge)](#windows-скачать-и-запустить)
[![Android](https://img.shields.io/badge/Android-8--15%20%2F%20TV%20%28%D0%B1%D0%B5%D0%B7%20root%29-3fb950?style=for-the-badge)](#android-без-root)
[![RFC 9000](https://img.shields.io/badge/Protocol-RFC%209000%20QUIC%20Migration-00df9a?style=for-the-badge)](#основа-проекта-техника-рукопожатия-rfc-9000--quicstep--stork)
[![Zero MITM](https://img.shields.io/badge/Zero--MITM-%D0%91%D0%B5%D0%B7%20%D0%BF%D0%BE%D0%B4%D0%BC%D0%B5%D0%BD%D1%8B%20SSL-3fb950?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-30363d?style=for-the-badge)](LICENSE)

<br />

<img src="docs/how_it_works.png" alt="Сравнение архитектур: обычный VPN vs классический DPI-обход vs QUIC Connection Migration в QuicBraslet" width="880" />

</div>

---

## Основа проекта: техника рукопожатия RFC 9000 / QUICstep / Stork

В 2025-2026 годах вышли две сетевые исследовательские работы, показавшие новый класс обхода без полного VPN-туннеля: **QUICstep** (Princeton University, PoPETs 2026) и **Stork** ([arXiv:2610.06179](https://arxiv.org/abs/2610.06179)). **QuicBraslet v2.0.0** переносит эту концепцию в нативное кроссплатформенное приложение (написано с нуля на **Rust** для Windows и **Kotlin** для Android, не является форком или обёрткой над `winws`/Zapret).

В отличие от обычного VPN, который прогоняет через удалённый сервер **100% трафика** (режет скорость, повышает пинг в играх, перегружает канал VPS и ломает российские банки), **QuicBraslet разделяет рукопожатие и основной поток:**

1. **Старт через помощник (5-16 КБ):** при установке QUIC-соединения клиент читает только открытый заголовок RFC 9001 Initial (Zero-MITM, без расшифровки трафика) и проводит короткое рукопожатие через лёгкий сервер-помощник.
2. **Миграция соединения на ваш IP (RFC 9000):** после старта (включая `Post-Header` и `Ping-Pong` для чанкового видео) клиент переключает сокет напрямую на ваш физический интерфейс. Удалённый сервер по стандарту **RFC 9000 (Connection Migration / NAT Rebinding)** принимает новый адрес без разрыва сессии.
3. **Основной поток идёт напрямую:** 95-98% объёма мигрировавшего QUIC-видеопотока (`googlevideo.com` и др.) загружается напрямую на полной скорости вашего провайдера без нагрузки на сервер. При пропадании прямого пути срабатывает автооткат за `1.0 с`.

Дополнительно в одном клиенте объединены:
- **Zero-MITM TCP-мост** для сервисов с геоблоком по IP (ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker, Flibusta).
- **Автономный Локальный режим (0 серверов)** для Windows (нативный Rust + WinDivert + `SPLIT_0300_0304` + `Evo-Engine` + `StallBreak` + Discord Voice) и Android без root (адаптивный автоподбор 8 стратегий + `Evo-Engine`).
- **4-уровневый авто-защищённый DNS (DoT/DoH с `SPLIT_0300_0304` + DNS-over-TCP:53 + DNS помощника):** автоматически обходит блокировку и подмену обычного UDP:53 у провайдеров.
- **DNS-Ignition (`q.rutrakcer.com`):** резервное зажигание QUIC через DNS, если прямой UDP к серверу-помощнику заблокирован.
- **Прозрачный Telegram без настройки прокси** (прямой IPv6/IPv4 DC с пост-SYN проверкой -> Cloudflare WSS с разрезом ClientHello, 0 байт на сервере).

---

## Сравнение подходов (архитектурно)

| Критерий | Обычный VPN | Классический DPI-обход (Zapret / ByeDPI) | **QuicBraslet (гибрид: RFC 9000 + локальный движок)** |
|---|---|---|---|
| **Доля трафика через сервер** | **100% всего трафика** | 0% | **Только рукопожатие 5-16 КБ** (в QUIC) или **0%** (Локальный режим) |
| **Скорость тяжёлого видео (YouTube)** | Ограничена каналом и нагрузкой VPN | Полная скорость провайдера | **Полная скорость провайдера напрямую** |
| **Пинг в онлайн-играх** | Выше из-за маршрута через VPN | Не меняется | **Не меняется (игры и РФ-подсети не затрагиваются)** |
| **Банки РФ, Госуслуги, маркетплейсы** | Часто ломаются / нужен split-tunnel | Работают напрямую | **Работают напрямую (автоисключение на ПК и Android)** |
| **Нагрузка на собственный VPS** | Терабайты трафика | Сервер не нужен | **Минимальная (хватает самого простого VPS)** |
| **Android без root** | Да | Требует ручного подбора флагов (ByeDPI) | **Да, из коробки (автоподбор 6 стратегий)** |
| **Telegram без прокси в клиенте** | Да | Требует сторонний прокси | **Да, прозрачно на Windows и Android (0 КБ на VPS)** |
| **Сервисы с геоблоком (ChatGPT, Claude)** | Да | Нет (геоблок по IP) | **Да (Zero-MITM TCP-мост в Онлайн-режиме)** |

---

## Живые замеры (воспроизводимый бенчмарк)

Реальные измерения на живом Google Chrome (HTTP/3, RFC 9000) через `QuicBoosterProxy` и встроенный EU-помощник (`12.12.2026`, Windows 11, домашний провайдер в РФ). Любой желающий может воспроизвести этот тест у себя командой `python scripts/benchmark_migration.py`.

| Сценарий (Chrome HTTP/3) | Объём ответа | Через помощник (старт) | Напрямую на свой IP | Доля напрямую | Экономия vs VPN | Откаты |
|---|---:|---:|---:|---:|---:|---:|
| `Babylon.js` (`cdnjs.cloudflare.com`) | 6.09 МБ (brotli ~0.92 МБ) | **9.1 КБ** | **931.9 КБ** | **99.03%** | **103.4x** | `0` |
| `Plotly.js` (`cdnjs.cloudflare.com`) | 4.52 МБ (brotli ~0.97 МБ) | **10.3 КБ** | **981.7 КБ** | **98.96%** | **96.6x** | `0` |
| `Monaco Editor` (`cdnjs.cloudflare.com`) | 3.68 МБ (brotli ~0.74 МБ) | **9.1 КБ** | **745.9 КБ** | **98.79%** | **82.9x** | `0` |
| `PDF.js worker` (`cdnjs.cloudflare.com`) | 1.32 МБ (brotli ~0.33 МБ) | **9.2 КБ** | **331.6 КБ** | **97.31%** | **37.2x** | `0` |
| `cloudflare-quic.com` (HTML) | 128 КБ (brotli ~29 КБ) | **10.2 КБ** | **19.1 КБ** | **65.06%** | **2.9x** | `0` |

- **Расход помощника константен (~9-10 КБ на старт соединения):** чем длиннее поток, тем выше доля прямого трафика (уже на 1 МБ сжатого потока экономия превышает **100x** по сравнению с обычным VPN, а на многомегабайтном видео стремится к 99.9%).
- **Российские сервисы идут напрямую без крюка через EU (`226 мс`):** в том же прогоне `ya.ru` -> `29 мс`, `ozon.ru` -> `36 мс`, `vk.com` -> `39 мс`.
- **Zero-MITM TCP-мост (установка соединения через EU):** `chatgpt.com` `207 мс`, `gemini.google.com` `215 мс`, `claude.ai` `240 мс`, `rutracker.org` `248 мс`, `grok.com` `255 мс`, `flibusta.is` `269 мс`.

---

## Интерфейс Swiss Minimal 2.0 (Windows и Android)

<p align="center">
  <img src="docs/preview_online.png" alt="QuicBraslet - главный экран (тёмная тема, Онлайн)" width="270" />
  &nbsp;
  <img src="docs/preview_local.png" alt="QuicBraslet - главный экран (светлая тема, Локальный)" width="270" />
  &nbsp;
  <img src="docs/preview_stats.png" alt="QuicBraslet - статистика сеанса и график 30 с" width="270" />
</p>

<p align="center">
  <img src="docs/preview_settings.png" alt="Настройки - 6 разделов" width="210" />
  &nbsp;
  <img src="docs/preview_ring.png" alt="Настройка кольца и орбиты" width="210" />
  &nbsp;
  <img src="docs/preview_servers.png" alt="Профили серверов v2" width="210" />
  &nbsp;
  <img src="docs/preview_console.png" alt="Консоль с поиском и фильтрами" width="210" />
</p>

- **Единый минималистичный интерфейс** на Windows (нативный **Rust + WebView2**, архив `~1.7 МБ`, без Python) и Android (Kotlin, APK `~1.6 МБ`): светлая и тёмная темы, настраиваемое кольцо (5 палитр, толщина 1-6 px, период орбиты, свечение, учёт системного Reduce Motion).
- **Профили серверов v2:** встроенный EU-помощник + любое число своих VPS, отменяемая проверка связи с реальным RTT и безопасный откат при ошибке. Токены шифруются средствами ОС (**Windows DPAPI** / **Android Keystore AES-256-GCM**).
- **Живая телеметрия и консоль:** реальный 30-секундный график скорости/трафика, структурированный журнал с поиском, 5 фильтрами и автоматическим маскированием секретов.
- **Быстрое управление:** системный трей Windows, виджет рабочего стола Android и плитка в шторке быстрых настроек.
- **Открытый код, автообновление и Beta-канал:** релизы собираются в GitHub Actions, автообновление проверяет `SHA256SUMS.txt` перед установкой. В «Настройки -> О приложении» можно включить **«Тестовые обновления (Beta)»** для ранней проверки тестовых сборок перед общим релизом.

<p align="center">
  <img src="docs/preview_tray.png" alt="Окно системного трея Windows" width="260" />
</p>

---

## Режимы работы

| Режим | Сервер | Что работает | Примечания |
|---|---|---|---|
| **Онлайн (Встроенный EU)** | Встроен из коробки (SPKI TLS-пиннинг) | **QUIC-рукопожатие RFC 9000 (миграция на ваш IP)** + ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker, Flibusta + прозрачный Telegram | Публичный помощник с лимитом `64 КБ / 15 с` на старт QUIC и списком доменов; при пиковой нагрузке общий IP может ловить капчи |
| **Онлайн (Свой VPS)** | Ваш Linux VPS за 1 минуту (`helper_server.py`) | Всё выше + **Instagram**, Facebook, произвольные домены, свой SPKI-пин и опциональный 2-й узел для Anycast PoP | Личный IP без общей очереди; мигрировавшие QUIC-потоки идут напрямую, а сайты с геоблоком идут через Zero-MITM TCP-мост |
| **Локальный** | Не нужен (0 КБ на VPS) | YouTube, Discord (чат + голос), RuTracker, Flibusta, X, прозрачный Telegram без прокси | Автономный движок: Windows (WinDivert + PAWS/SNI) и Android без root (автоподбор 6 стратегий) |

---

## Быстрый старт

### Windows: скачать и запустить
1. Скачайте **`QuicBraslet-windows-x64.zip`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и распакуйте в любую папку.
2. Запустите **`QuicBraslet.exe`** (подтвердите права администратора для системного драйвера WinDivert).
3. Выберите режим **`Онлайн`** или **`Локальный`** и нажмите на центральное кольцо.

> При выходе новой версии приложение скачивает архив, сверяет SHA-256 по `SHA256SUMS.txt` и обновляется автоматически. Журнал обновлений сохраняется в `%TEMP%\QuicBraslet_updates\last_update.log`.

### Android (без root)
1. Скачайте **`QuicBraslet-android.apk`** (`~1.6 МБ`) со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и установите на смартфон или ТВ-приставку (Android 8-15 / Android TV, root не требуется).
2. Подтвердите создание локального системного VPN-профиля (`VpnService` + нативный `hev-socks5-tunnel`).
3. Выберите **`Онлайн`** или **`Локальный`** и нажмите на кольцо (на ТВ поддерживается управление с пульта D-pad). При желании добавьте виджет на рабочий стол или плитку в шторку быстрых настроек.
4. Российские банки (Сбер, Т-Банк, ВТБ, Альфа-Банк и др.), Госуслуги, Ozon, Wildberries, Яндекс и VK автоматически исключены из туннеля.

### Свой сервер-помощник за 1 минуту (опционально)
Для Instagram, любых своих доменов и выделенного IP поднимите `helper_server.py` на любом Linux VPS с Python 3.10+ (сторонние pip-пакеты не требуются):

```bash
# 1. Сгенерируйте криптостойкий ASCII-токен (base64url, без кириллицы и пробелов)
TOKEN=$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=')

# 2. Запустите сервер-помощник (самоподписанный TLS-сертификат создастся автоматически)
python3 server/helper_server.py --listen 0.0.0.0 --port 8443 --token "$TOKEN"

# 3. Выведите готовую ссылку-подписку quicbraslet:// и QR-код (с TLS SPKI-пином)
python3 server/helper_server.py --port 8443 --token "$TOKEN" --print-uri YOUR_SERVER_IP --uri-name "Мой сервер" --qr
```

На телефоне отсканируйте QR-код обычной камерой или нажмите **«Вставить»** в разделе `Серверы` (Windows / Android) для импорта в 1 клик.

Опционально получите SHA-256 SPKI-отпечаток сертификата для жёсткого TLS-пиннинга в клиенте:

```bash
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 | awk '{print $2}'
```

Затем откройте **Настройки -> Серверы -> `+`**, введите `IP_сервера:8443`, токен (и при желании SPKI-пин), нажмите **Проверить**, выберите профиль и отметьте нужные группы или свои домены в разделе **Сервисы и домены**. Для автозапуска на VPS есть готовый юнит [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

---

<details>
<summary><b>Технические детали: архитектура RFC 9000 Migration, локальный движок и защита сервера</b></summary>

1. **QUIC Connection Migration (RFC 9000 / QUICstep / Stork):**
   - На Windows WinDivert перехватывает DNS управляемых доменов и направляет поток на локальный порт `443`, где одновременно работают UDP QUIC-движок (`src/quic_core.py`, `src/quic_proxy.py`) и TCP SNI-мост (`src/relay_client.py`). На Android ту же задачу решает `VpnService` + `hev-socks5-tunnel` + `VpnService.protect()`.
   - Клиент разбирает только публичный заголовок RFC 9001 Initial (для извлечения SNI без MITM), прогоняет стартовые 5-16 КБ через `helper_server.py`, затем переводит сокет напрямую на физический интерфейс.
   - Защита от разрывов: перехват `Stateless Reset`, автооткат при `1.0 с` тишины прямого пути, `Post-Header` и `Ping-Pong` для чанкового видео `googlevideo.com`, удалённый IPv4-only DNS.
   - Геоблокированные TCP-сервисы проходят через Zero-MITM TCP-мост (сервер никогда не расшифровывает HTTPS и не подменяет сертификаты).
2. **Локальный режим (0 серверов):**
   - **Windows:** чистый Python + WinDivert (`src/engine.py`): RFC 7323 PAWS (`TCP Timestamp -600000`) фейк TLS ClientHello + разрез ClientHello по SNI + локальный обход Discord Voice (`UDP 50000-50100`, `19294-19344`).
   - **Android (без root):** адаптивный движок из 6 стратегий (`TLSREC_OOB`, `DISOOB_MID`, `DISORDER`, `HDR_SPLIT` и др.) с кэшированием победившей стратегии по домену и сбросом при смене сети Wi-Fi / 4G.
3. **Прозрачный обход Telegram (Zero-VPS):**
   - Автоматическое определение трафика Telegram DC (MTProto) на Windows (`src/tg_ws_bridge.py`) и Android (`TelegramWsBridge.kt`).
   - Каскад без нагрузки на сервер: прямой IPv6 DC -> Cloudflare IPv6 WebSocket (WSS) -> IPv4 WSS с разрезом TLS ClientHello.
4. **Защита `helper_server.py`:**
   - TLS 1.2+ по умолчанию, constant-time проверка токена (`hmac.compare_digest` по байтам).
   - **SSRF-фильтр:** запрет loopback, RFC1918, CGNAT, link-local, multicast и зарезервированных подсетей.
   - **Анти-абуз лимиты:** `--max-quic-kb 64`, `--max-quic-sec 15`, `--quic-ports 443`, `--max-conns 512`, `--max-conns-per-ip 64`, опции `--disable-tcp-bridge` и `--allow-domains`.

Подробности модели угроз и защиты описаны в [SECURITY.md](SECURITY.md).

</details>

<details>
<summary><b>Запуск из исходников, сборка и автотесты</b></summary>

### Windows (Rust 1.85+ / MSVC)
```powershell
git clone https://github.com/Ralmen1/quic-braslet.git
cd quic-braslet
python scripts/fetch_windivert.py

# Автотесты нативного Rust-движка
cd rust
cargo test

# Сборка портативного QuicBraslet-windows-x64.zip (~1.7 МБ)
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

</details>

---

## Дорожная карта

- Третий режим **`Авто`** с полноценной политикой маршрутизации на уровне движка (единый контроллер правил для Windows и Android).
- Ручной выбор приложений для исключения или туннелирования на Android.
- Автозапуск и восстановление сеанса на Windows по явному согласию пользователя.
- Диагностика провайдера и экспорт очищенного от секретов отчёта в один клик.

---

## История изменений и безопасность

- Список релизов и исправлений: [CHANGELOG.md](CHANGELOG.md)
- Модель безопасности и сообщение об уязвимостях: [SECURITY.md](SECURITY.md)

## Лицензии и сторонние компоненты

- Исходный код `QuicBraslet`: [MIT License](LICENSE).
- [WinDivert 2.2.2](https://github.com/basil00/WinDivert): двойная лицензия GNU LGPLv3 / GPLv2 (загружается скриптом `scripts/fetch_windivert.py` с проверкой SHA-256).
- [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel): MIT License (загружается скриптом `scripts/fetch_android_deps.py` с проверкой SHA-256).
- [wry / tao](https://github.com/tauri-apps/wry): Apache-2.0 / MIT (используется в нативном Windows WebView2 интерфейсе).
