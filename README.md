<div align="center">

# QuicBraslet

**Новая техника обхода на базе рукопожатия RFC 9000 (QUIC Connection Migration) для Windows и Android (без root)**  
Через помощник уходят только стартовые 5-16 КБ рукопожатия, а сам трафик льётся напрямую на ваш IP: быстрее и чище любого VPN, без батников Zapret и без поломки банков РФ, Госуслуг и игр

[![Release](https://img.shields.io/github/v/release/Ralmen1/quic-braslet?label=%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C&color=00df9a&style=for-the-badge)](https://github.com/Ralmen1/quic-braslet/releases/latest)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-1f6feb?style=for-the-badge)](#windows-скачать-и-запустить)
[![Android](https://img.shields.io/badge/Android-10--15%20%28%D0%B1%D0%B5%D0%B7%20root%29-3fb950?style=for-the-badge)](#android-без-root)
[![Zero MITM](https://img.shields.io/badge/Zero--MITM-%D0%91%D0%B5%D0%B7%20%D0%BF%D0%BE%D0%B4%D0%BC%D0%B5%D0%BD%D1%8B%20SSL-3fb950?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-30363d?style=for-the-badge)](LICENSE)

<br />

<img src="docs/how_it_works.png" alt="Наглядная разница: обычный VPN vs Zapret vs новая техника рукопожатия QuicBraslet" width="880" />

</div>

---

## Главная фишка: новая техника рукопожатия (QUIC Connection Migration)

Обычный VPN гонит через чужой сервер **100% вашего трафика**: каждое видео, картинка, файл и клик делают лишний круг через Европу. Из-за этого падает скорость, растёт пинг, перегружаются серверы и отваливаются российские банки.

**QuicBraslet работает принципиально иначе:**

1. **Только старт через помощник (5-16 КБ):** в момент открытия QUIC-соединения (например, видеопотока YouTube) клиент читает только открытый заголовок RFC 9001 Initial (без MITM и расшифровки) и проводит короткое рукопожатие через сервер-помощник, минуя ТСПУ.
2. **Мгновенная миграция на ваш IP (RFC 9000):** сразу после подтверждения рукопожатия клиент переключает сокет напрямую на ваш физический интернет-канал. Удалённый сервер по стандарту **RFC 9000 (Connection Migration / NAT Rebinding)** принимает смену адреса без обрыва сессии.
3. **Основной поток идёт напрямую:** 95-98% объёма мигрировавшего QUIC-потока (видео YouTube 1080p/4K и медиа) загружается напрямую на максимальной скорости вашего провайдера, вообще не нагружая сервер-помощник. Если прямой путь вдруг глохнет, срабатывает автоматический откат за `1.0 с`.

Для сервисов с жёстким геоблоком по IP (ChatGPT, Claude, Gemini, Grok, Spotify, Notion, DeepL и др.) в том же окне встроен **Zero-MITM TCP-мост** (без подмены сертификатов), а для повседневного обхода без единого сервера есть полностью автономный **Локальный режим** и **прозрачный Telegram без настройки прокси**.

---

## Почему это намного лучше обычного VPN

| Критерий | Обычный VPN | Zapret / ByeDPI | **QuicBraslet** |
|---|---|---|---|
| **Сколько трафика идёт через сервер** | **100% всего трафика** (гигабайты) | 0% | **Только рукопожатие 5-16 КБ** (в QUIC) или **0%** (Локальный режим) |
| **Скорость YouTube / тяжёлых медиа** | Режется каналом и перегрузом VPN | Полная скорость провайдера | **Полная скорость провайдера напрямую** |
| **Пинг в онлайн-играх** | Вырастает из-за лишнего крюка | Не меняется | **Не меняется (игры не трогает)** |
| **Банки РФ, Госуслуги, Ozon, WB, Яндекс** | Постоянно ломаются или требуют отключать VPN | Работают | **Работают напрямую, ничего отключать не нужно** |
| **Нагрузка на свой VPS** | Десятки ТБ и дорогой канал | Не нужен | **Копейки: справляется самый дешёвый VPS** |
| **Нужно подбирать батники / флаги** | Нет | Да (`ALT1..ALT10`, флаги) | **Нет (1 кнопка + автоподбор на ПК и Android)** |
| **Android без root** | Да | Требует ручной настройки флагов | **Да, из коробки (автоподбор 6 стратегий)** |
| **Telegram без настройки прокси** | Да | Нужен отдельный прокси | **Да, прозрачно (0 КБ на VPS)** |
| **ChatGPT, Claude, Gemini, Grok** | Да | Нет (геоблок) | **Да (Zero-MITM в Онлайн-режиме)** |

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

- **Единый минималистичный дизайн** на Windows (PyQt6) и Android (Kotlin): светлая и тёмная темы, настраиваемое кольцо (5 палитр, толщина 1-6 px, скорость орбиты, свечение, учёт Reduce Motion).
- **Мультипрофиль серверов v2:** встроенный EU-профиль + любое число своих VPS, отменяемая проверка связи с реальным RTT и безопасный откат при ошибке. Токены шифруются ОС (**Windows DPAPI** / **Android Keystore AES-256-GCM**).
- **Статистика и консоль:** реальный 30-секундный график скорости и трафика, поиск по журналу, 5 фильтров категорий и автоматическое маскирование секретов.
- **Быстрое управление:** компактное окно системного трея в Windows и виджет на рабочий стол Android (push-обновление без фонового опроса).
- **Прозрачные сборки и обновления:** весь код открыт, релизы собираются в GitHub Actions, а автообновление на обеих платформах проверяет `SHA256SUMS.txt` перед установкой.

<p align="center">
  <img src="docs/preview_tray.png" alt="Окно системного трея Windows" width="260" />
</p>

---

## Два режима работы

| Режим | Сервер | Что открывает | Примечания |
|---|---|---|---|
| **Онлайн (Встроенный EU)** | Встроен из коробки (SPKI TLS-пиннинг) | **QUIC-рукопожатие (миграция на ваш IP)** + ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker, Flibusta + прозрачный Telegram | Публичный сервер с лимитом `64 КБ / 15 с` на старт QUIC и списком доменов; при пиковой нагрузке общий IP может ловить капчи |
| **Онлайн (Свой VPS)** | Ваш Linux VPS за 1 минуту (`helper_server.py`) | Всё выше + **Instagram**, Facebook, любые свои домены, свой SPKI-пин и опциональный 2-й узел для Anycast | Независимый личный IP; видео YouTube после миграции идёт напрямую, а сайты с геоблоком идут через Zero-MITM TCP-мост |
| **Локальный** | Не нужен (0 КБ на VPS) | YouTube, Discord (чат + голос), RuTracker, Flibusta, X, прозрачный Telegram без прокси | Полностью автономная работа на ПК (WinDivert) и Android без root (автоподбор 6 стратегий) |

---

## Быстрый старт

### Windows: скачать и запустить
1. Скачайте **`QuicBraslet-windows-x64.zip`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и распакуйте в любую папку.
2. Запустите **`QuicBraslet.exe`** (подтвердите права администратора для системного драйвера WinDivert).
3. Выберите режим **`Онлайн`** или **`Локальный`** и нажмите на центральное кольцо.

> При выходе новой версии приложение скачивает архив, сверяет SHA-256 по `SHA256SUMS.txt` и обновляется автоматически. Журнал обновлений сохраняется в `%TEMP%\QuicBraslet_updates\last_update.log`.

### Android (без root)
1. Скачайте **`QuicBraslet-android.apk`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и установите на смартфон (Android 10-15, root не требуется).
2. Подтвердите создание локального системного VPN-профиля (`VpnService` + нативный `hev-socks5-tunnel`).
3. Выберите **`Онлайн`** или **`Локальный`** и нажмите на кольцо. При желании добавьте виджет `QuicBraslet` на рабочий стол.
4. Российские банки (Сбер, Т-Банк, ВТБ, Альфа-Банк и др.), Госуслуги, Ozon, Wildberries, Яндекс и VK автоматически исключены из туннеля.

### Свой сервер-помощник за 1 минуту (опционально)
Для Instagram, произвольных доменов и личного IP без общей очереди поднимите `helper_server.py` на любом дешёвом Linux VPS с Python 3.10+ (сторонние pip-пакеты не нужны):

```bash
# 1. Сгенерируйте криптостойкий ASCII-токен (base64url, без кириллицы и пробелов)
TOKEN=$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=')
echo "Ваш токен: $TOKEN"

# 2. Запустите сервер-помощник (самоподписанный TLS-сертификат создастся автоматически)
python3 server/helper_server.py --listen 0.0.0.0 --port 8443 --token "$TOKEN"
```

Опционально получите SHA-256 SPKI-отпечаток сертификата для жёсткого TLS-пиннинга в клиенте:

```bash
openssl x509 -in cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 | awk '{print $2}'
```

Затем откройте **Настройки -> Серверы -> `+`**, введите `IP_сервера:8443`, токен (и при желании SPKI-пин), нажмите **Проверить**, выберите профиль и включите нужные сайты в разделе **Сервисы и домены**. Для автозапуска на VPS есть готовый юнит [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

---

<details>
<summary><b>Технические детали: как устроена миграция рукопожатия и локальный движок</b></summary>

1. **Техника рукопожатия (RFC 9000 QUIC Connection Migration):**
   - На Windows WinDivert перехватывает DNS управляемых доменов и направляет поток на локальный порт `443`, где одновременно работают UDP QUIC-движок и TCP SNI-мост. На Android ту же схему реализует `VpnService` + `hev-socks5-tunnel` + `VpnService.protect()`.
   - Клиент извлекает SNI из публичного заголовка RFC 9001 Initial (без MITM и расшифровки TLS), отправляет стартовые пакеты рукопожатия (обычно 5-16 КБ) через `helper_server.py`, а затем переводит сокет напрямую на физический сетевой интерфейс.
   - Встроены защиты от разрывов: перехват `Stateless Reset`, автооткат при `1.0 с` тишины прямого пути, `Post-Header` и `Ping-Pong` для чанкового видео `googlevideo.com`, удалённый IPv4-only DNS.
   - Сайты с геоблоком (ChatGPT, Claude, Gemini, Grok и др.) проходят через Zero-MITM TCP-мост: сервер не видит открытый HTTPS-трафик и не подменяет сертификаты.
2. **Локальный режим (0 серверов):**
   - **Windows:** чистый Python + WinDivert: RFC 7323 PAWS (`TCP Timestamp -600000`) фейк TLS ClientHello + разрез ClientHello по SNI + локальный обход Discord Voice (`UDP 50000-50100`, `19294-19344`).
   - **Android (без root):** адаптивный движок из 6 стратегий (`TLSREC_OOB`, `DISOOB_MID`, `DISORDER`, `HDR_SPLIT` и др.) с кэшированием по домену и сбросом при смене сети Wi-Fi / 4G.
3. **Прозрачный обход Telegram (Zero-VPS):**
   - Автоматическое определение трафика Telegram DC (MTProto) на Windows и Android.
   - Каскад без нагрузки на VPS: прямой IPv6 DC -> Cloudflare IPv6 WebSocket (WSS) -> IPv4 WSS с разрезом TLS ClientHello. Работает без настройки прокси внутри самого Telegram.
4. **Защита `helper_server.py`:**
   - TLS 1.2+ по умолчанию, constant-time проверка токена (`hmac.compare_digest` по байтам).
   - **SSRF-фильтр:** запрет loopback, RFC1918, CGNAT, link-local, multicast и зарезервированных подсетей.
   - **Анти-абуз лимиты:** `--max-quic-kb 64`, `--max-quic-sec 15`, `--quic-ports 443`, `--max-conns 512`, `--max-conns-per-ip 64`, опции `--disable-tcp-bridge` и `--allow-domains`.

Подробности модели угроз и защиты описаны в [SECURITY.md](SECURITY.md).

</details>

<details>
<summary><b>Запуск из исходников, сборка и автотесты</b></summary>

### Windows (Python 3.11+)
```powershell
git clone https://github.com/Ralmen1/quic-braslet.git
cd quic-braslet
pip install -r requirements.txt
python scripts/fetch_windivert.py

# Автотесты ядра и UI (Swiss Minimal 2.0)
python tests/test_suite.py
python tests/test_ui_swiss.py

# Запуск из исходников (от имени администратора для WinDivert)
python main.py
```

Сборка портативного `QuicBraslet.exe`:
```powershell
python scripts/build_exe.py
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
- [PyQt6](https://www.riverbankcomputing.com/software/pyqt/): GNU GPLv3 (используется в графическом интерфейсе Windows-сборки).
