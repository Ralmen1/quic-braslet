<div align="center">

# QuicBraslet

**Обход DPI, прозрачный Telegram без прокси, YouTube, Discord и ИИ-сервисы на Windows и Android (без root)**  
Без VPN на весь трафик, без подбора батников и без поломки банков РФ, Госуслуг и игр

[![Release](https://img.shields.io/github/v/release/Ralmen1/quic-braslet?label=%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C&color=00df9a&style=for-the-badge)](https://github.com/Ralmen1/quic-braslet/releases/latest)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-1f6feb?style=for-the-badge)](#windows-скачать-и-запустить)
[![Android](https://img.shields.io/badge/Android-10--15%20%28%D0%B1%D0%B5%D0%B7%20root%29-3fb950?style=for-the-badge)](#android-без-root)
[![Zero MITM](https://img.shields.io/badge/Zero--MITM-%D0%91%D0%B5%D0%B7%20%D0%BF%D0%BE%D0%B4%D0%BC%D0%B5%D0%BD%D1%8B%20SSL-3fb950?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-30363d?style=for-the-badge)](LICENSE)

<br />

<p align="center">
  <img src="docs/preview_online.png" alt="QuicBraslet - главный экран (тёмная тема, Онлайн)" width="270" />
  &nbsp;
  <img src="docs/preview_local.png" alt="QuicBraslet - главный экран (светлая тема, Локальный)" width="270" />
  &nbsp;
  <img src="docs/preview_stats.png" alt="QuicBraslet - статистика сеанса и график 30 с" width="270" />
</p>

</div>

---

## Чем QuicBraslet отличается от Zapret, ByeDPI и VPN

- **Локальный режим без серверов (0 нагрузки на VPS):** работает сразу после установки на Windows (WinDivert + PAWS/SNI + Discord Voice) и Android без root (`VpnService` + адаптивный автоподбор 6 стратегий + многоточечный разрез SNI). Не нужно перебирать `.bat` и флаги вручную.
- **Прозрачный Telegram без настройки прокси внутри клиента:** работает в Telegram Desktop на Windows и в мобильном приложении на Android (Wi-Fi и 4G/5G, включая сети с блокировкой IP Telegram на этапе TCP SYN). Использует цепочку без нагрузки на сервер: прямой IPv6 DC -> Cloudflare IPv6 WSS -> IPv4 WSS с разрезом TLS ClientHello.
- **Онлайн-режим с RFC 9000 QUIC Connection Migration:** в отличие от обычного VPN, для мигрирующих QUIC-потоков (например, видеопотока YouTube на `googlevideo.com`) через сервер-помощник проходят только стартовые 5-16 КБ рукопожатия, а остальной медиапоток возвращается напрямую на ваш домашний IP.
- **Геоблоки и ИИ в одном окне (Zero-MITM):** встроенный публичный EU-помощник с SPKI-пиннингом открывает ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker и Flibusta сразу без настройки. Подключение собственного Linux VPS в 1 команду добавляет Instagram, произвольные домены и личный IP.
- **Российские сайты, банки и игры идут напрямую:** `.ru`, `.рф`, `.by`, банки (Сбер, Т-Банк, ВТБ, Альфа и др.), Госуслуги, Яндекс, VK, Ozon, Wildberries, Twitch CDN и онлайн-игры не трогаются.

### Сравнение

| Возможность | Zapret / ByeDPI | Обычный VPN | **QuicBraslet** |
|---|---|---|---|
| **Ручной подбор стратегий / батников** | Часто нужен | Нет | **Нет (1 кнопка + автоподбор)** |
| **Работа без своего сервера** | Да | Нет | **Да (Локальный режим)** |
| **Android без root** | ByeDPI (нужны флаги) | Да | **Да (автоподбор 6 стратегий)** |
| **Telegram без настройки прокси в клиенте** | Нет / сторонние прокси | Да | **Да (Windows + Android, 0 КБ на VPS)** |
| **YouTube напрямую с домашнего IP** | Да | Нет (режет канал VPS) | **Да (Локальный или QUIC Migration)** |
| **Discord (чат + голос)** | Зависит от стратегии | Да | **Да (голос локально, 0 КБ на VPS)** |
| **ChatGPT, Claude, Gemini, Grok, гео-сайты** | Нет | Да | **Да (Онлайн-режим, Zero-MITM)** |
| **Банки РФ, Госуслуги, маркетплейсы, игры** | Работают | Часто ломаются | **Работают напрямую** |

<div align="center">
  <br />
  <img src="docs/how_it_works.png" alt="Схема работы: обычный VPN vs Zapret vs QuicBraslet" width="860" />
</div>

---

## Два режима работы

| Режим | Сервер | Что открывает | Примечания |
|---|---|---|---|
| **Локальный** | Не нужен (0 КБ на VPS) | YouTube, Discord (чат + голос), RuTracker, Flibusta, X, прозрачный Telegram | Рекомендуется как основной: работает автономно, выдерживает любую нагрузку без ограничений |
| **Онлайн (Встроенный EU)** | Встроен из коробки (SPKI TLS-пиннинг) | Всё из Локального + QUIC-старт + ChatGPT, Claude, Gemini, Grok, Perplexity, Cursor, DeepL, Spotify, Notion, RuTracker, Flibusta | Публичный сервер с лимитом `64 КБ / 15 с` на QUIC-старт и жёстким списком доменов; при пиковой нагрузке общий IP может ловить капчи |
| **Онлайн (Свой VPS)** | Ваш Linux VPS (`helper_server.py`) | Всё выше + **Instagram**, Facebook, любые свои домены, свой SPKI-пин и опциональный 2-й узел для Anycast | Не зависит от общей очереди; 95-98% объёма мигрировавшего QUIC-видео YouTube идёт напрямую, а TCP-сайты с геоблоком идут через Zero-MITM TCP-мост |

---

## Интерфейс Swiss Minimal 2.0 (Windows и Android)

Оба клиента (PyQt6 на Windows и нативный Kotlin на Android) используют единый минималистичный интерфейс:

<p align="center">
  <img src="docs/preview_settings.png" alt="Настройки - 6 разделов" width="210" />
  &nbsp;
  <img src="docs/preview_ring.png" alt="Настройка кольца и орбиты" width="210" />
  &nbsp;
  <img src="docs/preview_servers.png" alt="Профили серверов v2" width="210" />
  &nbsp;
  <img src="docs/preview_console.png" alt="Консоль с поиском и фильтрами" width="210" />
</p>

- **Светлая и тёмная темы** с переключением в один клик.
- **Настраиваемое кольцо питания:** 5 цветовых палитр, толщина 1-6 px, период орбиты 10-100 с, свечение, автоматический учёт системного Reduce Motion.
- **Профили серверов (v2):** встроенный EU-профиль + произвольное число своих VPS, отменяемая проверка связи с реальным RTT и безопасный откат при сбое переключения. Токены шифруются средствами ОС (**Windows DPAPI** / **Android Keystore AES-256-GCM**).
- **Статистика сеанса:** живой 30-секундный график скорости и проксируемого трафика + счётчик обходов без фиктивных значений.
- **Консоль и режим DEV:** поиск по логам, 5 фильтров категорий (`Все`, `Инфо`, `Успех`, `Внимание`, `Ошибки`) и автоматическое маскирование токенов/секретов до записи в буфер.
- **Быстрое управление:** компактное окно системного трея на Windows и виджет на рабочий стол Android (push-обновление без фонового опроса).
- **Безопасное автообновление:** проверка контрольных сумм по `SHA256SUMS.txt` на Windows и Android (APK подписывается постоянным релизным ключом).

<p align="center">
  <img src="docs/preview_tray.png" alt="Окно системного трея Windows" width="260" />
</p>

---

## Быстрый старт

### Windows: скачать и запустить
1. Скачайте **`QuicBraslet-windows-x64.zip`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и распакуйте в любую папку.
2. Запустите **`QuicBraslet.exe`** (подтвердите права администратора для системного драйвера WinDivert).
3. Выберите режим **`Локальный`** или **`Онлайн`** и нажмите на центральное кольцо.

> При обновлении на новую версию приложение само скачивает архив, сверяет SHA-256 по `SHA256SUMS.txt` и перезапускается. Журнал обновлений сохраняется в `%TEMP%\QuicBraslet_updates\last_update.log`.

### Android (без root)
1. Скачайте **`QuicBraslet-android.apk`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и установите на смартфон (Android 10-15, root не требуется).
2. Подтвердите создание локального системного VPN-профиля (`VpnService` + нативный `hev-socks5-tunnel`).
3. Выберите **`Локальный`** (без сервера) или **`Онлайн`** и нажмите на кольцо. При желании добавьте виджет `QuicBraslet` на рабочий стол.
4. Российские банки (Сбер, Т-Банк, ВТБ, Альфа-Банк и др.), Госуслуги, Ozon, Wildberries, Яндекс и VK автоматически исключены из VPN-туннеля.

### Свой сервер-помощник за 1 минуту (опционально)
Для работы Instagram, произвольных доменов и выделенного IP можно поднять свой `helper_server.py` на любом Linux VPS с Python 3.10+ (сторонние pip-пакеты не требуются):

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

Затем в приложении откройте **Настройки -> Серверы -> `+`**, введите `IP_сервера:8443`, токен (и при желании SPKI-пин), нажмите **Проверить**, выберите профиль и включите нужные группы сервисов или свои домены в разделе **Сервисы и домены**. Для постоянной работы на VPS используйте готовый юнит [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

---

<details>
<summary><b>Технические детали: архитектура движка</b></summary>

1. **Онлайн-режим (RFC 9000 QUIC Connection Migration + Zero-MITM TCP):**
   - На Windows WinDivert перехватывает DNS для управляемых доменов и направляет поток на локальный порт `443`, где одновременно работают UDP QUIC-движок и TCP SNI-мост. На Android ту же задачу выполняет `VpnService` + `hev-socks5-tunnel` + `VpnService.protect()`.
   - На старте QUIC-соединения клиент читает только публичный заголовок RFC 9001 Initial (для извлечения SNI без расшифровки трафика), прогоняет стартовые пакеты через `helper_server.py`, после чего переводит сокет напрямую на физический интерфейс.
   - Встроены защиты от разрывов: обработка `Stateless Reset`, автооткат при 1.0 с тишины прямого пути, `Post-Header` и `Ping-Pong` для чанкового видео `googlevideo.com`, удалённый IPv4-only DNS.
   - Сайты с геоблоком (ChatGPT, Claude, Gemini, Grok и др.) проходят через Zero-MITM TCP-мост: сервер-помощник никогда не расшифровывает HTTPS и не подменяет сертификаты.
2. **Локальный режим (Windows и Android):**
   - **Windows:** чистый Python + WinDivert: RFC 7323 PAWS (`TCP Timestamp -600000`) фейк TLS ClientHello + разрез ClientHello по SNI + обход Discord Voice (`UDP 50000-50100`, `19294-19344`).
   - **Android:** не требует root; адаптивный движок из 6 стратегий (`TLSREC_OOB`, `DISOOB_MID`, `DISORDER`, `HDR_SPLIT` и др.) с кэшированием победившей стратегии по домену и сбросом кэша при смене сети (Wi-Fi / 4G).
3. **Прозрачный обход Telegram (Zero-VPS):**
   - Автоматическое определение трафика Telegram DC (MTProto) на Windows и Android.
   - Каскадный маршрут: прямой IPv6 DC -> Cloudflare IPv6 WebSocket (WSS) -> IPv4 WSS с разрезом TLS ClientHello. Работает без ручной настройки прокси в самом Telegram.
4. **Безопасность `helper_server.py`:**
   - TLS 1.2+ по умолчанию, constant-time проверка токена (`hmac.compare_digest` по байтам).
   - **SSRF-фильтр:** блокировка loopback, RFC1918, CGNAT, link-local, multicast и зарезервированных подсетей.
   - **Анти-абуз лимиты:** `--max-quic-kb 64`, `--max-quic-sec 15`, `--quic-ports 443`, `--max-conns 512`, `--max-conns-per-ip 64`, опции `--disable-tcp-bridge` и `--allow-domains`.

Подробная модель угроз и меры защиты описаны в [SECURITY.md](SECURITY.md).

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

- Третий режим **`Авто`** с полноценной политикой маршрутизации на уровне движка (после вынесения единого контроллера правил для Windows и Android).
- Ручной выбор приложений для исключения или туннелирования на Android.
- Автозапуск и восстановление активного сеанса на Windows по явному согласию пользователя.
- Диагностика провайдера и экспорт очищенного от секретов отчёта в один клик.

---

## История изменений и безопасность

- Список релизов и исправлений: [CHANGELOG.md](CHANGELOG.md)
- Модель безопасности и сообщение об уязвимостях: [SECURITY.md](SECURITY.md)

## Лицензии и сторонние компоненты

- Исходный код `QuicBraslet`: [MIT License](LICENSE).
- [WinDivert 2.2.2](https://github.com/basil00/WinDivert): двойная лицензия GNU LGPLv3 / GPLv2 (загружается отдельно скриптом `scripts/fetch_windivert.py` с проверкой SHA-256).
- [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel): MIT License (загружается скриптом `scripts/fetch_android_deps.py` с проверкой SHA-256).
- [PyQt6](https://www.riverbankcomputing.com/software/pyqt/): GNU GPLv3 (используется в графическом интерфейсе Windows-сборки).
