<div align="center">

# QuicBraslet

**YouTube 4K, Discord (чат + голос), RuTracker, Claude, ChatGPT и Instagram в обычном Chrome**  
без VPN на весь трафик, без батников Zapret и без поломки банков, Госуслуг и игр

[![Release](https://img.shields.io/github/v/release/Ralmen1/quic-braslet?label=Скачать&color=22d3ee&style=for-the-badge)](https://github.com/Ralmen1/quic-braslet/releases/latest)
[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-1f6feb?style=for-the-badge)](#быстрый-старт)
[![Android](https://img.shields.io/badge/Android-10%20%E2%80%94%2015%20(без%20root)-3fb950?style=for-the-badge)](#android-приложение-без-root)
[![Zero MITM](https://img.shields.io/badge/Zero--MITM-Без%20подмены%20SSL-3fb950?style=for-the-badge)](#простыми-словами-как-это-работает)
[![License](https://img.shields.io/badge/License-MIT-30363d?style=for-the-badge)](LICENSE)

<br />

<img src="docs/how_it_works.png" alt="Наглядная разница: VPN vs Zapret vs QuicBraslet" width="900" />

</div>

---

## Простыми словами: чем это лучше обычного Zapret?

У классического **Zapret** две вечные боли:
1. Нужно перебирать десяток батников (`ALT1..ALT10`) под своего провайдера, и после очередного апдейта ТСПУ всё снова отваливается.
2. Он **не открывает сайты с геоблоком** (`Claude`, `ChatGPT`, `Instagram`) и не пробивает полные блокировки по IP.

**QuicBraslet решает обе проблемы сразу:**

- **95-98% тяжёлого трафика идёт напрямую на твой IP** — видео YouTube 4K, RuTracker, картинки и медиа Discord НЕ грузят сервер. В Онлайн-режиме сервер-помощник тратит всего **5-13 КБ** на старт соединения, а дальше поток льётся напрямую на скорости твоего провайдера.
- **Нет гонки с батниками и фейками** — в Онлайн-режиме QUIC-рукопожатие вообще не встречает ТСПУ, поэтому работает одинаково стабильно на Ростелекоме, МТС, Билайне, Мегафоне и Дом.ру.
- **Открывает и ТСПУ, и геоблоки в одном окне** — `Claude`, `ChatGPT`, `Instagram`, `Flibusta` и обновления `Discord` автоматически идут через встроенный Zero-MITM TCP-мост (без подмены сертификатов и без VPN-адаптера).
- **Есть Локальный режим вообще без серверов** — нужен только YouTube, RuTracker, Discord и Flibusta без VPS? Переключаешь в **Локальный** в 1 клик (свой код без `winws` и чужих файлов).
- **Российские сайты и игры не трогает** — банки, Госуслуги, Яндекс, VK, Ozon, Wildberries, онлайн-игры и поиск Google идут напрямую как обычно.

### Сравнение за 5 секунд

| | Обычный Zapret | Обычный VPN | **QuicBraslet** |
|---|---|---|---|
| **Нужно подбирать батники** | Да (`ALT1..ALT10`) | Нет | **Нет (1 кнопка в окне)** |
| **YouTube 4K напрямую с твоего IP** | Да | Нет (режет канал VPS) | **Да (95-98% напрямую)** |
| **Discord чат + обновления + голос** | Зависит от стратегии | Да | **Да (голос локально, 0 КБ на VPS)** |
| **Claude, ChatGPT, Instagram** | Нет | Да | **Да (Онлайн-режим)** |
| **Полные блокировки по IP** | Нет | Да | **Да (Онлайн-режим)** |
| **Банки РФ, Госуслуги, игры** | Работают | Часто ломаются | **Работают (не трогает)** |
| **Работа без своего сервера** | Да | Нет | **Да (Локальный режим)** |
| **Нагрузка на VPS (1000 юзеров)** | — | Десятки ТБ | **Копейки (5-13 КБ на старт)** |

---

## Интерфейс: два режима в одном окне

<p align="center">
  <img src="docs/preview_online.png" alt="QuicBraslet - Онлайн режим" width="290" />
  &nbsp;
  <img src="docs/preview_local.png" alt="QuicBraslet - Локальный режим" width="290" />
  &nbsp;
  <img src="docs/preview_settings.png" alt="QuicBraslet - Сайты и сервер-помощник" width="290" />
</p>

| Режим | Когда включать | Что открывает |
|---|---|---|
| **Локальный** (зелёный) | Работает **сразу после скачивания**, сервер не нужен | YouTube, RuTracker, Discord (чат + голос), Flibusta, X |
| **Онлайн** (бирюзовый) | Подключаешь свой дешёвый VPS (`helper_server.py`) | Всё выше (95-98% напрямую) **+ Claude, ChatGPT, Instagram и IP-блоки** |

---

## Что работает (и что НЕ трогается)

- **Работает в обычном Chrome / Edge / Firefox и десктопном Discord** — никаких отдельных браузеров, прокси в настройках Windows или корневых сертификатов.
- **Тяжёлые сайты (QUIC-Браслет):** YouTube (1080p/4K), RuTracker, Discord CDN, X (Twitter).
- **Геоблоки и TCP-сайты (Онлайн):** Claude (`claude.ai`), ChatGPT (`chatgpt.com`), Instagram, Flibusta, ntc.party, обновления Discord (`updates.discord.com`), плюс галочки включения/отключения и **любые свои домены** прямо в окне `Сайты и сервер`.
- **Не трогается вообще:** `.ru`, `.рф`, `.by`, банки, Госуслуги, Яндекс, VK, Ozon, WB, поиск Google.

---

## Быстрый старт

### 1. Windows: скачать и запустить (30 секунд)
1. Скачай **`QuicBraslet-windows-x64.zip`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и распакуй в любую папку.
2. Запусти **`QuicBraslet.exe`** (подтверди права администратора для драйвера WinDivert).
3. Нажми **Включить** — **Локальный режим** заработает сразу.

### Android-приложение (без root)
1. Скачай **`QuicBraslet-android.apk`** со страницы **[Releases](https://github.com/Ralmen1/quic-braslet/releases/latest)** и установи на телефон (Android 10–15, root не требуется).
2. Работает через системный Android `VpnService` + нативный `hev-socks5-tunnel`:
   - **Локальный режим (без сервера):** разрез TLS ClientHello по SNI + локальный обход Discord Voice. Российские банки (Сбер, Т-Банк, ВТБ, Альфа, Госуслуги, Ozon, WB) автоматически исключены из VPN-туннеля.
   - **Онлайн режим (с твоим `helper_server.py`):** полноценный **QUIC-Браслет** (95–98% YouTube / RuTracker / Discord CDN напрямую по Wi-Fi или 4G/5G через `VpnService.protect()`) + Zero-MITM TCP-мост для **ChatGPT, Claude, Instagram, Flibusta** и любых своих доменов.
3. Оба клиента (Windows и Android) используют **один и тот же сервер-помощник** `helper_server.py` и один токен.

### 2. Включить Онлайн-режим (свой VPS за 1 минуту)
На любом дешёвом Linux VPS с Python 3.10+ выполни **одну команду** (сторонние пакеты и SSH не нужны):

```bash
python3 server/helper_server.py --port 8443 --token "ПРИДУМАЙ_СВОЙ_ТОКЕН_ОТ_8_СИМВОЛОВ"
```

Затем в окне `QuicBraslet` нажми **Сайты и сервер** -> впиши `IP_сервера:8443` и свой токен -> нажми **Проверить связь**, отметь нужные сайты (`ChatGPT`, `Claude`, `Instagram`, свои домены) и переключи на **Онлайн**.

---

<details>
<summary><b>Технические детали: как устроен движок внутри (RFC 9000, Stork, защита сервера)</b></summary>

### Простыми словами: как это работает
1. **Онлайн-режим (QUIC-Браслет):**
   - Для управляемых доменов WinDivert отдаёт локальный DNS `127.0.0.3` (и пустой `AAAA`), где на одном порту `443` одновременно работают наш UDP QUIC-движок и TCP SNI-мост.
   - На старте QUIC-потока клиент расшифровывает только публичный RFC 9001 Initial-заголовок (чтобы прочитать SNI без MITM), прогоняет первые **5-13 КБ** рукопожатия через `helper_server.py`, а затем переводит сокет напрямую на физическую сетевую карту ПК.
   - Удалённый сервер по стандарту **RFC 9000 (NAT Rebinding)** подтверждает новый адрес и льёт 95-98% трафика напрямую на домашний IP.
   - Встроены защиты от обрывов (по статье Stork): перехват `Stateless Reset` без разрыва сессии браузера, автооткат на релей через `1.0 сек` тишины, `Post-Header + Ping-Pong` для чанкового видео `googlevideo.com` и удалённый IPv4-only DNS.
2. **Локальный режим:**
   - Чистый Python + WinDivert: RFC 7323 PAWS (`TCP Timestamp -600000`) фейк TLS ClientHello + разрез реального ClientHello ровно посередине SNI + синтезированный обход Discord Voice (`UDP 50000-50100`, `19294-19344`).
3. **Защита сервера-помощника (`helper_server.py`):**
   - Автоматический TLS-транспорт (самоподписанный сертификат через `openssl`) + constant-time проверка токена.
   - **SSRF-фильтр:** запрещены все приватные и локальные подсети (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local, multicast).
   - **Анти-абуз лимиты:** по умолчанию `--max-quic-kb 64 --max-quic-sec 15 --quic-ports 443`. Флаг `--disable-tcp-bridge` оставляет только старт QUIC, `--allow-domains` ограничивает домены TCP-моста.
   - Готовый systemd-сервис: [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

</details>

<details>
<summary><b>Запуск из исходников, сборка .exe и автотесты</b></summary>

```powershell
git clone https://github.com/Ralmen1/quic-braslet.git
cd quic-braslet
pip install -r requirements.txt
python scripts/fetch_windivert.py
python tests/test_suite.py
python main.py
```

Сборка портативного `QuicBraslet.exe`:
```powershell
python scripts/build_exe.py
```

</details>

---

## Лицензия

- Код проекта: [MIT License](LICENSE).
- Драйвер [WinDivert 2.2.2](https://github.com/basil00/WinDivert) распространяется автором по двойной лицензии GNU LGPLv3 / GPLv2 и загружается отдельно скриптом `scripts/fetch_windivert.py`.
