# QuicBraslet

Открытое Windows-приложение для обхода DPI и геоблокировок на базе **RFC 9000 QUIC Connection Migration** и локальной сегментации TLS — работает прямо в твоём обычном Chrome/Edge/Firefox и десктопном Discord без флагов браузера, без MITM-сертификатов и без сторонних утилит.

## Два режима работы в одном окне

| Возможность | Локальный режим | Онлайн режим (свой сервер-помощник) |
|---|---|---|
| Внешний сервер | Не нужен (0 КБ) | Лёгкий self-hosted `helper_server.py` на любом VPS |
| Трафик YouTube / RuTracker / Discord CDN / X | 100% напрямую с твоего IP | 95-98% напрямую с твоего IP (5-13 КБ на старт QUIC) |
| Discord Голос (UDP 50000-50100) | Локально (0 байт на сервере) | Локально (0 байт на сервере) |
| Сайты с IP-геоблоком и TCP-only (Claude, ChatGPT, Instagram, Flibusta) | Только без IP-геоблока | Zero-MITM TCP-мост строго через IPv4 сервера |
| Российские сайты, банки, Госуслуги, поиск Google | Не трогает | Не трогает |
| MITM / подмена сертификатов | Нет | Нет (настоящий TLS-отпечаток браузера) |

## Как работает Онлайн-режим (QUIC-Браслет)

```mermaid
flowchart LR
    B["Обычный Chrome / Discord"] -->|"1. Старт QUIC (5-13 КБ)"| P["QuicBraslet 127.0.0.3:443"]
    P -->|"2. Рукопожатие через TLS"| H["helper_server.py (VPS)"]
    H -->|"3. Initial / Handshake"| S["YouTube / RuTracker / CDN"]
    P -->|"4. RFC 9000 NAT Rebinding"| S
    S -->|"5. 95-98% трафика напрямую на домашний IP"| P
```

1. На старте QUIC-соединения (первые 5-13 КБ рукопожатия) пакеты проходят через сервер-помощник `helper_server.py`.
2. Как только TLS 1.3 handshake завершён, клиент переводит поток на прямой UDP-сокет физического сетевого интерфейса.
3. Удалённый сервер выполняет стандартную проверку пути RFC 9000 (NAT Rebinding) и начинает отдавать видео, картинки и страницы напрямую на домашний IP пользователя.
4. Встроены механизмы защиты от обрывов (по мотивам исследования Stork):
   - перехват `Stateless Reset` без разрыва сессии браузера;
   - автоматический откат на релей при отсутствии ответа на прямом пути в течение 1.0 сек;
   - `Post-Header + Ping-Pong` миграция для чанкового видео (`googlevideo.com`);
   - удалённый IPv4-only DNS на сервере-помощнике (исключает проблемы IPv6 GeoIP и зацикливание DNS).

## Быстрый старт (Windows)

### Вариант 1: Готовый релиз
1. Скачай `QuicBraslet-windows-x64.zip` из раздела **Releases** и распакуй в любую папку.
2. Запусти `QuicBraslet.exe` (подтверди UAC для драйвера WinDivert).
3. **Локальный режим** работает сразу после нажатия **Включить** — сервер не требуется.

### Вариант 2: Запуск из исходников
```powershell
git clone https://github.com/Ralmen1/quic-braslet.git
cd quic-braslet
pip install -r requirements.txt
python scripts/fetch_windivert.py
python main.py
```

Сборка портативного `.exe`:
```powershell
python scripts/build_exe.py
```
Готовая папка появится в `dist/QuicBraslet/QuicBraslet.exe`.

## Поднятие своего сервера-помощника (для Онлайн-режима)

`server/helper_server.py` написан на чистом Python 3.10+ (`asyncio`, **ноль сторонних пакетов**, SSH не нужен) и работает на любом дешёвом Linux VPS:

```bash
python3 server/helper_server.py \
  --listen 0.0.0.0 \
  --port 8443 \
  --token "СГЕНЕРИРУЙ_ДЛИННЫЙ_СЛУЧАЙНЫЙ_ТОКЕН"
```

- При первом запуске автоматически создаётся самоподписанный TLS-сертификат (`cert.pem` / `key.pem`) через `openssl`.
- В приложении открой **Сервер...**, введи `IP_или_домен:8443` и свой токен, затем переключись на **Онлайн**.
- Для автозапуска на Linux готов unit-файл [server/quic-braslet-helper.service](server/quic-braslet-helper.service).

### Встроенная защита сервера от абуза
- **SSRF-фильтр:** сервер блокирует подключения ко всем приватным, локальным и служебным IP (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local, multicast).
- **Лимиты на QUIC Ignition:** по умолчанию `--max-quic-kb 64 --max-quic-sec 15 --quic-ports 443` (сервер помогает только стартовать QUIC-рукопожатие и не может использоваться как бесплатный прокси для скачивания).
- **Режим только QUIC-Браслет:** флаг `--disable-tcp-bridge` полностью отключает TCP-мост, оставляя только копеечный старт QUIC.
- **Белый список доменов TCP-моста:** опциональный `--allow-domains "claude.ai,claude.com,anthropic.com,discord.com"`.
- **Строгий IPv4-выход:** удалённый DNS всегда резолвит только `A`-записи (IPv4).

## Тестирование

```powershell
python tests/test_suite.py
```

Запускает 9 автотестов: компиляция WinDivert-фильтров `ONLINE` и `LOCAL`, локальный RFC 7323 PAWS + SNI mid-split, синтез DNS `A`/`AAAA`/`HTTPS h3`, перехват `Stateless Reset`, нативный Discord Voice, а также живой loopback-тест сервера `helper_server.py` (`QUIC_MUX`, `TCP_BRIDGE`, отклонение неверного токена, SSRF-блокировка и лимит байт).

## Лицензия

- Исходный код проекта: [MIT License](LICENSE).
- Драйвер [WinDivert](https://github.com/basil00/WinDivert) распространяется автором по двойной лицензии GNU LGPLv3 / GPLv2 и загружается отдельно через `scripts/fetch_windivert.py`.
