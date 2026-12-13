# Предрелизная проверка QuicBraslet

Короткий практический регламент проверки перед публикацией нового тега `vX.Y.Z`.

## 1. Автоматическая проверка (локально и в CI)

```powershell
python -m preflight auto
```

Что проверяется автоматически:
- синтаксис всех `.py` файлов (`py_compile`);
- отсутствие утечек секретов, личных путей и запрещённых файлов в репозитории (`python -m preflight source`, плюс опциональный локальный блоклист `%LOCALAPPDATA%\QuicBraslet\privacy_blocklist.txt` вне git);
- SHA-256 кэшированных `bin/WinDivert.dll` и `bin/WinDivert64.sys`;
- все юнит-, UI- и интеграционные тесты (`tests/test_suite.py`, `tests/test_ui_swiss.py`, `tests/test_preflight.py`), включая паритет списков доменов между Windows и Android, неизменяемость `builtin_eu`, защиту от EU-привязки `youtubei.googleapis.com` и лимиты помощника.

Для готовых сборок (также запускается в GitHub Actions):

```powershell
python -m preflight scan QuicBraslet-windows-x64.zip
python -m preflight scan QuicBraslet-android.apk
python -m preflight.android QuicBraslet-android.apk
```

## 2. Живая проверка в российской сети (перед тегом `vX.Y.Z`)

Сначала запушьте изменения в `main` без тега, дождитесь зелёной сборки Windows + Android в GitHub Actions и прогоните тест на реальной сети:

```powershell
# На ПК при включённом QuicBraslet (Онлайн Встроенный EU):
python -m preflight live --mode eu --clips 3 --seconds 25

# На ПК в Локальном режиме:
python -m preflight live --mode local --clips 1 --seconds 20

# Если Chrome на YouTube показывает окно согласия, добавьте --prepare:
python -m preflight live --mode eu --clips 1 --prepare
```

Если телефон подключён по USB с включённой отладкой ADB:

```powershell
python -m preflight live --android --mode eu --clips 2 --seconds 20
```

## 3. Короткий ручной чек-лист на телефоне (Wi-Fi + 4G)

1. Установить новый подписанный APK поверх предыдущей версии без удаления (проверить рост `versionCode` и сохранение настроек).
2. Закрыть и заново открыть приложение YouTube (сбросить кэш старых ссылок GGC).
3. В Онлайн-режиме (Встроенный EU): проверить превью и 2-3 ролика подряд; в консоли `googlevideo.com` должен уходить в `[НАПРЯМУЮ]` без серии `[АВТООТКАТ->TCP]` на `173.194.x.x`.
4. Проверить Telegram, ChatGPT/RuTracker, переключение Локал <-> Онлайн и работу банков/`.ru` сайтов.

Только после прохождения этих шагов ставить релизный тег `git tag vX.Y.Z && git push origin vX.Y.Z`.
