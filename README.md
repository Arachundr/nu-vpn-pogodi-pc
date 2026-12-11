# Ну, ВПН, погоди! (ПК-версия)

Портативный переключатель VPN/прокси для Windows 10/11 x64. Поднимает локальный HTTP-прокси
на `127.0.0.1:8899`, получает доступ к бесплатным серверам Bunny через официальный API и
направляет выбранные приложения через прокси. Установки «в систему» нет — все файлы рядом с exe.

## Состав

- `build/BunnySwitch.cs` — GUI на C# (WinForms), трей, список приложений, управление мостом.
- `build/bunny_bridge.py` — локальный HTTP-прокси 127.0.0.1:8899 + управление по HTTP.
- `build/bunny_api.py` — получение логина/пароля прокси через API Bunny (fallback — кэш браузера).
- `build/providers.py` — реестр провайдеров (Bunny, VPG, Browsec, Censor Tracker) с failover.
- `build/app.manifest` — манифест (UAC, DPI).

## Запуск готовой сборки

`dist\START.cmd` или `dist\NuVpnPogodi.exe` (ключ `--show` — сразу с окном). Нужен один
запрос UAC: драйвер WinDivert для ProxyBridge без него не работает. Подробности —
`dist/README.txt` и `dist/PORTABLE-README.md`, проверка окружения — `dist\SELF-TEST.cmd`.

## Сборка exe

`_audit/build_exe.py` вызывает `csc.exe` из .NET Framework 4.x (пути зашиты в скрипте):

```
python _audit/build_exe.py dist\NuVpnPogodi.exe
```

## Тесты

`tests\run-tests.cmd` или вручную (стандартный `unittest`, не pytest):

```
python -m unittest discover -s tests -v
```

## Структура

```
build/    исходники GUI и python-моста
tests/    автотесты (unittest)
dist/     готовая portable-сборка: exe, python runtime, ProxyBridge, launchers
config/   локальный конфиг (install_id.txt)
_audit/   исторические скрипты аудита, baseline и скриншоты
```

`config/install_id.txt` и `dist/config/settings.json` генерируются локально при первом
запуске и в репозиторий не коммитятся: это идентификатор установки и настройки машины.

## Скачать готовую сборку

Готовая портативная сборка лежит в разделе Releases: https://github.com/Arachundr/nu-vpn-pogodi-pc/releases/latest

Скачивать нужно файл nu-vpn-pogodi-pc-<версия>-portable.zip из Releases. Архивы в _audit/release/ — локальные заготовки прошлых версий, их брать не нужно. В исходниках нет dist/python, dist/ProxyBridge и *.exe, поэтому скачанный Code ZIP не запускается.
