# Аудит портативности ПК-версии «Ну, ВПН, погоди!»

Дата: 2026-12-07. Режим: только чтение кода и файлов, ничего не запускалось, ничего не менялось.
Объект: `D:\Programs\NuVpnPogodiPC` (исходники `build/`, готовая сборка `dist/`).
Фактически прочитано: `build/BunnySwitch.cs` (ключевые секции), `build/app.manifest`,
`build/bunny_bridge.py`, `build/bunny_api.py`, `build/selftest.py`, `build/providers.py` (шапка),
`_audit/build_exe.py`, `_audit/restore_proxybridge.py`, `README.md`, `dist/README.txt`,
`dist/PORTABLE-README.md`, `dist/START.cmd`, `dist/SELF-TEST.cmd`, `dist/config/settings.json`,
`dist/config/settings.example.json`, `dist/config/install_id.txt`, каталоги `dist/`, `dist/python`,
`dist/ProxyBridge`, `dist/bridge`, `dist/logs`, `dist/launchers`, `%APPDATA%\ProxyBridge`
(живой остаток), `%LOCALAPPDATA%\BunnySwitch` (отсутствует).
Ограничение: исполнение команд (`sc query`, `schtasks`, `reg query`) в этой сессии блокировалось,
поэтому состояние службы/задачи на этой машине по коду и файлам, а не по запросу к системе —
см. «Чего проверить не смог».

---

## 1. Таблица: вопрос → факт → файл:строка

### 1.1 Что пишется В СИСТЕМУ при работе

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Реестр, запись | `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`: `ProxyEnable`=1 (DWORD), `ProxyServer`="127.0.0.1:8899" (SZ), `ProxyOverride`="<local>" (SZ) | `build/BunnySwitch.cs:3057`, `:3148-3155` |
| Реестр, откат | Перед включением значения сохраняются в `config\system_proxy_backup.json` (один раз, до первого включения) и восстанавливаются оттуда (в т.ч. удалением значений, которых не было) | `build/BunnySwitch.cs:3058`, `:3127-3140`, `:3100-3124` |
| Реестр, HKLM | Единственное обращение к HKLM — **чтение** `SYSTEM\CurrentControlSet\Services\ProxyBridgeSvc` → `ImagePath`. Записи в HKLM в коде нет | `build/BunnySwitch.cs:2268-2280` |
| Реестр, автозапуск | `HKCU\...\Run` **не используется** — автозапуск делается задачей Планировщика (ниже) | `build/BunnySwitch.cs:3878-3885` |
| Служба | `ProxyBridgeSvc` ставит сторонний `ProxyBridge-Setup-4.3.0.exe`; программа только `sc query` / `sc start`. `sc stop` / `sc delete` в коде **отсутствуют** | `build/BunnySwitch.cs:2365-2381`, `:2288-2339` |
| Служба, самоподъём | Пока GUI жив, сторож каждые ≥10 с проверяет службу и **перезапускает** её (`StartService`), если она остановлена (до 3 попыток, пауза 30 с) | `build/BunnySwitch.cs:2900-2946` |
| Драйвер | `WinDivert64.sys` + `WinDivert.dll` в комплекте ProxyBridge — kernel-драйвер перехвата; грузится установщиком/библиотекой, в коде программы не упоминается | `dist/ProxyBridge/WinDivert64.sys`, `dist/ProxyBridge/WinDivert.dll` |
| Планировщик (точная запись) | Задача `\NuVpnPogodi`: `schtasks /Create /TN "NuVpnPogodi" /TR "<полный путь к exe>" --tray /SC ONLOGON /RL HIGHEST /F`; старая задача `BunnySwitch` удаляется | `build/BunnySwitch.cs:913-914`, `:3881-3885`, `:3878-3879` |
| Файлы вне папки программы | `%LOCALAPPDATA%\BunnySwitch\ProxyBridge\` — цель тихой установки ProxyBridge (`/S /D=...`) | `build/BunnySwitch.cs:2312-2317` |
| Файлы вне папки программы | `%APPDATA%\ProxyBridge\profiles\NuVpnPogodi.pbprofile` (правила перехвата) и `%APPDATA%\ProxyBridge\settings.json` (`ActiveProfileName`, `StartWithWindows=false`) | `build/BunnySwitch.cs:2503-2506`, `:2550`, `:2554-2574` |
| Файлы вне папки программы | `%TEMP%\BunnySwitch_*.tmp` (обходной путь записи), `%TEMP%\BunnySwitch-gui.log` (дубль лога), `%TEMP%\bs_ping.txt` / `bs_ip.txt` (самотест) | `BunnySwitch.cs:174-175`, `:4157`; `dist/SELF-TEST.cmd:26`, `:59` |
| Логи | `logs\gui.log` (GUI) и `logs\bridge.log` (мост, ротация на 2 МБ → `bridge.log.1`) — внутри папки, не в Event Log | `BunnySwitch.cs:1046`; `build/bunny_bridge.py:40`, `:83-92` |
| Чего в системе НЕТ | Ни записи в HKLM, ни правил firewall, ни исключений Defender, ни `%ProgramData%` — таких вызовов в коде нет | поиск по `build/*`: единственное `LocalMachine` — `BunnySwitch.cs:2268` (чтение) |

### 1.2 Какие пути программа вычисляет

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Корень | `baseDir = AppDomain.CurrentDomain.BaseDirectory` (папка exe); `configDir=baseDir\config`, `logsDir=baseDir\logs`, настройки=`config\settings.json`, скрипт моста=`baseDir\bridge\bunny_bridge.py` | `build/BunnySwitch.cs:1041-1046` |
| Python-мост | Свои файлы считает от **своего** расположения: `HERE=dirname(__file__)`, `BASE=dirname(HERE)` → тот же корень exe | `build/bunny_bridge.py:28`, `:35-40` |
| Самотест | Конфиг ищется рядом со скриптом (`build/../dist/config` или `bridge/../config`), `BUNNY_CONFIG` переопределяет | `build/selftest.py:30`, `:37-48` |
| `%LOCALAPPDATA%` | 1) цель установки ProxyBridge `...\BunnySwitch\ProxyBridge`; 2) чтение кэша браузеров: `Yandex\YandexBrowser`, `Google\Chrome`, `Chromium`, `Microsoft\Edge` → `<профиль>\Local Extension Settings\<EXTENSION_ID>` | `BunnySwitch.cs:2312-2314`; `build/bunny_api.py:284-305` |
| `%APPDATA%` | Проба на запись `...\ProxyBridge\profiles\.bunnyswitch_write_test`, профиль `.pbprofile`, `settings.json` ProxyBridge | `BunnySwitch.cs:142-162`, `:2503-2506`, `:2664-2669` |
| `%ProgramData%` | Не используется вообще (0 совпадений в `build/*.cs` и `*.py`) | — |
| `%TEMP%` | Обходник записи, дубль gui-лога, файлы самотеста | `BunnySwitch.cs:174-175`, `:4157`; `SELF-TEST.cmd:26,59` |
| Зашитые абсолютные пути (runtime) | Нет: ни в `BunnySwitch.cs`, ни в `bunny_bridge.py` / `bunny_api.py` / `providers.py` / `selftest.py` нет `D:\...` | поиск по `build/` — 0 совпадений |
| Зашитые абсолютные пути (сборка) | `_audit/build_exe.py`: `BUILD = "D:\Programs\BunnySwitch\build"` (устаревший путь; папка теперь `NuVpnPogodiPC`) и `CSC = C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` | `_audit/build_exe.py:6-7` |
| Данные, уезжающие с папкой | `dist/config/install_id.txt` — UUID установки **в папке**, переносится как есть; создаётся `uuid4`, если файла нет. Второй, «репозиторный» `config/install_id.txt` (другой UUID) мостом не используется | `dist/config/install_id.txt:1`, `config/install_id.txt:1`; `bunny_api.py:73-90`; `bunny_bridge.py:1016-1018` |
| Прочие генерируемые файлы | `launchers\*.cmd` (env-режим; папка сейчас пуста, `env_apps: []`), `build/catalog_cache.json` (кэш каталога серверов) | `BunnySwitch.cs:3657-3662`; `dist/config/settings.json:14`; `build/catalog_cache.json:1` |

### 1.3 Первый запуск на чистой машине

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Создаётся само | `config\`, `logs\`, `settings.json` (при первом показе окна), `launchers\`, `config\install_id.txt`, профиль `.pbprofile`, установка ProxyBridge + `sc start ProxyBridgeSvc` | `BunnySwitch.cs:1074-1085`, `:2142-2143`, `:2210-2225`, `:2168-2183`; `bunny_bridge.py:1016-1018` |
| Требует сети | Сессия провайдера (Bunny / VPG / Browsec / Censor) — без неё мост поднимается, но трафик не идёт. Установка ProxyBridge сети не требует (setup лежит в `dist\ProxyBridge`) | `bunny_bridge.py:1014-1035`; `dist/ProxyBridge/ProxyBridge-Setup-4.3.0.exe` |
| Требует админа | Манифест `requireAdministrator` → UAC **на каждом** старте exe; плюс самоэлевация в `Main`, плюс `Verb="runas"` для ProxyBridge, плюс `runas`-фолбэк записи файла | `build/app.manifest:7`; `BunnySwitch.cs:27-39`, `:2411`, `:216-225` |
| Без .NET Framework 4.x | exe собран `csc` из v4.0.30319 (`/target:winexe`, `/r:System.Web.Extensions.dll`, используется `JavaScriptSerializer`) → без .NET FW 4.x не стартует вовсе (Win10/11 несут 4.8; «чистая» Win7 или урезанная сборка — нет) | `_audit/build_exe.py:7`, `:12-14`; `BunnySwitch.cs:12`; `dist/PORTABLE-README.md:97-99` |
| 32-битная Windows | В комплекте один `WinDivert64.sys` (x64, `WinDivert32.sys` нет) и один набор `python313.dll` / `pythonw.exe`; 32-битных вариантов нет → перехват и мост на x86 не заработают. Требование «Win10/11 x64» заявлено в доках | `dist/ProxyBridge/`, `dist/python/`; `README.md:3`, `PORTABLE-README.md:11` |
| Папка с пробелами/кириллицей | Пути в кавычках; запускалки env-режима для кириллического пути покрыты тестом (UTF-8 без BOM + `chcp 65001` + `cd /d`). Хрупкое место — ручная сборка строки `/TR` для задачи с экранированием `\"` → `\"` | `BunnySwitch.cs:3687-3741`, `:3881-3885`; `tests/test_env.py:1-40` |
| Папка только для чтения (флешка, диск с защитой) | `Directory.CreateDirectory(configDir)` — **первая** строка `InitializeAll()`; исключение уходит в общий `catch` → «Ошибка запуска», инициализация обрывается (мост не поднимается). Резервный `WriteTextSafe` (temp → cmd → PowerShell → UAC-cmd) спасает отдельные записи, но не этот шаг | `BunnySwitch.cs:2142`, `:2255-2259`, `:164-236` |
| Без интернета | Мост стартует и слушает 8899, провайдер отваливается в `bridge.log`, GUI живёт; ProxyBridge ставится локально, служба поднимается. Установка возможна, трафика нет | `bunny_bridge.py:1014-1035`; `BunnySwitch.cs:2185-2201` |

### 1.4 Второй экземпляр и повторный запуск

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Как понимает, что уже запущен | Глобальный мьютекс `Global\NuVpnPogodi.SingleInstance` (тестовый — `...Test`); при занятом — `FindWindow` по заголовку окна, `SW_RESTORE` / MessageBox | `BunnySwitch.cs:43-54`, `:99-115` |
| Мьютекс общий на машину | `Global\` → вторая копия **из другой папки** тоже не запустится, пока жива первая | `BunnySwitch.cs:44-45` |
| Мост | Второй мост не встанет: `bind` 8899 → `cannot bind ...`, код возврата 1; GUI перед стартом проверяет `BridgePing()` | `bunny_bridge.py:1025-1031`; `BunnySwitch.cs:2185` |
| Служба уже стоит от прошлой копии | Читается `ImagePath` из HKLM и найденная папка **переиспользуется**, повторной установки нет | `BunnySwitch.cs:2264-2285`, `:2168-2173` |
| Профиль общий на машину | `.pbprofile` один: новая копия **перезапишет** правила старой, обе будут работать по списку приложений новой | `BunnySwitch.cs:2503-2552`, `:2664-2669` |
| Папку перенесли, служба/правила остались | Служба и драйвер живут в `%LOCALAPPDATA%`, от папки программы не зависят; перехват продолжается по последнему профилю — в том числе на мёртвый 8899, если мост не поднялся | `BunnySwitch.cs:2312-2314`, `:2503-2552` |
| Папку перенесли, задача автозапуска осталась | `StartupTaskExists()` = true → в лог пишется «Автозапуск: задача на месте», путь в `/TR` **не сверяется** → задача указывает на старую папку и молча не срабатывает | `BunnySwitch.cs:3859-3864`, `:3896-3907` |
| Службу остановили вручную | Пока GUI жив, сторож поднимет её обратно (до 3 раз), даже если причина — чужая копия | `BunnySwitch.cs:2900-2946` |

### 1.5 Что остаётся после «унесли папку» и как снять

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Остаётся 1: реестр | `HKCU\...\Internet Settings` может остаться с `ProxyEnable=1`, `ProxyServer=127.0.0.1:8899`, `ProxyOverride=<local>`. Откат идёт только при штатном выходе/падении процесса и **из файла-резерва в папке**; если папку унесли — резерва нет, WinINet-клиенты (IE/Edge/Office/проводник) остаются без интернета | `BunnySwitch.cs:3148-3155`, `:3167-3177`, `:3100-3104`, `:4120-4139` |
| Остаётся 2: служба | `ProxyBridgeSvc` + файлы в `%LOCALAPPDATA%\BunnySwitch\ProxyBridge`; `ExitApp()` службу не останавливает и не удаляет | `BunnySwitch.cs:4120-4139` |
| Остаётся 3: драйвер | Загруженный `WinDivert64.sys` (kernel-служба WinDivert создаётся библиотекой) — переживает закрытие программы | `dist/ProxyBridge/WinDivert64.sys` |
| Остаётся 4: профиль | `%APPDATA%\ProxyBridge\` (`.pbprofile`, `settings.json`). На этой машине фактически лежат 4 файла: `NuVpnPogodi.pbprofile`, `BunnySwitch.pbprofile` (старый бренд), `bunny.pbprofile`, `bunny (2).pbprofile` — остатки прошлых копий | `%APPDATA%\ProxyBridge\profiles` (факт ФС); `BunnySwitch.cs:2503-2550` |
| Остаётся 5: задача | `\NuVpnPogodi` в Планировщике с путём к exe; `/RL HIGHEST` → при входе UAC | `BunnySwitch.cs:3881-3885` |
| Остаётся 6: мелочь | `%TEMP%\BunnySwitch-gui.log`, `%TEMP%\bs_*.txt` | `BunnySwitch.cs:4157`; `SELF-TEST.cmd:26,59` |

Порядок корректного снятия:
1. В программе — «Выход» (вернёт `ProxyEnable` / `ProxyServer` / `ProxyOverride` из `config\system_proxy_backup.json`).
2. `schtasks /Delete /TN "NuVpnPogodi" /F` (и `"BunnySwitch"`, если осталась).
3. `sc stop ProxyBridgeSvc`, затем `sc delete ProxyBridgeSvc` (или штатный деинсталлятор из `%LOCALAPPDATA%\BunnySwitch\ProxyBridge`).
4. `sc query WinDivert` → при наличии `sc stop` / `sc delete`, при необходимости перезагрузка (драйвер держит файл).
5. Проверить `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`: `ProxyEnable=0`; значения `ProxyServer` / `ProxyOverride` удалить, если там был `127.0.0.1:8899`.
6. Удалить `%APPDATA%\ProxyBridge` и `%LOCALAPPDATA%\BunnySwitch`.
7. Удалить `%TEMP%\BunnySwitch-gui.log`, `%TEMP%\bs_*.txt`.
8. Только после этого уносить папку.

### 1.6 Режим БЕЗ администратора

| Вопрос | Факт | Файл:строка |
|---|---|---|
| Env-режим уже есть | Класс `EnvApp`, ключ `env_apps` в настройках, отдельная ветка UI: `.py` / `.cmd` / `.bat` не перехватываются, а запускаются через `HTTP_PROXY` / `HTTPS_PROXY` | `BunnySwitch.cs:271-309`, `:1985-1998`, `:2127-2131`, `:3618-3655` |
| Что делает запускалка | Генерирует `launchers\<имя>.cmd`: `set HTTP_PROXY/HTTPS_PROXY/http_proxy/https_proxy`, `NO_PROXY=localhost,127.0.0.1,::1`, `ALL_PROXY=` (пусто), `cd /d` в рабочую папку, запуск exe/скрипта; пересобирается при каждом старте | `BunnySwitch.cs:3687-3741`, `:2203-2208`, `:3657-3662` |
| Запуск из GUI | `LaunchEnvApp` → `cmd /c start "" "<launcher>"` | `BunnySwitch.cs:3768-3786` |
| Мосту админ не нужен | `bunny_bridge.py` только биндит `127.0.0.1:8899` и ходит в API — ни служб, ни драйверов | `bunny_bridge.py:1014-1045` |
| Что мешает жить без админа | (1) манифест `requireAdministrator`; (2) самоэлевация в `Main`; (3) обязательная установка/запуск ProxyBridge; (4) `StartService()` и сторож; (5) `WriteProfile()` + системный прокси | `app.manifest:7`; `BunnySwitch.cs:27-39`, `:2168-2183`, `:2370-2381`, `:2900-2946`, `:2210-2225`, `:2499-2581` |
| Где вся работа с ProxyBridge и UAC | ProxyBridge: `InstalledProxyDir` 2264-2286, `InstallProxyBridge` 2288-2339, `ServiceRunning` 2365-2368, `StartService` 2370-2381, `StartProxyBridge` 2391-2422 (**`Verb="runas"`** — 2411), `WriteProfile` 2499-2581, `ProfileExists` 2664-2670, сторож 2900-2946. UAC: `app.manifest:7`, `Main` 27-39, фолбэк `WriteTextSafe` 213-232 | см. перечисленные строки |
| Что сохраняется без службы/драйвера | Мост 8899 + получение сессии (API или браузерный резерв) + env-запуск + список приложений + логи. **Теряется:** перехват произвольных `.exe`, системный прокси на всю ОС, блокировка UDP/QUIC | `BunnySwitch.cs:271-273`, `:2513-2520` |

---

## Риски на чужой машине

- **Системный прокси может остаться включённым «в никуда».** Резерв лежит в папке; унесли папку или убили процесс — `ProxyEnable=1` + `127.0.0.1:8899` остаются в HKCU, WinINet-трафик умирает (`BunnySwitch.cs:3148-3155`, `:3167-3177`).
- **Служба и драйвер остаются навсегда.** `ExitApp()` не делает `sc stop/delete`; перехват живёт по последнему профилю и без программы (`:4120-4139`).
- **Сторож поднимает службу обратно.** Ручная `sc stop` при живом GUI бесполезна — через ≤10 с служба будет запущена снова, до 3 попыток (`:2900-2946`).
- **Профиль один и общий.** Две копии на машине конфликтуют: последняя запущенная перезаписывает правила (`%APPDATA%\ProxyBridge\profiles\NuVpnPogodi.pbprofile`, `:2503-2552`).
- **Автозапуск после переноса ломается молча** — путь в `/TR` не сверяется (`:3896-3907`).
- **Автозапуск с `/RL HIGHEST`** — UAC при каждом входе в систему (`:3883-3885`).
- **Мьютекс `Global\`** — вторая копия не запустится, пользователь увидит только «уже запущен» (`:43-54`).
- **`install_id.txt` клонируется с папкой** — две машины представляются провайдеру одним идентификатором (`dist/config/install_id.txt`, `bunny_api.py:73-90`).
- **Папка только для чтения убивает старт целиком** — `CreateDirectory(configDir)` в начале `InitializeAll` (`:2142`).
- **32-битная Windows и «голый» .NET:** нет `WinDivert32.sys`, нет 32-битного Python; без .NET FW 4.x exe не стартует (`dist/ProxyBridge/`, `_audit/build_exe.py:7`).
- **Права на `%APPDATA%\ProxyBridge`:** профиль, созданный при первом запуске под админом, другому пользователю может не даться на запись — фолбэки требуют UAC (`:164-236`).
- **Версия ProxyBridge в `%LOCALAPPDATA%` не сверяется** — при переносе более новой сборки останется старый ProxyBridge (`:2264-2285`).
- **Расхождение `build/` и `dist/bridge/`:** в поставке более старые python-файлы (`dist/bridge/bunny_api.py` 16 692 Б против `build/bunny_api.py` 19 804 Б; `providers.py` 40 922 против 41 033) — при упаковке на флешку легко увезти не тот код.
- **Антивирус** может ругаться на WinDivert; исключений код не создаёт (`dist/README.txt:70-71`).

---

## Что нужно для режима без админа

Уже готово (переиспользуется как есть):
- мост `bunny_bridge.py` — обычный пользовательский процесс на `127.0.0.1:8899`;
- env-запуск: `EnvApp`, `AddEnvApp`, `WriteEnvLauncher`, `LaunchEnvApp`, папка `launchers\` (`BunnySwitch.cs:271-309`, `:3618-3741`);
- список приложений, настройки, логи, браузерный резерв (только чтение `%LOCALAPPDATA%`, `bunny_api.py:284-305`).

Что поменять (минимальный набор):
1. `build/app.manifest:7` — `requireAdministrator` → `asInvoker` (иначе UAC будет всегда, независимо от кода).
2. `build/BunnySwitch.cs:27-39` — убрать самоэлевацию из `Main` (или включать её только для режима перехвата).
3. `build/BunnySwitch.cs:2168-2183` — не вызывать `InstallProxyBridge()` / `StartService()`; сразу `StartBridge()`.
4. `build/BunnySwitch.cs:2210-2225` и сторож `2900-2946` — не вызывать `RestartProxyBridge()` / `StartService()`; не включать системный прокси как fallback (`EnableSystemProxy`, `:3142-3165`).
5. `build/BunnySwitch.cs:2499-2581`, `2664-2670` — не писать `%APPDATA%\ProxyBridge\*.pbprofile` и `settings.json`.
6. `build/BunnySwitch.cs:2391-2422` — не запускать `ProxyBridge.exe` с `Verb="runas"` (строка 2411).
7. UI (`:1198-1206`, `:1290-1310`) — спрятать «Открыть ProxyBridge» и «Добавить .exe…», оставить «Добавить .py/.cmd/.bat» и «Запустить»; в статусе писать «режим без админа: только HTTP(S)_PROXY».
8. Флаг режима: достаточно `BUNNY_ENV_ONLY=1` рядом с уже существующими `BUNNY_NO_PROXYBRIDGE` (`:1048`) и `BUNNY_NO_ELEVATE` (`:25`), чтобы не плодить новую сборку.
9. Ничего не менять в `build/*.py` — мост уже не требует прав.

Что останется недоступно без админа: перехват произвольных `.exe` (Telegram, браузеры, Electron), системный прокси на всю ОС, блокировка UDP/QUIC. Всё, что читает `HTTP_PROXY` / `HTTPS_PROXY` (python/httpx/openai, node, git, curl, npm), работает полностью.

---

## Чего проверить не смог

- `sc query ProxyBridgeSvc`, `schtasks /Query /TN NuVpnPogodi`, `reg query "HKCU\...\Internet Settings"` — исполнение команд в этой сессии блокировалось; состояние службы/задачи/ключа подтверждено кодом, а не запросом к системе (в задании служба значилась RUNNING — принято как данность).
- Разрядность PE-файлов (`python313.dll`, `NuVpnPogodi.exe`) — бинарный разбор недоступен; вывод «x64» сделан по наличию только `WinDivert64.sys` и по требованию x64 в доках.
- Побочные эффекты стороннего `ProxyBridge-Setup-4.3.0.exe` (правила firewall, исключения Defender, записи в HKLM/Program Files) — по коду программы не видны, установщик не разбирался.
- На этой машине `%LOCALAPPDATA%\BunnySwitch` **отсутствует**, хотя `dist/logs/bridge.log` активно пишется (мост живёт из этой папки). То есть служба/профиль остались от более ранних копий (ровно тот сценарий, о котором вопрос), а файлы ProxyBridge лежат не в ожидаемом месте; точный `ImagePath` без `sc query` не получен.

---

## Главное (3 строки)

1. Папка переносится, но «портативной» она не является: на новом ПК она ставит службу ProxyBridgeSvc + драйвер WinDivert в `%LOCALAPPDATA%\BunnySwitch\ProxyBridge`, пишет профиль в `%APPDATA%\ProxyBridge`, создаёт задачу `\NuVpnPogodi` (`/SC ONLOGON /RL HIGHEST`) и правит `HKCU\...\Internet Settings` — всё это остаётся после того, как папку унесли, и требует отдельного снятия.
2. Данные (список приложений, `install_id.txt`, логи) уезжают вместе с папкой, но `install_id` при этом клонируется на все машины, автозапуск после переноса ломается молча (задача смотрит в старую папку), а незакрытый `ProxyEnable=1` способен оставить чужой ПК без интернета.
3. Режим без админа реализуем почти без нового кода — мост и env-запускалки (`HTTP_PROXY` / `HTTPS_PROXY`) уже есть и прав не требуют; нужен exe с `asInvoker` и обход пяти участков работы с ProxyBridge/UAC, ценой перехвата произвольных exe и системного прокси.
