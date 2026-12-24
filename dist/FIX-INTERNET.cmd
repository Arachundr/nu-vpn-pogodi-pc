@echo off
"%SystemRoot%\System32\chcp.com" 65001 >nul
setlocal EnableExtensions
title NuVpnPogodi - починка интернета

set "DRY="
if /i "%DRYRUN%"=="1" set "DRY=1"
if /i "%~1"=="--dry-run" set "DRY=1"
set "FORCE="
if /i "%~1"=="--force" set "FORCE=1"
set "R=%~dp0"
if "%R:~-1%"=="\" set "R=%R:~0,-1%"
set "OWNED="
if exist "%R%\config\proxybridge_owned.txt" set "OWNED=1"

if not defined DRY (
  net session >nul 2>&1
  if errorlevel 1 (
    echo Запрашиваю права администратора...
    if "%~1"=="" (
      "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
      "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
    )
    exit /b
  )
)

set /a OK=0
set /a SKIP=0
set /a FAIL=0

echo ============================================
echo  Починка интернета после NuVpnPogodi
echo ============================================
if defined DRY echo  РЕЖИМ СУХОГО ПРОГОНА: ни одна команда не выполняется.
echo.

echo [1/4] Останавливаю и удаляю службы перехвата...
call :maybe_delsvc ProxyBridgeSvc
call :maybe_delsvc WinDivert

echo.
echo [2/4] Возвращаю системный прокси...
set "BACKUP=%R%\config\system_proxy_backup.json"
if exist "%BACKUP%" (
  if defined DRY (
    echo   БУДЕТ: восстановить системный прокси из config\system_proxy_backup.json
    set /a OK+=1
  ) else (
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; try { $j = Get-Content -Raw -LiteralPath '%BACKUP%' | ConvertFrom-Json; foreach ($n in @('ProxyEnable','ProxyServer','ProxyOverride')) { $p = $j.PSObject.Properties[$n]; if ($p -eq $null -or $p.Value -eq $null) { Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue } elseif ($n -eq 'ProxyEnable') { Set-ItemProperty -Path $k -Name $n -Value ([int]$p.Value) -Type DWord } else { Set-ItemProperty -Path $k -Name $n -Value ([string]$p.Value) } }; exit 0 } catch { exit 1 }"
    if errorlevel 1 (
      echo   [ОШИБКА] не удалось восстановить прокси из резерва - ничего не меняю
      set /a FAIL+=1
    ) else (
      echo   [OK] системный прокси восстановлен из резерва
      set /a OK+=1
    )
  )
) else (
  if defined DRY (
    echo   БУДЕТ: выключить системный прокси, если он выставлен на 127.0.0.1 ^(наш мост, любой порт^)
    set /a OK+=1
  ) else (
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; try { $s = (Get-ItemProperty -Path $k -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer; if ($s -match '^(https?=)?127\.0\.0\.1:\d+(;\s*(https?=)?127\.0\.0\.1:\d+)*$') { Set-ItemProperty -Path $k -Name ProxyEnable -Value 0 -Type DWord; Remove-ItemProperty -Path $k -Name ProxyServer -ErrorAction SilentlyContinue; Remove-ItemProperty -Path $k -Name ProxyOverride -ErrorAction SilentlyContinue; exit 0 } else { exit 2 } } catch { exit 1 }"
    if errorlevel 2 (
      echo   [ПРОПУЩЕНО] системный прокси не наш или уже выключен
      set /a SKIP+=1
    ) else if errorlevel 1 (
      echo   [ОШИБКА] не удалось прочитать настройки прокси
      set /a FAIL+=1
    ) else (
      echo   [OK] системный прокси выключен
      set /a OK+=1
    )
  )
)

echo.
echo [3/4] Очищаю кэш DNS...
if defined DRY (
  echo   БУДЕТ: ipconfig /flushdns
  set /a OK+=1
) else (
  ipconfig /flushdns >nul 2>&1
  if errorlevel 1 (
    echo   [ОШИБКА] не удалось очистить кэш DNS
    set /a FAIL+=1
  ) else (
    echo   [OK] кэш DNS очищен
    set /a OK+=1
  )
)

echo.
echo [4/4] Проверяю связь...
if defined DRY (
  echo   БУДЕТ: запрос https://api.ipify.org с таймаутом 10 секунд
  set /a OK+=1
) else (
  set "IP="
  for /f "delims=" %%a in ('"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; try { (Invoke-WebRequest -UseBasicParsing -Uri 'https://api.ipify.org' -TimeoutSec 10).Content } catch { exit 1 }" 2^>nul') do set "IP=%%a"
  if defined IP (
    echo   [OK] связь есть, внешний IP: %IP%
    set /a OK+=1
  ) else (
    echo   [ОШИБКА] нет связи - проверь кабель/Wi-Fi
    set /a FAIL+=1
  )
)

:summary
echo.
echo ============================================
echo  ИТОГО
echo ============================================
if defined DRY echo  Режим сухого прогона: ни одна команда не выполнена.
echo  Выполнено: %OK%
echo  Пропущено: %SKIP%
echo  Ошибок: %FAIL%
echo.
if "%FAIL%"=="0" (
  echo Готово. Открой сайт в браузере и проверь.
) else (
  echo Если интернет так и не появился - перезагрузи компьютер.
)
if not defined OWNED if not defined FORCE (
  echo Если проблема в службах ProxyBridge/WinDivert, запусти: FIX-INTERNET.cmd --force
)
echo.
pause
exit /b 0

:maybe_delsvc
if defined OWNED goto :delsvc
if defined FORCE goto :delsvc
echo   [ПРОПУЩЕНО] служба %~1 не создана этой программой
set /a SKIP+=1
exit /b 0

:delsvc
sc query "%~1" >nul 2>&1
if errorlevel 1 (
  echo   [ПРОПУЩЕНО] служба %~1 не установлена
  set /a SKIP+=1
  exit /b 0
)
if defined DRY (
  echo   БУДЕТ: sc stop "%~1" и sc delete "%~1"
  set /a OK+=1
  exit /b 0
)
sc stop "%~1" >nul 2>&1
set /a SVCWAIT=0
:delsvc_wait
sc query "%~1" | findstr /i "STOPPED" >nul
if not errorlevel 1 goto :delsvc_go
set /a SVCWAIT+=1
if %SVCWAIT% geq 10 goto :delsvc_go
ping -n 2 127.0.0.1 >nul
goto :delsvc_wait
:delsvc_go
sc delete "%~1" >nul 2>&1
if errorlevel 1 (
  echo   [ОШИБКА] не удалось удалить службу %~1
  set /a FAIL+=1
) else (
  echo   [OK] служба %~1 остановлена и удалена
  set /a OK+=1
)
exit /b 0
