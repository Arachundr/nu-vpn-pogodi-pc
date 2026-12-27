@echo off
"%SystemRoot%\System32\chcp.com" 65001 >nul
setlocal EnableExtensions
title NuVpnPogodi - удаление

set "DRY="
if /i "%DRYRUN%"=="1" set "DRY=1"
if /i "%~1"=="--dry-run" set "DRY=1"
set "FORCE="
if /i "%~1"=="--force" set "FORCE=1"

set "R=%~dp0"
if "%R:~-1%"=="\" set "R=%R:~0,-1%"

set "OWNED="
set "OWPORT="
set "LEGACY="
if exist "%R%\config\proxybridge_owned.txt" (
  set "OWNEDFILE=%R%\config\proxybridge_owned.txt"
  rem Метка: ровно одно число 1..65535. Разбор в PowerShell: без восьмеричных нулей и лишних строк.
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "try { $l=@(Get-Content -LiteralPath $env:OWNEDFILE | Where-Object { $_.Trim() -ne '' }); if ($l.Count -ne 1) { exit 1 }; $n=0; if (-not [int]::TryParse($l[0].Trim(), [ref]$n) -or $n -lt 1 -or $n -gt 65535) { exit 1 }; Write-Output $n } catch { exit 1 }" >"%TEMP%\bs_owned_port.txt" 2>nul
  if exist "%TEMP%\bs_owned_port.txt" set /p OWPORT=<"%TEMP%\bs_owned_port.txt"
  del /f /q "%TEMP%\bs_owned_port.txt" >nul 2>&1
)
if defined OWPORT set "OWNED=1"
rem Старая метка «1» (до 24.12.2026) порта не знает: такую установку узнаём только по папке службы.
if "%OWPORT%"=="1" set "LEGACY=1"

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
echo  Удаление NuVpnPogodi - ProxyBridge
echo ============================================
if defined DRY echo  РЕЖИМ СУХОГО ПРОГОНА: ни одна команда не выполняется.
echo.

echo [1/7] Закрываю программу...
call :killproc NuVpnPogodi.exe
call :killproc BunnySwitch.exe

echo.
echo [2/7] Возвращаю системный прокси...
set "BACKUP=%R%\config\system_proxy_backup.json"
if exist "%BACKUP%" (
  if defined DRY (
    echo   БУДЕТ: восстановить системный прокси из config\system_proxy_backup.json
    set /a OK+=1
  ) else (
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; try { $j = Get-Content -Raw -LiteralPath '%BACKUP%' | ConvertFrom-Json; foreach ($n in @('ProxyEnable','ProxyServer','ProxyOverride')) { $p = $j.PSObject.Properties[$n]; if ($p -eq $null -or $p.Value -eq $null) { Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue } elseif ($n -eq 'ProxyEnable') { Set-ItemProperty -Path $k -Name $n -Value ([int]$p.Value) -Type DWord } else { Set-ItemProperty -Path $k -Name $n -Value ([string]$p.Value) } }; exit 0 } catch { exit 1 }"
    if errorlevel 1 (
      echo   [ОШИБКА] не удалось восстановить прокси из резерва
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
      echo   [ПРОПУЩЕНО] системный прокси не наш или не включён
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
echo [3/7] Удаляю задачи Планировщика...
call :deltask "\NuVpnPogodi"
call :deltask "\BunnySwitch"

echo.
echo [4/7] Останавливаю и удаляю службу ProxyBridgeSvc...
call :maybe_delsvc ProxyBridgeSvc

echo.
echo [5/7] Останавливаю и удаляю службу WinDivert...
call :maybe_delsvc WinDivert
rem Метка нужна только для разбора служб: после удаления она не должна оставаться.
rem Если служба оказалась из нашей папки, но не подтвердилась по порту, метку оставляем.
if not defined DRY if defined OWNED if not defined SVCBLOCK del /f /q "%R%\config\proxybridge_owned.txt" >nul 2>&1

echo.
echo [6/7] Удаляю свой профиль и временные файлы...
call :rmfile "%APPDATA%\ProxyBridge\profiles\NuVpnPogodi.pbprofile"
if defined FORCE goto :rmdir_own
if defined SVCBLOCK goto :rmdir_skip
if defined OWNED goto :rmdir_own
:rmdir_skip
echo   [ПРОПУЩЕНО] папка %LOCALAPPDATA%\BunnySwitch оставлена: установка не наша
set /a SKIP+=1
goto :rmdir_own_done
:rmdir_own
call :rmdir "%LOCALAPPDATA%\BunnySwitch"
:rmdir_own_done
call :rmfile "%TEMP%\BunnySwitch-gui.log"
call :rmfile "%TEMP%\bs_*.txt"

echo.
echo [7/7] Папка программы...
if defined DRY (
  echo   БУДЕТ: спросить об удалении папки программы %R%
  set /a OK+=1
  set "ASKDEL=0"
  goto :summary
)
set "ANS="
set /p "ANS=Удалить и саму папку программы? (y/N): "
if /i "%ANS%"=="y" (
  echo   [OK] папка будет удалена после выхода
  set /a OK+=1
  set "ASKDEL=1"
) else (
  echo   [ПРОПУЩЕНО] папка программы оставлена
  set /a SKIP+=1
  set "ASKDEL=0"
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
if not defined OWNED if not defined FORCE (
  echo.
  echo  Службы ProxyBridge/WinDivert оставлены: эта установка их не создавала.
  echo  Если нужно удалить и их, запустите: UNINSTALL.cmd --force
)
echo.
echo Если после удаления пропал интернет в браузере - запусти FIX-INTERNET.cmd
echo.
if "%ASKDEL%"=="1" (
  echo   Запускаю удаление папки после выхода...
  start "" /b cmd /c "ping -n 4 127.0.0.1 >nul & cd /d "%TEMP%" & rd /s /q "%R%""
)
pause
exit /b 0

:killproc
tasklist /FI "IMAGENAME eq %~1" /NH 2>nul | findstr /i /c:"%~1" >nul
if errorlevel 1 (
  echo   [ПРОПУЩЕНО] %~1 не запущен
  set /a SKIP+=1
  exit /b 0
)
if defined DRY (
  echo   БУДЕТ: taskkill /IM %~1 /F
  set /a OK+=1
  exit /b 0
)
taskkill /IM %~1 /F >nul 2>&1
if errorlevel 1 (
  echo   [ОШИБКА] не удалось закрыть %~1
  set /a FAIL+=1
) else (
  echo   [OK] %~1 закрыт
  set /a OK+=1
)
exit /b 0

:deltask
schtasks /Query /TN "%~1" >nul 2>&1
if errorlevel 1 (
  echo   [ПРОПУЩЕНО] задача %~1 не найдена
  set /a SKIP+=1
  exit /b 0
)
if defined DRY (
  echo   БУДЕТ: schtasks /Delete /TN "%~1" /F
  set /a OK+=1
  exit /b 0
)
schtasks /Delete /TN "%~1" /F >nul 2>&1
if errorlevel 1 (
  echo   [ОШИБКА] не удалось удалить задачу %~1
  set /a FAIL+=1
) else (
  echo   [OK] задача %~1 удалена
  set /a OK+=1
)
exit /b 0

:maybe_delsvc
if defined FORCE goto :delsvc
if not defined OWNED goto :svc_foreign
call :ownedsvc "%~1"
if errorlevel 3 goto :svc_foreign
if errorlevel 2 goto :svc_unconfirmed
if errorlevel 1 goto :svc_foreign
goto :delsvc
:svc_unconfirmed
set "SVCBLOCK=1"
:svc_foreign
echo   [ПРОПУЩЕНО] служба %~1 не создана этой программой
set /a SKIP+=1
exit /b 0

:ownedsvc
rem 0 = служба наша (файл в нашей папке и порт метки совпал с портом активного профиля);
rem 2 = файл в нашей папке, но порт не подтверждён; 3 = служба не из нашей папки.
set "SVCN=%~1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$dir=(Join-Path $env:LOCALAPPDATA 'BunnySwitch\ProxyBridge').TrimEnd('\'); $ip=''; try { $ip=[string](Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\'+$env:SVCN) -ErrorAction Stop).ImagePath } catch { exit 3 }; $ip=$ip.Trim().Trim([char]34); if ($ip.StartsWith('\??\')) { $ip=$ip.Substring(4) } elseif ($ip.StartsWith('\SystemRoot\')) { $ip=Join-Path $env:SystemRoot $ip.Substring(12) }; if (-not ($ip.StartsWith($dir+'\', [System.StringComparison]::OrdinalIgnoreCase))) { exit 3 }; if ($env:LEGACY -eq '1') { exit 0 }; $p=$null; try { $a=Join-Path $env:APPDATA 'ProxyBridge'; $s=Get-Content -Raw -LiteralPath (Join-Path $a 'settings.json') | ConvertFrom-Json; $n=[string]$s.ActiveProfileName; if ($n) { $j=Get-Content -Raw -LiteralPath (Join-Path $a ('profiles\'+$n+'.pbprofile')) | ConvertFrom-Json; $c=@($j.ProxyConfigs)[0]; if ($c -and $c.Port) { $p=[int]$c.Port } } } catch {}; if (-not $p) { try { $x=[string](Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyServer -ErrorAction SilentlyContinue).ProxyServer; if ($x -match '127\.0\.0\.1:(\d+)') { $p=[int]$matches[1] } } catch {} }; if (-not $p) { exit 2 }; $op=0; if (-not [int]::TryParse($env:OWPORT, [ref]$op) -or $op -lt 1 -or $op -gt 65535 -or $op -ne $p) { exit 2 }; exit 0"
exit /b %errorlevel%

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

:rmdir
if not exist "%~1" (
  echo   [ПРОПУЩЕНО] нет %~1
  set /a SKIP+=1
  exit /b 0
)
if defined DRY (
  echo   БУДЕТ: rd /s /q "%~1"
  set /a OK+=1
  exit /b 0
)
rd /s /q "%~1"
if exist "%~1" (
  echo   [ОШИБКА] не удалось удалить %~1
  set /a FAIL+=1
) else (
  echo   [OK] удалено %~1
  set /a OK+=1
)
exit /b 0

:rmfile
if not exist "%~1" (
  echo   [ПРОПУЩЕНО] нет %~1
  set /a SKIP+=1
  exit /b 0
)
if defined DRY (
  echo   БУДЕТ: del /f /q "%~1"
  set /a OK+=1
  exit /b 0
)
del /f /q "%~1" >nul 2>&1
if exist "%~1" (
  echo   [ОШИБКА] не удалось удалить %~1
  set /a FAIL+=1
) else (
  echo   [OK] удалено %~1
  set /a OK+=1
)
exit /b 0
