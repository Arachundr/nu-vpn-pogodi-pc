@echo off
"%SystemRoot%\System32\chcp.com" 65001 >nul
setlocal
set "R=%~dp0"
if "%BUNNY_BRIDGE_PORT%"=="" (set "PORT=8899") else (set "PORT=%BUNNY_BRIDGE_PORT%")
set FAILS=0
echo ============================================
echo  NuVpnPogodi SELF-TEST  (port %PORT%)
echo ============================================

call :check_ping
call :check_service
call :check_profile
call :check_ip
call :check_openrouter

echo.
if "%FAILS%"=="0" (echo РЕЗУЛЬТАТ: всё работает) else (echo РЕЗУЛЬТАТ: сбоев %FAILS%, см. dist\logs\gui.log)
echo.
pause
exit /b %FAILS%

:check_ping
echo.
echo [1/5] Мост отвечает...
"%SystemRoot%\System32\curl.exe" -s -m 5 "http://127.0.0.1:%PORT%/bunny-bridge-ping" > "%TEMP%\bs_ping.txt" 2>nul
"%SystemRoot%\System32\findstr.exe" /c:"OK BunnySwitch bridge" "%TEMP%\bs_ping.txt" >nul
if errorlevel 1 (echo   [FAIL] мост не отвечает на 127.0.0.1:%PORT% & set /a FAILS+=1) else (echo   [OK] & type "%TEMP%\bs_ping.txt")
exit /b 0

:check_service
echo.
echo [2/5] Служба ProxyBridge...
"%SystemRoot%\System32\sc.exe" query ProxyBridgeSvc | "%SystemRoot%\System32\findstr.exe" RUNNING >nul
if errorlevel 1 (echo   [FAIL] ProxyBridgeSvc не RUNNING & set /a FAILS+=1) else (echo   [OK] RUNNING)
exit /b 0

:check_profile
echo.
echo [3/5] Профиль ProxyBridge без процессов моста...
set "PROFILE=%APPDATA%\ProxyBridge\profiles\NuVpnPogodi.pbprofile"
if not exist "%PROFILE%" (
  echo   [FAIL] профиль не найден & set /a FAILS+=1 & exit /b 0
)
rem Профиль — один JSON в одну строку, поэтому ищем через PowerShell, а не
rem findstr: иначе имя правила "NuVpnPogodi: python.exe" ложно ловится как
rem процесс моста. python.exe разрешён (мост работает как bunny_runner.exe).
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$p=Join-Path $env:APPDATA 'ProxyBridge\profiles\NuVpnPogodi.pbprofile'; try{$j=Get-Content -Raw -LiteralPath $p | ConvertFrom-Json}catch{exit 2}; $bad=@($j.ProxyRules | Where-Object { $_.ProcessName -match '^(bunny_runner|bunny_bridge|bunnyswitch|pythonw|pyw)' }); if($bad.Count -gt 0){exit 3}; $py=@($j.ProxyRules | Where-Object { $_.ProcessName -match '^python' }); if($py.Count -gt 0){exit 4}; exit 0"
set "PRC=%ERRORLEVEL%"
if "%PRC%"=="0" echo   [OK] запрещённых процессов моста нет
if "%PRC%"=="2" (echo   [FAIL] профиль не читается & set /a FAILS+=1)
if "%PRC%"=="3" (echo   [FAIL] в правилах есть процесс моста ^(bunny_runner/pythonw/bunnyswitch^) — будет петля & set /a FAILS+=1)
if "%PRC%"=="4" echo   [WARN] python.exe в правилах — это разрешено: мост работает как bunny_runner.exe
exit /b 0

:check_ip
echo.
echo [4/5] Внешний IP через мост...
"%SystemRoot%\System32\curl.exe" -s -m 25 -x "http://127.0.0.1:%PORT%" https://api.ipify.org > "%TEMP%\bs_ip.txt" 2>nul
set /p IP=<"%TEMP%\bs_ip.txt"
if "%IP%"=="" (echo   [FAIL] нет ответа через прокси & set /a FAILS+=1) else (echo   [OK] IP: %IP%)
exit /b 0

:check_openrouter
echo.
echo [5/5] OpenRouter через мост...
"%SystemRoot%\System32\curl.exe" -s -o nul -w "  http_code=%%{http_code}\n" -m 25 -x "http://127.0.0.1:%PORT%" https://openrouter.ai/api/v1/models
exit /b 0
