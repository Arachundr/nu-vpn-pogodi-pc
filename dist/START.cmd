@echo off
setlocal
cd /d "%~dp0"
set "VN_EXE=%~dp0NuVpnPogodi.exe"
if not exist "%VN_EXE%" (
  echo NuVpnPogodi.exe не найден рядом со START.cmd.
  echo Распакуйте архив целиком в одну папку и запустите START.cmd оттуда.
  pause
  exit /b 1
)
echo Запускаю Ну, ВПН, погоди! ...
echo Windows спросит разрешение администратора - нажмите "Да".
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:VN_EXE -ArgumentList '--start' -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
if errorlevel 1 (
  echo Запуск отменён: без разрешения администратора не получится поставить службу и автозапуск.
  pause
  exit /b 1
)
exit /b 0
