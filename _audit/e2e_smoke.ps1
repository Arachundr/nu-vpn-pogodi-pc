# -*- coding: utf-8 -*-
# Живой смоук-тест ПК-версии: только чтение, ничего не переключает и не кликает.
# Запуск:  powershell -NoProfile -ExecutionPolicy Bypass -File _audit\e2e_smoke.ps1
# Смысл: за один прогон проверить всё, что уже ломалось 13.12.2026 —
# медленный статус, 503 служебным запросам, залипшее окно, мёртвый прокси.
param([int]$Port = 8899)
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms | Out-Null
Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class Smoke {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr v);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  public struct RECT { public int L,T,R,B; }
  public static IntPtr FindMain(uint want){
    IntPtr found=IntPtr.Zero;
    EnumWindows(delegate(IntPtr h, IntPtr l){ uint pid; GetWindowThreadProcessId(h,out pid);
      if(pid==want){ var sb=new StringBuilder(256); GetWindowTextW(h,sb,256); string t=sb.ToString();
        if(t.Length>=10 && !t.StartsWith(".NET") && !t.StartsWith("GDI+")){ found=h; return false; } }
      return true; }, IntPtr.Zero);
    return found;
  }
  public static List<string> Texts(IntPtr p){
    var res=new List<string>();
    EnumChildWindows(p, delegate(IntPtr h, IntPtr l){
      RECT r; GetWindowRect(h,out r);
      if(r.R-r.L>=120 && r.B-r.T>=20){
        var sb=new StringBuilder(256); GetWindowTextW(h,sb,256);
        if(sb.Length>0) res.Add(sb.ToString());
      }
      return true; }, IntPtr.Zero);
    return res;
  }
}
"@
[Smoke]::SetProcessDpiAwarenessContext([IntPtr](-4)) | Out-Null

$fails = 0
$warns = 0
function Check([string]$name, [bool]$ok, [string]$detail = "") {
  if ($ok) { Write-Host "PASS  $name $detail" -ForegroundColor Green }
  else { Write-Host "FAIL  $name $detail" -ForegroundColor Red; $script:fails++ }
}
function Warn([string]$name, [string]$detail = "") {
  Write-Host "WARN  $name $detail" -ForegroundColor Yellow
  $script:warns++
}
function Get-Body([string]$path, [int]$ms = 3000) {
  $c = New-Object System.Net.WebClient
  $c.Proxy = $null
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try { $body = $c.DownloadString("http://127.0.0.1:$Port/$path") }
  catch { $sw.Stop(); return @{ ok = $false; ms = [int]$sw.Elapsed.TotalMilliseconds; body = $_.Exception.Message } }
  $sw.Stop()
  return @{ ok = $true; ms = [int]$sw.Elapsed.TotalMilliseconds; body = $body }
}

# 1. Мост отвечает.
$ping = Get-Body "bunny-bridge-ping"
Check "ping отвечает" ($ping.ok -and $ping.body.StartsWith("OK ")) "$($ping.ms) ms"

# 2. Статус: после старта мост собирает первый ответ (до ~20 с), затем отвечает мгновенно.
$warm = [Diagnostics.Stopwatch]::StartNew()
$status = $null
while ($warm.Elapsed.TotalSeconds -lt 45) {
  $r = Get-Body "bunny-bridge-status"
  if ($r.ok) {
    try { $obj = $r.body | ConvertFrom-Json } catch { $obj = $null }
    if ($obj -and -not $obj.pending) { $status = $obj; break }
  }
  Start-Sleep -Milliseconds 700
}
$warm.Stop()
Check "статус готов после старта" ($null -ne $status) "холодный старт $([int]$warm.Elapsed.TotalSeconds) с"
if ($warm.Elapsed.TotalSeconds -gt 25) { Warn "холодный старт дольше 25 с" "" }

$times = @()
for ($i = 0; $i -lt 10; $i++) {
  $r = Get-Body "bunny-bridge-status"
  $times += $r.ms
  Start-Sleep -Milliseconds 250
}
$maxStatus = ($times | Measure-Object -Maximum).Maximum
Check "статус быстрый" ($maxStatus -lt 1500) "max=$maxStatus ms"
Check "статус отдаёт сервер" ($null -ne $status -and $status.server) "server=$($status.server)"

# 3. Список мест: так же быстро и с текущим местом.
$places = Get-Body "bunny-bridge-places"
$placeCount = 0; $currentPlace = ""
if ($places.ok) {
  try { $p = $places.body | ConvertFrom-Json; $placeCount = @($p.places).Count; $currentPlace = $p.current_place } catch {}
}
Check "места быстрые" ($places.ok -and $places.ms -lt 1500) "$($places.ms) ms"
Check "места не пустые" ($placeCount -gt 0) "places=$placeCount current=$currentPlace"

# 4. Поток соединений не должен отнимать у окна служебные запросы (бывшая ошибка 503).
$flood = @()
for ($i = 0; $i -lt 120; $i++) {
  try { $t = New-Object System.Net.Sockets.TcpClient; $t.Connect("127.0.0.1", $Port); $flood += $t } catch {}
}
$underLoad = Get-Body "bunny-bridge-ping"
$statusUnderLoad = Get-Body "bunny-bridge-status"
foreach ($t in $flood) { try { $t.Close() } catch {} }
Check "ping под нагрузкой" ($underLoad.ok -and $underLoad.body.StartsWith("OK ")) "$($underLoad.ms) ms, $($flood.Count) соединений"
Check "статус под нагрузкой" ($statusUnderLoad.ok -and $statusUnderLoad.body -notmatch "too many connections") "$($statusUnderLoad.ms) ms"

# 5. Реальный трафик через мост (статус берём свежий, сразу перед проверкой).
$c = New-Object System.Net.WebClient
$c.Proxy = New-Object System.Net.WebProxy("http://127.0.0.1:$Port")
$live = $null
try { $live = (Get-Body "bunny-bridge-status").body | ConvertFrom-Json } catch {}
$ip = ""
try { $ip = $c.DownloadString("https://api.ipify.org").Trim() } catch {}
if ($ip -match '^\d+\.\d+\.\d+\.\d+$') {
  Check "сайт через мост открывается" $true "exit=$ip"
} elseif ($live -and ($live.traffic_ok -eq $false -or [string]$live.last_error -match "503|unavailable|timed out|api|URLError")) {
  # Мост сам говорит, что узел не возит (например, API Bunny отдаёт 503).
  # Это не поломка программы, а недоступность провайдера — предупреждаем.
  Warn "сайт через мост" "узел нерабочий: $($live.last_error)"
} else {
  Check "сайт через мост открывается" $false "exit='$ip'"
}

# 6. Окно программы живо и показывает осмысленный статус.
$proc = Get-Process NuVpnPogodi -ErrorAction SilentlyContinue | Select-Object -First 1
Check "окно запущено" ($null -ne $proc) ""
if ($proc) {
  $h = [Smoke]::FindMain([uint32]$proc.Id)
  Check "окно найдено" ($h -ne [IntPtr]::Zero) ""
  if ($h -ne [IntPtr]::Zero) {
    $texts = [Smoke]::Texts($h)
    $joined = $texts -join "`n"
    Check "статус в окне понятный" ($joined -match "Подключено|Подключаюсь|Переключаюсь|Нет интернета|Проблема|Перезапуск") ""
    $serverTitle = if ($live) { [string]$live.server_title } else { "" }
    $serverKey = if ($live) { [string]$live.server } else { "" }
    $serverShown = ($serverKey -ne "" -and $joined.Contains($serverKey)) -or ($serverTitle -ne "" -and $joined.Contains($serverTitle)) -or ($joined -match "\d+\.\d+\.\d+\.\d+:\d+")
    Check "сервер виден в окне" $serverShown "title='$serverTitle'"
  }
}

# 7. В журнале нет сегодняшних поломок.
$logPath = Join-Path $PSScriptRoot "..\dist\logs\gui.log"
if (Test-Path $logPath) {
  $bytes = [IO.File]::ReadAllBytes($logPath)
  $all = [Text.Encoding]::UTF8.GetString($bytes)
  # Смотрим только текущий запуск: старое «до починки» не считаем.
  $start = $all.LastIndexOf("Запуск NuVpnPogodi")
  if ($start -gt 0) { $all = $all.Substring($start) }
  Check "в журнале нет KeyNotFound" ($all -notmatch "KeyNotFoundException") ""
  Check "в журнале нет 'слишком много соединений'" ($all -notmatch "too many connections") ""
  Check "в журнале нет 'Нужен ручной перезапуск'" ($all -notmatch "Нужен ручной перезапуск") ""
}

if ($fails -gt 0) { Write-Host "ИТОГ: провалов $fails, предупреждений $warns" -ForegroundColor Red; exit 1 }
if ($warns -gt 0) { Write-Host "ИТОГ: всё зелёное, предупреждений $warns (см. WARN)" -ForegroundColor Yellow; exit 0 }
Write-Host "ИТОГ: всё зелёное" -ForegroundColor Green
exit 0
