"""BunnySwitch bridge 3.0 — локальный HTTP-прокси 127.0.0.1:8899.

Приложения (через ProxyBridge) ходят в этот мост, а мост — в бесплатный
HTTP-прокси Bunny. Сессия берётся из API (без браузера), при недоступности API —
из кэша любого Chromium-профиля с расширением Bunny.

Управление по HTTP (тот же порт):
    GET /bunny-bridge-ping                  -> "OK BunnySwitch bridge v3"
    GET /bunny-bridge-status                -> JSON со статусом
    GET /bunny-bridge-servers               -> JSON со списком серверов и мест
    GET /bunny-bridge-places                -> JSON со списком мест
    GET /bunny-bridge-diag                  -> проверка Telegram через текущий прокси
    GET /bunny-bridge-switch?server=KEY     -> переключить сервер
    GET /bunny-bridge-autoswitch?on=1|0     -> включить/выключить автопереключение
    GET /bunny-bridge-check                 -> принудительная проверка текущего сервера
    GET /bunny-bridge-stop                  -> остановить мост
"""

import argparse
import base64
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bunny_api  # noqa: E402
import providers  # noqa: E402

VERSION = "BunnySwitch bridge v3"
BASE = os.path.dirname(HERE)
CONFIG_DIR = os.path.join(BASE, "config")
LOGS_DIR = os.path.join(BASE, "logs")
SETTINGS = os.path.join(CONFIG_DIR, "settings.json")
INSTALL_ID = os.path.join(CONFIG_DIR, "install_id.txt")
LOG_FILE = os.path.join(LOGS_DIR, "bridge.log")

PORT = int(os.environ.get("BUNNY_BRIDGE_PORT", "8899"))
LISTEN = ("127.0.0.1", PORT)
RETRIES = 2
RETRY_PAUSE = 0.6
CONNECT_TIMEOUT = 20
CHECK_INTERVAL = 25          # секунд между проверками
CHECK_TIMEOUT = 8
CHECK_HOST = "www.gstatic.com"
CHECK_PORT = 443
FAILS_TO_SWITCH = 2
NODE_PAUSE_SEC = 600         # узел, упавший 2 раза подряд, отдыхает 10 минут
LOG_THROTTLE_SEC = 30        # не чаще одной строки на ключ за этот интервал
PING_INTERVAL = 300          # фоновый замер задержек всех узлов — раз в 5 минут
PING_START_DELAY = 20        # первый замер — через 20 секунд после старта моста
PING_LIMIT = 40              # сколько узлов проверять за один проход
PING_PARALLEL = 8            # сколько проверок идёт одновременно
AUTOCONNECT_PROBES = 8       # сколько узлов прозвонить на холодном старте
DIAG_TIMEOUT = 8             # таймаут проверки api.ipify/t.me/telegram
DIAG_TARGETS = ("https://api.ipify.org", "https://t.me", "https://web.telegram.org")

PLACE_SHORT = {
    "bunny": "BN", "censor": "CT", "dp": "DP",
    "rusvpn": "RV", "anonvpn": "AV", "browsec": "BR",
}
ANON_PLACES = {
    "SE": "Швеция", "FI": "Финляндия", "US": "США",
    "GB": "Британия", "PL": "Польша", "DE": "Германия",
    "NL": "Нидерланды",
}
KNOWN_PLACES = ("Германия", "Россия", "Нидерланды", "Австрия", "Латвия",
                "Швеция", "Финляндия", "США", "Британия", "Польша",
                "Великобритания")
PROVIDER_PRIORITY = {
    "bunny": 0, "censor": 1, "dp": 2, "rusvpn": 3,
    "anonvpn": 4, "browsec": 5, "unified": 6,
}
BROWSEC_PLACES = {
    code: title.replace("Browsec ", "")
    for code, title in getattr(providers, "BROWSEC_COUNTRY_TITLES", {}).items()
}

MAX_CONNS = 256              # одновременных клиентских соединений через мост
TUNNEL_IDLE_SEC = 900        # 15 мин полной тишины в туннеле — считаем мёртвым
TUNNEL_MAX_SEC = 3600        # потолок жизни туннеля — 60 мин

_lock = threading.Lock()
_conn_slots = threading.BoundedSemaphore(MAX_CONNS)
_state = {
    "provider": "bunny",
    "server": "frankfurt",
    "failover": list(providers.DEFAULT_FAILOVER),
    "autoswitch": True,
    "latency_ms": None,
    "last_check": 0,
    "fails": 0,
    "last_error": "",
    "started_at": int(time.time()),
    "stopping": False,
    "last_activity": 0,
    "active_conns": 0,
}

_providers = {}          # name -> provider
_settings = {}           # последний нормализованный settings.json
_INSTALL_ID = ""
_LOG_THROTTLE = {}       # ключ -> (время последней записи, сколько повторов скрыто)
_NODE_FAILS = {}         # (провайдер, узел) -> [подряд, пауза_до]
_LATENCY = {}            # (провайдер, узел) -> {"ms": int|None, "at": float, "ok": bool}
_PING_CURSOR = {}        # провайдер -> с какого узла начинать следующий проход


# ---------------------------------------------------------------- utils

def log(message):
    try:
        os.makedirs(LOGS_DIR, exist_ok=True)
        if os.path.isfile(LOG_FILE) and os.path.getsize(LOG_FILE) > 2 * 1024 * 1024:
            try:
                os.replace(LOG_FILE, LOG_FILE + ".1")
            except OSError:
                pass
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + str(message) + "\n")
    except OSError:
        pass


def log_throttled(key, message):
    """Пишет не чаще раза в LOG_THROTTLE_SEC на ключ и считает подавленные повторы.

    Нужно для повторяющихся отказов (например, «провайдер не умеет порт 80»):
    в лог попадает первая строка и затем — та же строка с числом скрытых копий,
    а не тысячи одинаковых строк подряд.
    """
    now = time.time()
    with _lock:
        if len(_LOG_THROTTLE) > 200:
            for stale in [k for k, (ts, _n) in _LOG_THROTTLE.items()
                          if now - ts > 3600]:
                _LOG_THROTTLE.pop(stale, None)
        last, skipped = _LOG_THROTTLE.get(key, (0.0, 0))
        if last and now - last < LOG_THROTTLE_SEC:
            _LOG_THROTTLE[key] = (last, skipped + 1)
            return False
        _LOG_THROTTLE[key] = (now, 0)
    if skipped:
        message = f"{message} (повторов подавлено: {skipped})"
    log(message)
    return True


def load_settings():
    global _providers, _settings
    try:
        with open(SETTINGS, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    registry, data = providers.build_registry(data, _INSTALL_ID, log)
    _providers = registry
    _settings = data

    order = providers.enabled_order(registry, data)
    active = data.get("provider")
    if active not in registry or not registry[active].enabled:
        active = order[0] if order else ""
    data["provider"] = active

    keys = [key for key, _title in registry[active].servers()] if active else []
    server = data.get("current_server")
    if server not in keys:
        server = keys[0] if keys else ""
    with _lock:
        _state["provider"] = active
        _state["server"] = server
        _state["failover"] = list(data.get("failover") or providers.DEFAULT_FAILOVER)
        _state["autoswitch"] = bool(data.get("autoswitch", True))
    return data


def _read_settings_for_save(attempts=6):
    """Читает settings.json для слияния.

    GUI может в этот момент переписывать файл (tmp + replace), тогда open()
    кратковременно падает с OSError — повторяем. Битый JSON не лечится
    повтором, поэтому ValueError сразу возвращается наружу.
    """
    last_error = None
    for attempt in range(attempts):
        try:
            with open(SETTINGS, "r", encoding="utf-8") as f:
                return json.load(f)
        except ValueError as e:
            last_error = e
            break
        except OSError as e:
            last_error = e
            time.sleep(0.05 * (attempt + 1))
    return last_error


def save_settings():
    """Сохраняет provider/current_server/autoswitch поверх свежего settings.json.

    Мост владеет только этими тремя полями; apps/env_apps/autostart пишет GUI,
    поэтому файл перечитывается прямо перед записью и чужие поля сохраняются.
    """
    data = _read_settings_for_save()
    if isinstance(data, Exception):
        log(f"save settings skipped: unreadable ({data})")
        return
    if not isinstance(data, dict):
        log("save settings skipped: unreadable (not a dict)")
        return
    with _lock:
        data["provider"] = _state["provider"]
        data["current_server"] = _state["server"]
        data["autoswitch"] = _state["autoswitch"]
    tmp = SETTINGS + ".tmp"
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, SETTINGS)
    except OSError as e:
        log(f"save settings failed: {e}")
        try:
            os.remove(tmp)
        except OSError:
            pass


def current_provider():
    with _lock:
        return _state["provider"]


def current_server():
    with _lock:
        return _state["server"]


def settings_snapshot():
    """Мини-settings для providers.enabled_order()."""
    with _lock:
        return {"provider": _state["provider"],
                "failover": list(_state["failover"])}


def get_provider(provider_key=None):
    key = provider_key or current_provider()
    provider = _providers.get(key)
    if provider is None:
        raise providers.ProviderError(f"provider {key} not available")
    return provider


def get_session(provider_key, server_key, force=False):
    """Сессия у конкретного провайдера (обёртка над .get)."""
    return get_provider(provider_key).get(server_key, force=force)


def mark_activity(delta):
    """Учёт реального трафика приложений (health-check сюда не входит)."""
    with _lock:
        _state["last_activity"] = time.time()
        _state["active_conns"] = max(0, _state["active_conns"] + delta)


def server_keys(provider_key=None):
    try:
        return [key for key, _title in get_provider(provider_key).servers()]
    except Exception:
        return []


def next_server(key):
    keys = server_keys()
    try:
        index = keys.index(key)
    except ValueError:
        return keys[0] if keys else ""
    return keys[(index + 1) % len(keys)]


def note_node_result(provider_key, server_key, ok):
    """Счётчик подряд идущих отказов узла; 2 подряд — пауза 10 минут."""
    key = (provider_key, server_key)
    with _lock:
        if ok:
            _NODE_FAILS.pop(key, None)
            return
        fails, pause_until = _NODE_FAILS.get(key, (0, 0.0))
        fails += 1
        if fails >= FAILS_TO_SWITCH:
            pause_until = time.time() + NODE_PAUSE_SEC
        _NODE_FAILS[key] = (fails, pause_until)


def node_paused(provider_key, server_key):
    key = (provider_key, server_key)
    now = time.time()
    with _lock:
        fails, pause_until = _NODE_FAILS.get(key, (0, 0.0))
        if pause_until and now >= pause_until:
            _NODE_FAILS.pop(key, None)
            return False
        return bool(pause_until and now < pause_until)


def record_latency(provider_key, server_key, ok, ms=None):
    """Реестр задержек: последний замер узла (для сортировки «Авто» и списка)."""
    with _lock:
        _LATENCY[(provider_key, server_key)] = {
            "ms": int(ms) if (ok and ms is not None) else None,
            "at": time.time(),
            "ok": bool(ok),
        }


def latency_ms(provider_key, server_key):
    """Известный пинг живого узла или None (не мерили / проверка провалена)."""
    with _lock:
        item = _LATENCY.get((provider_key, server_key))
        if item and item.get("ok") and item.get("ms") is not None:
            return int(item["ms"])
    return None


def _candidate_chain():
    """Все (provider, server) пары в порядке перебора: сначала быстрые живые."""
    order = providers.enabled_order(_providers, settings_snapshot())
    pairs = []
    for name in order:
        for server in server_keys(name):
            pairs.append((name, server))

    def rank(pair):
        provider_key, server_key = pair
        if node_paused(provider_key, server_key):
            return (2, 0)
        ping = latency_ms(provider_key, server_key)
        if ping is not None:
            return (0, ping)
        return (1, 0)

    # Стабильная сортировка: живые без пинга и узлы в паузе сохраняют
    # прежний порядок провайдеров.
    return sorted(pairs, key=rank)


def next_candidate(exclude=None):
    """Следующий кандидат (provider, server) по цепочке, минуя exclude."""
    tried = set(exclude or [])
    for pair in _candidate_chain():
        if pair not in tried:
            return pair
    raise providers.ProviderError("no provider candidates")


# ---------------------------------------------------------------- upstream

def connect_upstream(session, target_host, target_port, timeout=20, tunnel=None):
    """TCP к прокси (HTTP или HTTPS) + CONNECT; авторизация — если она есть.

    tunnel — уже готовый сокет до апстрима (провайдер, до которого напрямую
    не достучаться). Тогда TCP не открываем, а сразу идём по нему.
    """
    host = str(session["host"])
    upstream = tunnel if tunnel is not None else socket.create_connection(
        (host, int(session["port"])), timeout=timeout)
    if str(session.get("scheme") or "http").lower() == "https":
        # Browsec и подобные отдают TLS-прокси: SSL до самого прокси, не до цели.
        # Таймаут наследуется от сокета (create_connection), отдельного параметра нет.
        try:
            upstream = ssl.create_default_context().wrap_socket(
                upstream, server_hostname=host)
        except Exception:
            try:
                upstream.close()
            except Exception:
                pass
            raise
    user = session.get("username") or ""
    password = session.get("password") or ""
    head = [f"CONNECT {target_host}:{target_port} HTTP/1.1",
            f"Host: {target_host}:{target_port}"]
    if user or password:
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        head.append(f"Proxy-Authorization: Basic {token}")
    request = ("\r\n".join(head) + "\r\n\r\n").encode()
    upstream.sendall(request)
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = upstream.recv(4096)
        if not chunk:
            break
        response += chunk
        if len(response) > 65536:
            upstream.close()
            raise RuntimeError("bunny connect: header too large")
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin1", "ignore")
    code = 0
    parts = head.split(" ")
    if len(parts) >= 2:
        try:
            code = int(parts[1])
        except ValueError:
            code = 0
    if code != 200:
        upstream.close()
        raise RuntimeError(f"bunny connect: {code}")
    return upstream


VIA_STICKY = 600          # сколько секунд помним, что напрямую до провайдера не достучаться
_via_sticky = {}          # provider_key -> время, до которого дозвон сразу идёт через носителя


_TRANSIENT = (socket.timeout, TimeoutError, ConnectionError, OSError, ssl.SSLError)


def _via_carrier(provider_key):
    """Ключ «носителя» из паспорта; пустая строка — носителя нет или он непригоден."""
    try:
        via = str(getattr(get_provider(provider_key), "via", "") or "").strip().lower()
    except Exception:
        return ""
    if not via or via == provider_key:
        return ""
    try:
        carrier_provider = get_provider(via)
    except Exception:
        log(f"via {via}: провайдер не найден, дозвон напрямую")
        return ""
    if getattr(carrier_provider, "enabled", True) is False:
        log(f"via {via}: провайдер выключен, дозвон напрямую")
        return ""
    return via


def dial_upstream(provider_key, session, target_host, target_port, timeout):
    """Дозвон до прокси провайдера; если напрямую не выходит — через «носителя» (via).

    Нужно там, где узлы провайдера режутся по IP на выходе (Browsec из РФ:
    TCP SYN уходит в никуда). Носитель обязан быть HTTP-прокси: если он сам
    TLS, повторная обёртка сокета ломает уже установленный TLS.
    """
    via = _via_carrier(provider_key)

    # Провал прямого дозвона запоминаем: иначе каждая новая страница
    # платит полный таймаут заведомо мёртвой попытки.
    sticky = bool(via) and _via_sticky.get(provider_key, 0.0) > time.monotonic()
    direct_error = None
    if not sticky:
        # Прямая попытка с коротким лимитом: если узлы режут по IP, ждать
        # полный таймаут незачем — только первая страница платит эти секунды.
        direct_timeout = min(timeout, 3.0) if via else timeout
        try:
            return connect_upstream(session, target_host, target_port, timeout=direct_timeout)
        except Exception as direct:
            direct_error = direct
            if not via:
                raise
            if isinstance(direct, _TRANSIENT):
                _via_sticky[provider_key] = time.monotonic() + VIA_STICKY
                log(f"direct {provider_key} unreachable: "
                    f"{type(direct).__name__}: {direct}; via {via}")
            else:
                # Узел ответил (403/407/502 и подобное) — дорога не при чём,
                # «мёртвым» провайдера не помечаем, но через носителя попробуем.
                log(f"direct {provider_key} ответил {type(direct).__name__}: "
                    f"{direct}; via {via} без липкой памяти")
    else:
        direct_error = RuntimeError("direct skipped (sticky via)")

    transport = None
    carrier_up = False
    carrier_key = None
    try:
        carrier_keys = server_keys(via)
        carrier_key = carrier_keys[0] if carrier_keys else None
        carrier = get_session(via, carrier_key)
        if str(carrier.get("scheme") or "http").lower() == "https":
            raise RuntimeError("носитель должен быть HTTP-прокси")
        transport = connect_upstream(carrier, str(session["host"]), int(session["port"]),
                                     timeout=upstream_timeout(via))
        carrier_up = True
        return connect_upstream(session, target_host, target_port,
                                timeout=timeout, tunnel=transport)
    except Exception as e:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        if carrier_up:
            # Носитель был живой, а узел не отдался: сессию носителя в утиль,
            # липкую память снимаем — в следующий раз снова пробуем напрямую.
            try:
                get_provider(via).invalidate(carrier_key)
            except Exception:
                pass
            _via_sticky.pop(provider_key, None)
        raise RuntimeError(f"via {via}: {type(e).__name__}: {e}") from direct_error


def upstream_timeout(provider_key):
    """Таймаут дозвона до апстрима: у медленных провайдеров свой, меньше общего."""
    try:
        value = get_provider(provider_key).connect_timeout
        if value:
            return float(value)
    except Exception:
        pass
    return CONNECT_TIMEOUT


def port_error(provider_key, target_port, server_key=None):
    """Отказ по порту как текст (None — порт разрешён). Лог с подавлением повторов.

    Отказ по порту — это решение паспорта, а не сбой узла: сессию не
    инвалидирует и фейлом не считается. У unified-провайдера политика
    зависит от узла (censor/browsec — только 443).
    """
    try:
        prov = get_provider(provider_key)
    except Exception:
        return None
    allowed = None
    if server_key is not None and hasattr(prov, "node_allow_ports"):
        try:
            allowed = prov.node_allow_ports(server_key)
        except Exception:
            allowed = None
    if allowed is None:
        if providers.port_allowed(prov, target_port):
            return None
        allowed = prov.allow_ports
    else:
        try:
            if int(target_port) in [int(item) for item in allowed]:
                return None
        except (TypeError, ValueError):
            pass
    log_throttled(
        ("port", provider_key, server_key, target_port),
        f"port blocked: provider={provider_key} server={server_key} "
        f"port={target_port} allow_ports={allowed}")
    return (f"{provider_key}:{server_key}: порт {target_port} не разрешён "
            f"(allow_ports={allowed})")


def check_port(provider_key, target_port, server_key=None):
    """Строгая проверка порта для мест, где нужен именно отказ (бросает)."""
    message = port_error(provider_key, target_port, server_key)
    if message:
        raise RuntimeError(message)


def _next_usable_candidate(tried, target_port):
    """Следующий кандидат (provider, server), чей паспорт разрешает порт.

    Возвращает (пара | None, [тексты отказов по порту]). Пары, которым порт
    запрещён, в список tried не попадают как «попробованные», но пропускаются,
    чтобы не долбить их впустую.
    """
    notes = []
    while True:
        try:
            cand = next_candidate(tried)
        except Exception:
            return None, notes
        tried.append(cand)
        if node_paused(cand[0], cand[1]):
            continue
        note = port_error(cand[0], target_port, cand[1])
        if note is None:
            return cand, notes
        notes.append(note)


def open_tunnel(target_host, target_port):
    """Текущий провайдер/сервер; при провале и автопереключении — кандидаты.

    Порт-политика больше не роняет соединение сразу: если текущий провайдер
    не умеет этот порт, при включённом автопереключении ищем того, кто умеет,
    а понятная ошибка выдаётся только когда порт не разрешён ни у кого.
    """
    provider = current_provider()
    server = current_server()
    started = time.time()
    port_note = port_error(provider, target_port, server)
    current_usable = port_note is None
    last = port_note or "unknown"

    if current_usable:
        for attempt in range(RETRIES):
            try:
                session = get_session(provider, server, force=(attempt > 0))
                upstream = dial_upstream(provider, session, target_host, target_port,
                                         timeout=upstream_timeout(provider))
                note_node_result(provider, server, True)
                record_latency(provider, server, True,
                               int((time.time() - started) * 1000))
                return upstream, server
            except Exception as e:
                last = str(e)
                with _lock:
                    _state["last_error"] = last
                log(f"upstream {provider}:{server} failed: {type(e).__name__}: {e}")
                if attempt == 0:
                    try:
                        get_provider(provider).invalidate()
                    except Exception:
                        pass
                time.sleep(RETRY_PAUSE)
        note_node_result(provider, server, False)

    with _lock:
        auto = _state["autoswitch"]
    if auto:
        tried = [(provider, server)]
        port_notes = []
        attempted = False
        for _step in range(5):
            cand, notes = _next_usable_candidate(tried, target_port)
            port_notes.extend(notes)
            if cand is None:
                break
            attempted = True
            try:
                t0 = time.time()
                session = get_session(cand[0], cand[1], force=True)
                upstream = dial_upstream(cand[0], session, target_host, target_port,
                                         timeout=upstream_timeout(cand[0]))
                note_node_result(cand[0], cand[1], True)
                record_latency(cand[0], cand[1], True,
                               int((time.time() - t0) * 1000))
                switch_target(cand[0], cand[1], reason="auto after failure")
                return upstream, cand[1]
            except Exception as e:
                last = f"{last}; fallback {cand[0]}:{cand[1]}: {e}"
                log(f"fallback {cand[0]}:{cand[1]} failed: {e}")
                note_node_result(cand[0], cand[1], False)
                try:
                    get_provider(cand[0]).invalidate()
                except Exception:
                    pass
        if not attempted and port_notes:
            message = ("нет провайдера, разрешающего порт %s: %s"
                       % (target_port, "; ".join(dict.fromkeys(port_notes))))
            last = message if last == port_note else f"{last}; {message}"
    raise RuntimeError(last)


def probe_server(server, timeout=CHECK_TIMEOUT, force=False, provider_key=None):
    """Проверка сервера: CONNECT к gstatic. Возвращает (ok, latency_ms, error)."""
    provider = provider_key or current_provider()
    started = time.time()
    try:
        session = get_session(provider, server, force=force)
        upstream = dial_upstream(provider, session,
                                 CHECK_HOST, CHECK_PORT, timeout=timeout)
        upstream.close()
        latency = int((time.time() - started) * 1000)
        record_latency(provider, server, True, latency)
        return True, latency, ""
    except Exception as e:
        record_latency(provider, server, False)
        return False, None, f"{type(e).__name__}: {e}"


def check_current():
    provider = current_provider()
    server = current_server()
    ok, latency, error = probe_server(server, force=False, provider_key=provider)
    if not ok:
        # возможно, сессия протухла — пробуем с новой
        ok, latency, error = probe_server(server, force=True, provider_key=provider)
    with _lock:
        _state["last_check"] = int(time.time())
        if ok:
            _state["latency_ms"] = latency
            _state["fails"] = 0
            _state["last_error"] = ""
        else:
            _state["fails"] += 1
            _state["last_error"] = error
            _state["latency_ms"] = None
        fails = _state["fails"]
        auto = _state["autoswitch"]
    if not ok:
        log(f"health {provider}:{server}: FAIL {error} (fails={fails})")
        note_node_result(provider, server, False)
        if auto and fails >= FAILS_TO_SWITCH:
            tried = [(provider, server)]
            for _step in range(5):
                cand, _notes = _next_usable_candidate(tried, CHECK_PORT)
                if cand is None:
                    break
                ok2, _latency2, error2 = probe_server(
                    cand[1], provider_key=cand[0], force=True)
                note_node_result(cand[0], cand[1], ok2)
                log(f"health switch {provider}:{server} -> {cand[0]}:{cand[1]}: "
                    f"{ok2} {error2}")
                if ok2:
                    switch_target(cand[0], cand[1], reason="health")
                    break
    else:
        note_node_result(provider, server, True)
    return ok


def switch_server(server, reason=""):
    """Переключение сервера внутри активного провайдера или по failover."""
    provider = current_provider()
    if server in server_keys(provider):
        return switch_target(provider, server, reason)
    for name in providers.enabled_order(_providers, settings_snapshot()):
        if name == provider:
            continue
        if server in server_keys(name):
            return switch_target(name, server, reason)
    return False


def switch_target(provider_key, server_key, reason=""):
    """Переключение провайдера и сервера."""
    provider = _providers.get(provider_key)
    if provider is None or not provider.enabled:
        return False
    try:
        servers = [key for key, _title in provider.servers()]
    except Exception:
        servers = []
    if server_key not in servers:
        return False
    with _lock:
        same = _state["provider"] == provider_key and _state["server"] == server_key
        _state["provider"] = provider_key
        _state["server"] = server_key
        _state["fails"] = 0
        _state["latency_ms"] = None
        _state["last_check"] = 0
        _state["last_error"] = ""
    try:
        provider.invalidate()
    except Exception:
        pass
    if same:
        return True
    note_node_result(provider_key, server_key, True)
    save_settings()
    log(f"switch to {provider_key}:{server_key} ({reason or 'manual'})")
    return True


def health_loop():
    while True:
        with _lock:
            if _state["stopping"]:
                return
        try:
            check_current()
        except Exception as e:
            log(f"health loop error: {type(e).__name__}: {e}")
        time.sleep(CHECK_INTERVAL)


def server_rows():
    """Единый список узлов всех включённых провайдеров, лучшие — первыми."""
    order = providers.enabled_order(_providers, settings_snapshot())
    with _lock:
        cur_provider = _state["provider"]
        cur_server = _state["server"]
        latency = dict(_LATENCY)
    rows = []
    for name in order:
        provider = _providers.get(name)
        if provider is None:
            continue
        try:
            pairs = list(provider.servers())
        except Exception:
            continue
        for key, title in pairs:
            info = latency.get((name, key))
            measured = bool(info and info.get("ok") and info.get("ms") is not None)
            ping = int(info["ms"]) if measured else None
            failed = bool(info and info.get("ok") is False)
            alive = not failed and not node_paused(name, key)
            rows.append({
                "provider": name,
                "key": key,
                "title": title,
                "ping_ms": ping,
                "alive": alive,
                "current": name == cur_provider and key == cur_server,
            })

    def rank(row):
        if not row["alive"]:
            return (2, 0)
        if row["ping_ms"] is not None:
            return (0, row["ping_ms"])
        return (1, 0)

    rows.sort(key=rank)
    return rows


def _place_source(provider, key, title):
    """Источник узла, в том числе внутри ключей общего каталога."""
    text = f"{provider} {key} {title}".lower()
    if "censor" in text or "ct-relay" in text:
        return "censor"
    if "browsec" in text:
        return "browsec"
    if provider == "anonvpn" or "anonvpn" in text:
        return "anonvpn"
    if "rusvpn" in text:
        return "rusvpn"
    if (provider == "dp" or "vpg" in text or key.startswith("dp:")
            or ":dp:" in text or text.endswith(":dp")):
        return "dp"
    if "bunny" in text or "frankfurt" in text or "netherlands" in text or "vienna" in text:
        return "bunny"
    return provider


def _place_of(provider, key, title):
    """Русское название места и короткий знак источника (как в Android 2.9)."""
    source = _place_source(provider, key, title)
    short = PLACE_SHORT.get(source, "UN")
    parts = [part.strip() for part in str(title).split("·")]
    if len(parts) >= 2 and parts[0] in KNOWN_PLACES:
        place = "Британия" if parts[0] == "Великобритания" else parts[0]
        if parts[1] in set(PLACE_SHORT.values()):
            short = parts[1]
        return place, short

    text = f"{title} {key}".lower()
    if source == "anonvpn":
        place = ANON_PLACES.get(str(title).strip()[:2].upper(), "Другое")
    elif source == "censor":
        place = "Россия"
    elif source == "dp":
        place = "Россия"
    elif source == "browsec":
        place = (BROWSEC_PLACES.get(str(key).strip().lower())
                 or str(title).replace("Browsec ", "").split(" · ")[0] or "Другое")
    elif "frankfurt" in text or "франкфурт" in text:
        place = "Германия"
    elif "netherlands" in text or "нидерланды" in text:
        place = "Нидерланды"
    elif "vienna" in text or "wien" in text or "австри" in text:
        place = "Австрия"
    elif "германия" in text or "germany" in text or "de-" in text:
        place = "Германия"
    elif "россия" in text or "russia" in text or "ru-" in text:
        place = "Россия"
    else:
        place = "Другое"
    return place, short


def _node_address(provider, key):
    """Адрес лучшего узла из кэша сессии или каталога (без сети и паролей)."""
    session = None
    try:
        session = provider.peek(key)
    except Exception:
        pass
    if session:
        return session.get("host"), session.get("port")
    try:
        item = provider.entry(key) if hasattr(provider, "entry") else None
    except Exception:
        item = None
    if item:
        return item.get("host"), item.get("port")
    return None, None


def place_rows(rows=None):
    """Список мест: одна строка на place+short без дублей host:port."""
    rows = server_rows() if rows is None else rows
    groups = {}
    for row in rows:
        place, short = _place_of(row["provider"], row["key"], row["title"])
        groups.setdefault((place, short), []).append(row)

    places = []
    for (place, short), group in groups.items():
        nodes = []
        clusters = {}
        for index, row in enumerate(group):
            host, port = _node_address(_providers.get(row["provider"]), row["key"])
            address = (host, port) if host else None
            nodes.append({"row": row, "host": host, "port": port, "address": address})
            if address is not None:
                clusters.setdefault(address, []).append(index)

        representatives = {}
        for address, indexes in clusters.items():
            alive = [index for index in indexes if nodes[index]["row"]["alive"]]
            representatives[address] = min(
                alive or indexes,
                key=lambda index: (PROVIDER_PRIORITY.get(
                    nodes[index]["row"]["provider"], 99), index))

        alive_nodes = [node for node in nodes if node["row"]["alive"]]
        if alive_nodes:
            measured = [node for node in alive_nodes
                        if node["row"]["ping_ms"] is not None]
            best = (min(measured, key=lambda node: node["row"]["ping_ms"])
                    if measured else alive_nodes[0])
        else:
            best = nodes[0]
        rep = nodes[representatives[best["address"]]] if best["address"] else best
        provider_names = sorted(
            {node["row"]["provider"] for node in nodes},
            key=lambda name: (PROVIDER_PRIORITY.get(name, 99), name))

        places.append({
            "provider": rep["row"]["provider"],
            "place": place,
            "short": short,
            "name": f"{place} · {short}",
            "best_key": rep["row"]["key"],
            "best_title": rep["row"]["title"],
            "host": rep["host"],
            "port": rep["port"],
            "ping_ms": best["row"]["ping_ms"],
            "alive": best["row"]["alive"],
            "total": len({representatives.get(node["address"], index)
                          for index, node in enumerate(nodes)}),
            "providers": provider_names,
            "current": any(node["row"]["current"] for node in nodes),
        })

    def rank(place):
        if not place["alive"]:
            return (2, 0)
        if place["ping_ms"] is None:
            return (1, 0)
        return (0, place["ping_ms"])

    places.sort(key=rank)
    return places


def autoconnect_best():
    """Холодный старт: взять лучший живой узел, если сохранённый не измерен."""
    rows = server_rows()
    if not rows:
        return False
    with _lock:
        provider, server = _state["provider"], _state["server"]
    current = next((row for row in rows
                    if row["provider"] == provider and row["key"] == server), None)
    if current and current["alive"] and current["ping_ms"] is not None:
        return False
    candidates = [row for row in rows if row["alive"]]
    if not candidates:
        return False
    if not any(row["ping_ms"] is not None for row in candidates):
        threads = [threading.Thread(target=_quiet_probe,
                                    args=(row["provider"], row["key"]), daemon=True)
                   for row in candidates[:AUTOCONNECT_PROBES]]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        candidates = [row for row in server_rows() if row["alive"]]

    def rank(row):
        ping = row["ping_ms"]
        measured = ping is not None
        if not measured:
            ping = _catalog_ping(row["provider"], row["key"])
            if ping is None:
                ping = 10 ** 9
        return (ping, 0 if measured else 1)

    best = min(candidates, key=rank)
    if best["provider"] == provider and best["key"] == server:
        return False
    return switch_target(best["provider"], best["key"], reason="autoconnect")


def _catalog_ping(provider_key, server_key):
    try:
        item = _providers[provider_key].entry(server_key)
    except Exception:
        return None
    if not item:
        return None
    try:
        return int(item["ping_ms"])
    except (KeyError, TypeError, ValueError):
        return None


def places_payload():
    places = place_rows()
    current = next((row["place"] for row in places if row["current"]), None)
    with _lock:
        auto = _state["autoswitch"]
    return {"places": places, "current_place": current, "autoswitch": auto}


def diag_payload():
    """Проверка выхода в интернет через текущий узел, без паролей в ответе."""
    with _lock:
        provider, server = _state["provider"], _state["server"]
    current = f"{provider}:{server}"
    session = None
    try:
        session = get_session(provider, server)
    except Exception as e:
        return {
            "ok": False, "current": current, "provider": provider, "server": server,
            "exit_ip": None, "error": f"{type(e).__name__}: {e}",
            "checks": {url: {"ok": False, "code": None, "ms": None, "error": "нет сессии"}
                       for url in DIAG_TARGETS},
        }

    scheme = str(session.get("scheme") or "http").lower()
    host, port = session.get("host"), session.get("port")
    password = str(session.get("password") or "")
    user = urllib.parse.quote(str(session.get("username") or ""), safe="")
    auth = f"{user}:{urllib.parse.quote(password, safe='')}@" if (user or password) else ""
    proxy_url = f"{scheme}://{auth}{host}:{port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))

    def clean(text):
        return str(text).replace(password, "***") if password else str(text)

    checks = {}
    exit_ip = None
    for url in DIAG_TARGETS:
        started = time.time()
        try:
            with opener.open(urllib.request.Request(url), timeout=DIAG_TIMEOUT) as response:
                code = response.getcode()
                body = response.read(2048).decode("utf-8", "replace").strip()
                checks[url] = {"ok": 200 <= code < 400, "code": code,
                               "ms": int((time.time() - started) * 1000), "error": ""}
                if url == DIAG_TARGETS[0]:
                    exit_ip = body[:64]
        except urllib.error.HTTPError as e:
            try:
                e.close()
            except Exception:
                pass
            checks[url] = {"ok": 400 <= e.code < 500, "code": e.code,
                           "ms": int((time.time() - started) * 1000),
                           "error": clean(e.reason)}
        except Exception as e:
            checks[url] = {"ok": False, "code": None,
                           "ms": int((time.time() - started) * 1000),
                           "error": clean(f"{type(e).__name__}: {e}")}

    return {
        "ok": all(item["ok"] for item in checks.values()),
        "current": current, "provider": provider, "server": server,
        "exit_ip": exit_ip if checks and checks[DIAG_TARGETS[0]]["ok"] else None,
        "checks": checks,
    }


def _ping_targets():
    """До PING_LIMIT узлов, по кругу между провайдерами, без паузы и текущего.

    Каждый проход начинается со следующего узла провайдера, поэтому за
    несколько проходов пинги копятся по всему списку, а не по первым 40.
    """
    order = providers.enabled_order(_providers, settings_snapshot())
    with _lock:
        current = (_state["provider"], _state["server"])
    per_provider = []
    lengths = {}
    for name in order:
        keys = [key for key in server_keys(name)
                if (name, key) != current and not node_paused(name, key)]
        if keys:
            start = _PING_CURSOR.get(name, 0) % len(keys)
            keys = keys[start:] + keys[:start]
            per_provider.append((name, keys))
            lengths[name] = len(keys)
    targets = []
    counts = {}
    index = 0
    while len(targets) < PING_LIMIT:
        added = False
        for name, keys in per_provider:
            if index < len(keys):
                targets.append((name, keys[index]))
                counts[name] = counts.get(name, 0) + 1
                added = True
                if len(targets) >= PING_LIMIT:
                    break
        if not added:
            break
        index += 1
    for name, count in counts.items():
        _PING_CURSOR[name] = (_PING_CURSOR.get(name, 0) + count) % lengths[name]
    return targets


def _quiet_probe(provider_key, server_key):
    try:
        probe_server(server_key, force=False, provider_key=provider_key)
    except Exception:
        pass


def ping_all_servers():
    targets = _ping_targets()
    for start in range(0, len(targets), PING_PARALLEL):
        chunk = targets[start:start + PING_PARALLEL]
        threads = []
        for provider_key, server_key in chunk:
            thread = threading.Thread(target=_quiet_probe,
                                      args=(provider_key, server_key), daemon=True)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()
    if targets:
        log(f"ping scan: проверено {len(targets)} узлов")


def ping_loop():
    """Фоновый замер пингов: список показывает задержки и без health-check."""
    time.sleep(PING_START_DELAY)
    while True:
        with _lock:
            if _state["stopping"]:
                return
        try:
            ping_all_servers()
        except Exception as e:
            log(f"ping loop error: {type(e).__name__}: {e}")
        deadline = time.monotonic() + PING_INTERVAL
        while time.monotonic() < deadline:
            with _lock:
                if _state["stopping"]:
                    return
            time.sleep(5)


# ---------------------------------------------------------------- http control

def status_payload():
    with _lock:
        provider = _state["provider"]
        server = _state["server"]
        auto = _state["autoswitch"]
        latency = _state["latency_ms"]
        last_check = _state["last_check"]
        fails = _state["fails"]
        error = _state["last_error"]
        started = _state["started_at"]
        last_activity = _state["last_activity"]
        active_conns = _state["active_conns"]
    current = _providers.get(provider)
    title = current.title if current is not None else provider
    session = None
    try:
        p = _providers.get(provider)
        if p and hasattr(p, "peek"):
            session = p.peek(server)
        else:
            session = get_session(provider, server)
    except Exception:
        pass
    expires_in = None
    source = None
    host = None
    port = None
    if session:
        expires_in = max(0, int((session["expires_at"] - time.time() * 1000) / 1000))
        source = session.get("source")
        host = session["host"]
        port = session["port"]
    servers = server_rows()
    best = ({"provider": servers[0]["provider"], "key": servers[0]["key"]}
            if servers else None)
    server_title = server
    providers_list = []
    candidates = []
    node_source = None
    if current is not None and hasattr(current, "entry"):
        try:
            item = current.entry(server)
            if item:
                node_source = item.get("source")
        except Exception:
            node_source = None
    if current is not None and hasattr(current, "candidates"):
        try:
            candidates = current.candidates(limit=3, exclude={server})
        except Exception:
            candidates = []
    for row in servers:
        if row["provider"] == provider and row["key"] == server:
            server_title = row["title"]
            break
    for name, item in _providers.items():
        try:
            item_title = item.title
        except Exception:
            item_title = name
        entry = {
            "key": name,
            "title": item_title,
            "current": name == provider,
            "enabled": bool(getattr(item, "enabled", True)),
        }
        try:
            item_passport = providers.passport(item)
        except Exception:
            item_passport = {}
        for field in ("scheme", "allow_ports", "limits", "source", "auth", "rotate", "via"):
            if field in item_passport:
                entry[field] = item_passport[field]
        providers_list.append(entry)
    return {
        "ok": True,
        "version": VERSION,
        "provider": provider,
        "provider_title": title,
        "server": server,
        "server_title": server_title,
        "host": host,
        "port": port,
        "expires_in": expires_in,
        "source": source or node_source,
        "node_source": node_source,
        "candidates": candidates,
        "latency_ms": latency,
        "last_check": last_check,
        "fails": fails,
        "autoswitch": auto,
        "last_error": error,
        "uptime": int(time.time()) - started,
        "activity_age": int(time.time() - last_activity) if last_activity else -1,
        "active_conns": active_conns,
        "servers": servers,
        "best": best,
        "providers": providers_list,
    }


def respond_json(client, data, code="200 OK"):
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    head = (f"HTTP/1.1 {code}\r\nContent-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    client.sendall(head + body)


def respond_text(client, text, code="200 OK"):
    body = text.encode("utf-8")
    head = (f"HTTP/1.1 {code}\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    client.sendall(head + body)


def handle_control(client, line):
    """Обрабатывает служебные пути. Возвращает True, если запрос обслужен."""
    path = line.split(" ")[1] if len(line.split(" ")) > 1 else ""
    if not path.startswith("/bunny-bridge"):
        return False

    if path.startswith("/bunny-bridge-ping"):
        respond_text(client, f"OK {VERSION}")
        return True

    if path.startswith("/bunny-bridge-status"):
        respond_json(client, status_payload())
        return True

    if path.startswith("/bunny-bridge-servers"):
        servers = server_rows()
        best = ({"provider": servers[0]["provider"], "key": servers[0]["key"]}
                if servers else None)
        respond_json(client, {"servers": servers, "best": best,
                              "places": place_rows(servers)})
        return True

    if path.startswith("/bunny-bridge-places"):
        respond_json(client, places_payload())
        return True

    if path.startswith("/bunny-bridge-diag"):
        respond_json(client, diag_payload())
        return True

    if path.startswith("/bunny-bridge-switch"):
        wanted = ""
        if "?" in path:
            query = path.split("?", 1)[1]
            for pair in query.split("&"):
                if pair.startswith("server="):
                    wanted = pair.split("=", 1)[1]
        # GUI шлёт ключ через Uri.EscapeDataString, а двоеточие в "провайдер:сервер"
        # превращается в %3A. Без раскодирования список серверов не находился
        # и любое переключение на bunny:netherlands_free отвечало 400.
        wanted = urllib.parse.unquote(wanted)
        if ":" in wanted:
            head, _, tail = wanted.partition(":")
            ok = switch_target(head, tail, reason="manual")
        elif wanted in _providers and getattr(_providers[wanted], "enabled", False):
            keys = server_keys(wanted)
            ok = bool(keys) and switch_target(wanted, keys[0], reason="manual")
        else:
            ok = switch_server(wanted, reason="manual")
        respond_json(client, {"ok": ok, "provider": current_provider(),
                              "server": current_server()},
                     "200 OK" if ok else "400 Bad Request")
        return True

    if path.startswith("/bunny-bridge-autoswitch"):
        value = "1"
        if "?" in path:
            for pair in path.split("?", 1)[1].split("&"):
                if pair.startswith("on="):
                    value = pair.split("=", 1)[1]
        with _lock:
            _state["autoswitch"] = value not in ("0", "false", "off")
        save_settings()
        log(f"autoswitch={_state['autoswitch']}")
        respond_json(client, {"ok": True, "autoswitch": _state["autoswitch"]})
        return True

    if path.startswith("/bunny-bridge-check"):
        ok = check_current()
        respond_json(client, {"ok": ok, "status": status_payload()})
        return True

    if path.startswith("/bunny-bridge-stop"):
        respond_json(client, {"ok": True, "stopping": True})
        with _lock:
            _state["stopping"] = True
        threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start()
        return True

    return False


# ---------------------------------------------------------------- proxy

def pump(source, destination, deadline=None):
    """Перекачивает одно направление туннеля до EOF, сбоя или конца жизни.

    Простой закрывает туннель: на обоих сокетах выставлен таймаут
    TUNNEL_IDLE_SEC, поэтому recv бросает socket.timeout (это OSError) после
    15 минут полной тишины. Длинные LLM-стримы при этом не рвутся — токены
    приходят заметно чаще, а таймаут отсчитывает тишину, а не общее время.
    deadline — жёсткий потолок TUNNEL_MAX_SEC, проверяется на каждом пакете,
    чтобы даже вечно болтливое соединение не жило дольше часа.
    """
    try:
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                break
            data = source.recv(65536)
            if not data:
                break
            destination.sendall(data)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client):
    if not _conn_slots.acquire(blocking=False):
        # Потолок одновременных соединений: лишние не обслуживаем и сразу
        # закрываем, чтобы потоки не росли бесконечно.
        log_throttled(("conn-limit",),
                      f"too many connections (limit {MAX_CONNS}), 503")
        try:
            client.settimeout(5)
            respond_text(client, f"bridge: too many connections (limit {MAX_CONNS})",
                         "503 Service Unavailable")
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
        return
    try:
        client.settimeout(120)
        first = client.recv(65536)
        if not first:
            return
        line = first.split(b"\r\n", 1)[0].decode("latin1", "ignore")

        if handle_control(client, line):
            return

        # Не держим таймаут на время туннеля: длинные стримы LLM могут идти
        # дольше 120 с без трафика от клиента, и старый таймаут рвал соединение.
        client.settimeout(None)

        if line.startswith("CONNECT"):
            target = line.split(" ")[1]
            host, _, port = target.partition(":")
            try:
                port = int(port or 443)
            except ValueError:
                port = 443
            try:
                upstream, used = open_tunnel(host, port)
                upstream.settimeout(None)
            except Exception as e:
                log_throttled(("connect-fail", port, str(e)[:120]),
                              f"CONNECT {host}:{port} FAIL {e}")
                respond_text(client, f"bridge: {e}", "502 Bad Gateway")
                return
            mark_activity(1)
            try:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                position = first.find(b"\r\n\r\n") + 4
                if len(first) > position:
                    upstream.sendall(first[position:])
                # Таймаут простоя и общий потолок жизни — см. pump().
                client.settimeout(TUNNEL_IDLE_SEC)
                upstream.settimeout(TUNNEL_IDLE_SEC)
                deadline = time.monotonic() + TUNNEL_MAX_SEC
                t1 = threading.Thread(target=pump, args=(client, upstream, deadline),
                                      daemon=True)
                t2 = threading.Thread(target=pump, args=(upstream, client, deadline),
                                      daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
            finally:
                mark_activity(-1)
            return

        # обычный HTTP-запрос (без CONNECT)
        head, _, body = first.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        try:
            method, url, version = line.split(" ", 2)
        except ValueError:
            respond_text(client, "bridge: bad request", "400 Bad Request")
            return
        match = re.match(r"https?://([^/:]+)(?::(\d+))?", url)
        if not match:
            respond_text(client, "bridge: bad request", "400 Bad Request")
            return
        host = match.group(1)
        port = int(match.group(2) or 80)
        try:
            upstream, _used = open_tunnel(host, port)
        except Exception as e:
            log_throttled(("http-fail", port, str(e)[:120]),
                          f"HTTP {host}:{port} FAIL {e}")
            respond_text(client, f"bridge: {e}", "502 Bad Gateway")
            return
        try:
            kept = [l for l in lines[1:] if not l.lower().startswith(
                (b"proxy-authorization", b"proxy-connection"))]
            forwarded = b"\r\n".join([lines[0]] + kept) + b"\r\nConnection: close\r\n\r\n"
            upstream.settimeout(TUNNEL_IDLE_SEC)
            client.settimeout(TUNNEL_IDLE_SEC)
            upstream.sendall(forwarded + body)
            pump(upstream, client, time.monotonic() + TUNNEL_MAX_SEC)
        finally:
            # Обычный HTTP-путь тоже обязан закрыть апстрим: иначе сокет
            # утекает до сборки мусора и держит соединение провайдера.
            try:
                upstream.close()
            except OSError:
                pass
    except Exception as e:
        log(f"client error: {type(e).__name__}: {e}")
    finally:
        try:
            client.close()
        except OSError:
            pass
        _conn_slots.release()


def is_our_bridge(timeout=1.5):
    try:
        s = socket.create_connection(LISTEN, timeout=timeout)
        s.sendall(b"GET http://bridge/bunny-bridge-ping HTTP/1.0\r\n\r\n")
        data = s.recv(512)
        s.close()
        return b"OK " + VERSION.encode() in data
    except OSError:
        return False


def configure(port=None, config_path=None):
    """Переопределяет порт/конфиг (нужно для второго экземпляра моста)."""
    global PORT, LISTEN, SETTINGS, CONFIG_DIR, INSTALL_ID, LOGS_DIR, LOG_FILE
    if port:
        PORT = int(port)
    LISTEN = ("127.0.0.1", PORT)
    if config_path:
        SETTINGS = os.path.abspath(config_path)
        CONFIG_DIR = os.path.dirname(SETTINGS)
        INSTALL_ID = os.path.join(CONFIG_DIR, "install_id.txt")
        LOGS_DIR = os.path.join(os.path.dirname(CONFIG_DIR), "logs")
        LOG_FILE = os.path.join(LOGS_DIR, "bridge.log")


def main(argv=None):
    global _INSTALL_ID
    parser = argparse.ArgumentParser(
        prog="bunny_bridge.py",
        description="Локальный HTTP-прокси моста BunnySwitch.")
    parser.add_argument("--port", type=int, default=PORT,
                        help="порт моста (по умолчанию 8899)")
    parser.add_argument("--config", default=SETTINGS,
                        help="путь к settings.json (по умолчанию config/settings.json)")
    args = parser.parse_args(argv)
    configure(args.port, args.config)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)
    _INSTALL_ID = bunny_api.get_install_id(INSTALL_ID)
    load_settings()

    if is_our_bridge():
        print("bridge already running")
        return 0

    autoconnect_best()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind(LISTEN)
    except OSError as e:
        print(f"cannot bind {LISTEN[0]}:{LISTEN[1]}: {e}")
        log(f"bind failed: {e}")
        return 1
    server.listen(64)
    log(f"LISTEN {LISTEN[0]}:{LISTEN[1]} {VERSION} pid={os.getpid()} "
        f"provider={current_provider()} server={current_server()} "
        f"install_id={'есть' if _INSTALL_ID else 'нет'}")

    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=ping_loop, daemon=True).start()

    while True:
        client, _addr = server.accept()
        threading.Thread(target=handle_client, args=(client,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
