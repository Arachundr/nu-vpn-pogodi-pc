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
import ctypes
import hmac
import json
import os
import queue
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager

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
CONNECT_TIMEOUT = 8            # быстрый отказ: не держим приложение 20 с на мёртвом узле
HEDGE_DELAY = 2.0              # текущий узел молчит дольше — параллельно пробуем запасные
DIAL_TIMEOUT = 8              # сколько ждём туннель до отказа
FALLBACK_TRIES = 3             # сколько запасных узлов перебрать при отказе
CHECK_INTERVAL = 25          # секунд между проверками
CHECK_TIMEOUT = 8
CHECK_HOST = "www.gstatic.com"
CHECK_PORT = 443
FAILS_TO_SWITCH = 2
MANUAL_PIN_SEC = 300         # ручной выбор сервера держим 5 минут: авто не отбирает
NODE_PAUSE_SEC = 600         # узел, упавший 2 раза подряд, отдыхает 10 минут
LOG_THROTTLE_SEC = 30        # не чаще одной строки на ключ за этот интервал
PING_INTERVAL = 300          # фоновый замер задержек всех узлов — раз в 5 минут
PING_START_DELAY = 20        # первый замер — через 20 секунд после старта моста
PING_LIMIT = 40              # сколько узлов проверять за один проход
PING_PARALLEL = 8            # сколько проверок идёт одновременно
PROVIDER_FAIL_PAUSE = 120    # недоступный провайдер не дёргаем повторно 2 минуты
AUTOCONNECT_PROBES = 8       # сколько узлов прозвонить на холодном старте
DIAG_TIMEOUT = 8             # таймаут проверки api.ipify/t.me/telegram
DIAG_TARGETS = (
    ("https://api.ipify.org", 1),
    ("https://t.me", 1),
    ("https://web.telegram.org", 1),
    ("https://telegram.org/img/t_logo.png", 4096),
)
DEEP_TIMEOUT = 8             # реальная проверка «сайт открывается», не только CONNECT
DEEP_FALLBACK_URL = "https://core.telegram.org/"
DEEP_MIN_BYTES = 16384       # проверяем не только код ответа, но и что данные реально идут
# Запасная цель, если основной сайт (core.telegram.org) не открылся через релей:
# узел считается живым, если через него открывается хотя бы этот.
DEEP_BACKUP_URL = "https://api.ipify.org/"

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
    "traffic_ok": None,      # None — ещё не проверяли; True/False — реальный запрос
    "last_deep_check": 0,
    "deep_error": "",
}

_providers = {}          # name -> provider
_settings = {}           # последний нормализованный settings.json
_INSTALL_ID = ""
_CONTROL_TOKEN = ""      # токен для изменяющих запросов; пустой = закрыто
_LOG_THROTTLE = {}       # ключ -> (время последней записи, сколько повторов скрыто)
_NODE_FAILS = {}         # (провайдер, узел) -> [подряд, пауза_до]
_MANUAL_PIN = 0.0        # до этого времени ручной выбор сервера авто не трогает
_CHECK_AT = 0.0          # когда стартовала последняя проверка трафика
_STATE_GEN = 0           # растёт при смене сервера: старые сборки статуса отбрасываем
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


def log_throttled(key, message, period=None):
    """Пишет не чаще раза в LOG_THROTTLE_SEC на ключ и считает подавленные повторы.

    Нужно для повторяющихся отказов (например, «провайдер не умеет порт 80»):
    в лог попадает первая строка и затем — та же строка с числом скрытых копий,
    а не тысячи одинаковых строк подряд.
    """
    now = time.time()
    period = LOG_THROTTLE_SEC if period is None else period
    with _lock:
        if len(_LOG_THROTTLE) > 200:
            for stale in [k for k, (ts, _n) in _LOG_THROTTLE.items()
                          if now - ts > max(3600, period)]:
                _LOG_THROTTLE.pop(stale, None)
        last, skipped = _LOG_THROTTLE.get(key, (0.0, 0))
        if last and now - last < period:
            _LOG_THROTTLE[key] = (last, skipped + 1)
            return False
        _LOG_THROTTLE[key] = (now, 0)
    if skipped:
        message = f"{message} (повторов подавлено: {skipped})"
    log(message)
    return True


def control_token_path():
    return os.path.join(CONFIG_DIR, "bridge_token.txt")


def load_control_token():
    """Токен управления: env от GUI, иначе файл, иначе создаём новый.

    Токен закрывает изменяющие запросы (/switch, /autoswitch, /stop, /check,
    /diag). Читать статус и пинг можно без него — это нужно SELF-TEST и
    внешним проверкам.
    """
    global _CONTROL_TOKEN
    token = os.environ.get("BUNNY_CONTROL_TOKEN", "").strip()
    if token:
        _CONTROL_TOKEN = token
        return token
    path = control_token_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            token = f.read().strip()
    except OSError:
        token = ""
    if token:
        _CONTROL_TOKEN = token
        return token
    token = secrets.token_hex(24)
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(token + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError as e:
        log(f"control token: не удалось сохранить ({e}); работает только env")
    _CONTROL_TOKEN = token
    return token


def _token_ok(headers):
    if not _CONTROL_TOKEN:
        return False
    supplied = headers.get("x-bridge-token", "") if headers else ""
    return hmac.compare_digest(str(supplied), _CONTROL_TOKEN)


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


_SETTINGS_MUTEX_NAME = "Local\\NuVpnPogodi.Settings"


@contextmanager
def settings_lock(timeout_ms=5000):
    """Кросс-процессная блокировка settings.json (GUI и мост — один писатель).

    Windows named mutex, общий с C#. Если создать/взять не удалось, отдаём
    False: вызывающий решает, писать ли без блокировки.
    """
    if os.name != "nt":
        yield True
        return
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel32.CreateMutexW(None, False, _SETTINGS_MUTEX_NAME)
    if not handle:
        yield True
        return
    result = kernel32.WaitForSingleObject(handle, int(timeout_ms))
    locked = result in (0, 0x80)  # WAIT_OBJECT_0 / WAIT_ABANDONED
    try:
        yield locked
    finally:
        if locked:
            kernel32.ReleaseMutex(handle)
        kernel32.CloseHandle(handle)


def save_settings():
    """Сохраняет provider/current_server/autoswitch поверх свежего settings.json.

    Мост владеет только этими тремя полями; apps/env_apps/autostart пишет GUI,
    поэтому файл перечитывается прямо перед записью и чужие поля сохраняются.
    """
    with settings_lock() as locked:
        if not locked:
            log("save settings skipped: settings.json занят другим процессом")
            return
        _save_settings_locked()


def _save_settings_locked():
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


def _endpoint_id(provider_key, server_key):
    """Один и тот же реальный узел у разных провайдеров даёт один id."""
    if provider_key == "unified" and ":" in str(server_key):
        return str(server_key)
    return f"{provider_key}:{server_key}"


def _unified_covered():
    """source -> ключи живых узлов общего каталога (только память/диск, без сети)."""
    prov = _providers.get("unified")
    if prov is None or not getattr(prov, "enabled", False):
        return {}
    entries = {}
    try:
        with prov._lock:
            entries = dict(prov._entries)
        if not entries:
            data = prov._read_cache()
            if data:
                entries = prov._parse_catalog(data) or {}
    except Exception:
        return {}
    covered = {}
    for _ident, item in entries.items():
        source = str(item.get("source") or "").strip().lower()
        key = str(item.get("key") or "")
        if source and key:
            covered.setdefault(source, set()).add(key)
    return covered


def _filter_pairs(provider_key, pairs):
    """Для отдельного провайдера оставляет только узлы, живые в общем каталоге."""
    if provider_key == "unified":
        return list(pairs)
    ok = _unified_covered().get(provider_key)
    if not ok:
        return list(pairs)
    return [(key, title) for key, title in pairs if key in ok]


def listed_servers(provider_key):
    """Узлы провайдера для показа и выбора: без мёртвых ключей и дублей."""
    pairs = list(get_provider(provider_key).servers())
    return _filter_pairs(provider_key, pairs)


def server_keys(provider_key=None):
    try:
        return [key for key, _title in listed_servers(provider_key)]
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
    """Все (provider, server) пары в порядке перебора: сначала быстрые живые.

    Узлы, уже входящие в общий каталог, не дублируются отдельными
    провайдерами; мёртвые ключи в цепочку не попадают.
    """
    order = providers.enabled_order(_providers, settings_snapshot())
    covered = _unified_covered()
    pairs = []
    seen = set()
    for name in order:
        if name != "unified" and name in covered:
            continue
        provider = _providers.get(name)
        if provider is None:
            continue
        # Только готовый список провайдера; если его ещё нет, обновление
        # уходит в фон. Мёртвые RusVPN/AnonVPN с сетевыми таймаутами не
        # должны задерживать открытие туннеля ни на секунду.
        for server, _title in provider_servers(name, provider, first_wait=0.25):
            ident = _endpoint_id(name, server)
            if ident in seen:
                continue
            seen.add(ident)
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


def _carrier_key(via):
    """Лучший узел носителя: текущий, иначе самый быстрый живой."""
    keys = server_keys(via)
    if not keys:
        return None
    with _lock:
        current = _state["server"] if _state["provider"] == via else ""
    if current in keys and not node_paused(via, current):
        return current
    alive = [key for key in keys if not node_paused(via, key)]
    if not alive:
        return None
    return min(alive, key=lambda key: (latency_ms(via, key) is None,
                                       latency_ms(via, key) or 0))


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
                log_throttled(("direct", provider_key),
                              f"direct {provider_key} unreachable: "
                              f"{type(direct).__name__}: {direct}; via {via}",
                              period=3600)
            else:
                # Узел ответил (403/407/502 и подобное) — дорога не при чём,
                # «мёртвым» провайдера не помечаем, но через носителя попробуем.
                log_throttled(("direct-answer", provider_key),
                              f"direct {provider_key} ответил {type(direct).__name__}: "
                              f"{direct}; via {via} без липкой памяти",
                              period=3600)
    else:
        direct_error = RuntimeError("direct skipped (sticky via)")

    transport = None
    carrier_up = False
    carrier_key = None
    try:
        carrier_key = _carrier_key(via)
        if carrier_key is None:
            raise RuntimeError(f"via {via}: нет живого узла носителя")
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
    # Не логируем: это штатный пропуск кандидата по паспорту, а не сбой.
    # Каждый HTTP-запрос клиента на порт 80 давал 4 строки в журнал.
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


def _dial_candidate(provider_key, server_key, target_host, target_port, force):
    session = get_session(provider_key, server_key, force=force)
    return dial_upstream(provider_key, session, target_host, target_port,
                         timeout=upstream_timeout(provider_key))


def _race_tunnel(candidates, target_host, target_port):
    """Открывает туннель через первого, кто ответил.

    Текущий узел пробуем первым; если он молчит дольше HEDGE_DELAY, рядом
    запускаются запасные. Ошибка текущего узла сразу запускает следующего,
    не дожидаясь конца таймаута.
    """
    results = queue.Queue()
    stop = threading.Event()
    lock = threading.Lock()
    state = {"winner": False, "errors": []}

    def worker(prov, srv, force):
        try:
            up = _dial_candidate(prov, srv, target_host, target_port, force)
        except Exception as e:  # noqa: BLE001 - собираем причины для ошибки
            results.put(("err", (prov, srv), e))
            return
        with lock:
            won = not state["winner"] and not stop.is_set()
            if won:
                state["winner"] = True
        if won:
            results.put(("ok", (prov, srv), up))
        else:
            try:
                up.close()
            except OSError:
                pass

    def launch(index):
        prov, srv, force = candidates[index]
        threading.Thread(target=worker, args=(prov, srv, force),
                         daemon=True).start()

    launch(0)
    launched = 1
    pending = 1
    hedge_at = time.monotonic() + HEDGE_DELAY
    deadline = hedge_at + DIAL_TIMEOUT
    while time.monotonic() < deadline:
        if (not state["winner"] and launched < len(candidates)
                and (pending == 0 or time.monotonic() >= hedge_at)):
            launch(launched)
            launched += 1
            pending += 1
            continue
        if pending == 0 and (state["winner"] or launched >= len(candidates)):
            break
        wait = 0.2
        if launched < len(candidates) and not state["winner"]:
            wait = max(0.01, min(wait, hedge_at - time.monotonic()))
        try:
            kind, pair, payload = results.get(timeout=wait)
        except queue.Empty:
            continue
        pending -= 1
        if kind == "ok":
            stop.set()
            return payload, pair
        state["errors"].append(f"{pair[0]}:{pair[1]}: {payload}")
        log(f"dial {pair[0]}:{pair[1]} failed: {type(payload).__name__}: {payload}")
    stop.set()
    raise RuntimeError("; ".join(state["errors"]) or "dial timeout")


def open_tunnel(target_host, target_port):
    """Текущий узел, а при отказе/зависании — быстрый переход на запасной.

    Порт-политика не роняет соединение сразу: если текущий провайдер не умеет
    этот порт, ищем того, кто умеет. Двадцать секунд на мёртвом узле больше
    не ждём: таймаут один короткий, запасные пробуются параллельно.
    """
    provider = current_provider()
    server = current_server()
    port_note = port_error(provider, target_port, server)
    candidates = []
    if port_note is None:
        candidates.append((provider, server, False))
    port_notes = [port_note] if port_note else []
    with _lock:
        auto = _state["autoswitch"]
    if auto:
        tried = [(provider, server)]
        seen = {_endpoint_id(provider, server)} if port_note is None else set()
        for _step in range(FALLBACK_TRIES):
            cand, notes = _next_usable_candidate(tried, target_port)
            port_notes.extend(notes)
            if cand is None:
                break
            ident = _endpoint_id(cand[0], cand[1])
            if ident in seen:
                continue
            seen.add(ident)
            candidates.append((cand[0], cand[1], True))
    if not candidates:
        if port_notes:
            message = ("нет провайдера, разрешающего порт %s: %s"
                       % (target_port, "; ".join(dict.fromkeys(port_notes))))
        else:
            message = port_note or "нет доступного сервера"
        raise RuntimeError(message)
    try:
        upstream, pair = _race_tunnel(candidates, target_host, target_port)
    except Exception as e:
        for prov, srv, _force in candidates:
            note_node_result(prov, srv, False)
        with _lock:
            _state["last_error"] = str(e)
        raise RuntimeError(str(e))
    note_node_result(pair[0], pair[1], True)
    if (provider, server) != pair and port_note is None:
        note_node_result(provider, server, False)
    if pair != (provider, server):
        switch_target(pair[0], pair[1], reason="auto after failure")
    return upstream, pair[1]


def probe_server(server, timeout=CHECK_TIMEOUT, force=False, provider_key=None,
                 deep=False):
    """Проверка сервера: CONNECT к gstatic или реальный HTTP(S) через прокси.

    deep=True — это честная проверка «страница открывается», а не только
    «TCP-туннель установлен». Её делает health-loop для текущего узла.
    """
    provider = provider_key or current_provider()
    started = time.time()
    try:
        session = get_session(provider, server, force=force)
        if deep:
            ok, detail = _deep_probe(provider, session, timeout)
            if not ok:
                raise RuntimeError(detail)
            upstream = None
        else:
            upstream = dial_upstream(provider, session,
                                     CHECK_HOST, CHECK_PORT, timeout=timeout)
            upstream.close()
        latency = int((time.time() - started) * 1000)
        record_latency(provider, server, True, latency)
        note_node_result(provider, server, True)
        return True, latency, ""
    except Exception as e:
        record_latency(provider, server, False)
        note_node_result(provider, server, False)
        return False, None, f"{type(e).__name__}: {e}"


def _deep_probe(provider_key, session, timeout):
    """Реальный HTTP(S)-запрос через узел тем же путём, что и трафик.

    Важно: dial_upstream учитывает «носителя» (via), поэтому проверка не
    считает Browsec мёртвым только потому, что до него нет прямого дозвона.
    Если основной сайт не открылся (релей рвёт TLS или молчит), пробуем
    запасной: один глючный сайт не должен делать живой узел мёртвым.
    """
    url = str(getattr(get_provider(provider_key), "health_url", "")
              or DEEP_FALLBACK_URL)
    deadline = time.monotonic() + timeout
    try:
        return _deep_get(url, provider_key, session, timeout, DEEP_MIN_BYTES)
    except Exception as first:
        if not DEEP_BACKUP_URL or url == DEEP_BACKUP_URL:
            raise
        left = deadline - time.monotonic()
        if left < 0.5:
            raise RuntimeError(f"{first}; на запасную проверку не осталось времени")
        try:
            return _deep_get(DEEP_BACKUP_URL, provider_key, session, left, 0)
        except Exception as second:
            raise RuntimeError(f"{first}; запасная {second}")


def _deep_get(url, provider_key, session, timeout, min_bytes):
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or "api.ipify.org"
    secure = parts.scheme.lower() == "https"
    port = parts.port or (443 if secure else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    deadline = time.monotonic() + timeout

    def settle(sock):
        # Таймаут на весь запрос, а не на каждый recv: иначе зависший сайт
        # держит проверку бесконечно (recv тянет по таймауту заново).
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deep: время вышло")
        sock.settimeout(left)

    upstream = None
    try:
        upstream = dial_upstream(provider_key, session, host, port,
                                 timeout=min(timeout, DEEP_TIMEOUT))
        settle(upstream)
        if secure:
            upstream = ssl.create_default_context().wrap_socket(
                upstream, server_hostname=host)
            settle(upstream)
        request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"User-Agent: {bunny_api.USER_AGENT}\r\n"
                   "Connection: close\r\n\r\n").encode()
        upstream.sendall(request)
        buf = b""
        header_end = -1
        while True:
            if deadline - time.monotonic() <= 0:
                break
            chunk = upstream.recv(8192)
            if not chunk:
                break
            buf += chunk
            if header_end < 0:
                idx = buf.find(b"\r\n\r\n")
                if idx >= 0:
                    header_end = idx + 4
            if header_end >= 0 and len(buf) - header_end >= min_bytes:
                break
            if len(buf) > 512 * 1024:
                break
    except Exception as e:
        raise RuntimeError(f"deep {url}: {type(e).__name__}: {e}")
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
    if header_end < 0:
        if deadline - time.monotonic() <= 0:
            raise RuntimeError(f"deep {url}: таймаут")
        raise RuntimeError(f"deep {url}: нет заголовков ответа")
    head = buf[:header_end]
    body_len = len(buf) - header_end
    line = head.split(b"\r\n", 1)[0].decode("latin1", "ignore")
    parts_line = line.split(" ")
    code = 0
    if len(parts_line) >= 2:
        try:
            code = int(parts_line[1])
        except ValueError:
            code = 0
    if not 200 <= code < 400:
        raise RuntimeError(f"deep {url}: HTTP {code or '?'}")
    if body_len < min_bytes:
        raise RuntimeError(
            f"deep {url}: мало данных ({body_len} из {min_bytes} байт)")
    return True, f"HTTP {code} ({body_len} байт)"


def check_current(quick=False):
    global _STATE_GEN
    provider = current_provider()
    server = current_server()
    # quick=True — быстрая проверка после ручного выбора: один заход с коротким
    # таймаутом, без повторов. Полную проверку потом сделает health_loop.
    timeout = 4 if quick else CHECK_TIMEOUT
    ok, latency, error = probe_server(server, force=False, provider_key=provider,
                                      deep=True, timeout=timeout)
    if not ok and not quick:
        # возможно, сессия протухла — пробуем с новой
        ok, latency, error = probe_server(server, force=True, provider_key=provider,
                                          deep=True)
    known_ping = latency_ms(provider, server) if ok else None
    with _lock:
        _state["last_check"] = int(time.time())
        _state["traffic_ok"] = bool(ok)
        _state["last_deep_check"] = int(time.time())
        _state["deep_error"] = "" if ok else error
        if ok:
            # Пинг показываем один и тот же — из реестра замеров, как в списке.
            _state["latency_ms"] = known_ping
            _state["fails"] = 0
            _state["last_error"] = ""
        else:
            _state["fails"] += 1
            _state["last_error"] = error
            _state["latency_ms"] = None
        fails = _state["fails"]
        auto = _state["autoswitch"]
        _STATE_GEN += 1
    if not ok:
        if fails == 1:
            # Пишем только начало серии отказов: при спящем винте каждая
            # строка в журнал - это раскрутка диска, а не диагностика.
            log(f"health {provider}:{server}: FAIL {error} (fails={fails})")
        note_node_result(provider, server, False)
        if auto and fails >= FAILS_TO_SWITCH:
            # Мёртвый узел меняем, даже если его выбрали руками: ручной выбор
            # защищает только живой узел (пока проверки проходят).
            tried = [(provider, server)]
            for _step in range(FALLBACK_TRIES):
                cand, _notes = _next_usable_candidate(tried, CHECK_PORT)
                if cand is None:
                    break
                ok2, _latency2, error2 = probe_server(
                    cand[1], provider_key=cand[0], force=True, deep=True)
                note_node_result(cand[0], cand[1], ok2)
                log(f"health switch {provider}:{server} -> {cand[0]}:{cand[1]}: "
                    f"{ok2} {error2}")
                if ok2:
                    switch_target(cand[0], cand[1], reason="health")
                    # probe только что прошёл через cand: не оставляем окно
                    # на 25 секунд в «Подключаюсь» до следующего круга.
                    with _lock:
                        if (_state["provider"] == cand[0]
                                and _state["server"] == cand[1]):
                            _state["traffic_ok"] = True
                            _state["last_check"] = int(time.time())
                            _state["last_deep_check"] = int(time.time())
                            _state["deep_error"] = ""
                            _state["last_error"] = ""
                            if _latency2 is not None:
                                _state["latency_ms"] = _latency2
                            _STATE_GEN += 1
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
    global _STATE_GEN, _MANUAL_PIN
    provider = _providers.get(provider_key)
    if provider is None or not provider.enabled:
        return False
    try:
        servers = [key for key, _title in listed_servers(provider_key)]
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
        _state["traffic_ok"] = None
        _state["last_deep_check"] = 0
        _state["deep_error"] = ""
        _STATE_GEN += 1
    try:
        provider.invalidate()
    except Exception:
        pass
    if same:
        return True
    note_node_result(provider_key, server_key, True)
    save_settings()
    # Старый статус описывает прежний узел (host/port/пинг/сессию). Не патчим
    # его наполовину — сбрасываем кэш, чтобы окно сразу получило свежий ответ.
    with _CACHE_LOCK:
        _CACHE["status"] = None
        _CACHE["places"] = None
    log(f"switch to {provider_key}:{server_key} ({reason or 'manual'})")
    if reason == "manual":
        # Пять минут не отбираем выбор человека автоматическим переключением.
        _MANUAL_PIN = time.time() + MANUAL_PIN_SEC
    return True


def kick_check(quick=False):
    """Проверить трафик фоном, не чаще одной проверки за 5 секунд.

    Вызывается сразу после ручного выбора сервера, чтобы окно не ждало
    25 секунд до следующего круга health_loop. Жёсткой блокировки нет:
    зависшая проверка (медленный API) не должна останавливать следующие.
    """
    global _CHECK_AT
    with _lock:
        # Ручной выбор и смена узла проверяются сразу: 5-секундный троттл
        # после автопроверки оставлял окно в «Подключаюсь» до следующего круга.
        if not quick and time.time() - _CHECK_AT < 5:
            return
        _CHECK_AT = time.time()

    def work():
        try:
            check_current(quick=quick)
        except Exception as e:
            log(f"health loop error: {type(e).__name__}: {e}")

    threading.Thread(target=work, daemon=True).start()


def health_loop():
    while True:
        with _lock:
            if _state["stopping"]:
                return
        kick_check()
        time.sleep(CHECK_INTERVAL)


_PROVIDER_ROWS = {}      # имя -> (время, список) — последний известный список узлов
_PROVIDER_BUSY = set()   # провайдеры, у которых список обновляется сейчас
_PROVIDER_FAIL = {}      # имя -> время, до которого не пробуем снова (каталог не отвечает)
_PROVIDER_FAIL_LOGGED = set()  # провайдеры, чей текущий отказ уже записан в журнал
_PROVIDER_LOCK = threading.Lock()


def provider_servers(name, provider, first_wait=2.0, ttl=20):
    """Список узлов провайдера без ожидания сети.

    Первый раз ждём не дольше first_wait; дальше отдаём прошлый список и
    обновляем в фоне. Медленный каталог (Censor по 18 с) не держит окно.
    Недоступный провайдер (AnonVPN) после ошибки отдыхает PROVIDER_FAIL_PAUSE,
    иначе каждая пересборка списка платит его таймаут заново.
    """
    now = time.time()
    with _PROVIDER_LOCK:
        ts, pairs = _PROVIDER_ROWS.get(name, (0.0, None))
        if pairs is not None and now - ts < ttl:
            return pairs
        if now < _PROVIDER_FAIL.get(name, 0.0):
            return pairs or []
        start = name not in _PROVIDER_BUSY
        if start:
            _PROVIDER_BUSY.add(name)
    if not start:
        return pairs or []

    box = {}

    def work():
        try:
            box["pairs"] = _filter_pairs(name, provider.servers())
        except Exception as e:  # noqa: BLE001 - список просто останется прежним
            with _PROVIDER_LOCK:
                first_fail = name not in _PROVIDER_FAIL_LOGGED
                _PROVIDER_FAIL_LOGGED.add(name)
            if first_fail:
                log(f"{name}: список не получен: {type(e).__name__}: {e}")
        finally:
            with _PROVIDER_LOCK:
                _PROVIDER_BUSY.discard(name)
                if "pairs" in box:
                    _PROVIDER_ROWS[name] = (time.time(), box["pairs"])
                    _PROVIDER_FAIL.pop(name, None)
                    _PROVIDER_FAIL_LOGGED.discard(name)
                else:
                    _PROVIDER_FAIL[name] = time.time() + PROVIDER_FAIL_PAUSE

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    if pairs is None:
        thread.join(first_wait)
        return box.get("pairs") or []
    return pairs


def server_rows():
    """Единый список узлов всех включённых провайдеров, лучшие — первыми.

    Если включён общий каталог, он и есть список: отдельные провайдеры
    (Bunny, Censor, DP) не дают дублей и мёртвых ключей.
    """
    order = providers.enabled_order(_providers, settings_snapshot())
    covered = _unified_covered()
    with _lock:
        cur_provider = _state["provider"]
        cur_server = _state["server"]
        latency = dict(_LATENCY)
    rows = []
    # Списки провайдеров обновляются в фоне; здесь только готовые. Раньше
    # server_rows звал provider.servers() напрямую и ждал самый медленный
    # каталог (AnonVPN по таймауту) — статус собирался по 90 секунд.
    for name in order:
        if name != "unified" and name in covered:
            continue
        provider = _providers.get(name)
        if provider is not None:
            provider_servers(name, provider, first_wait=0.0)
    deadline = time.time() + 0.15
    while time.time() < deadline:
        with _PROVIDER_LOCK:
            waiting = [name for name in order
                       if name not in covered or name == "unified"]
            waiting = [name for name in waiting
                       if _PROVIDER_ROWS.get(name) is None and name in _PROVIDER_BUSY]
        if not waiting:
            break
        time.sleep(0.01)
    seen = set()
    current_ident = _endpoint_id(cur_provider, cur_server)
    for name in order:
        if name != "unified" and name in covered:
            continue
        if _providers.get(name) is None:
            continue
        with _PROVIDER_LOCK:
            pairs = list(_PROVIDER_ROWS.get(name, (0.0, None))[1] or [])
        pairs = _filter_pairs(name, pairs)
        for key, title in pairs:
            ident = _endpoint_id(name, key)
            if ident in seen:
                continue
            seen.add(ident)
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
                "current": ident == current_ident,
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
        try:
            place, short = _place_of(row["provider"], row["key"], row["title"])
        except Exception:
            place, short = row["provider"], row.get("title", "")
        groups.setdefault((place, short), []).append(row)

    places = []
    for (place, short), group in groups.items():
        nodes = []
        clusters = {}
        for index, row in enumerate(group):
            try:
                host, port = _node_address(_providers.get(row["provider"]), row["key"])
            except Exception:
                # Мёртвый провайдер не должен валить весь список мест.
                host, port = None, None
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


def places_payload(wait=1.0):
    return _cached_build("places", _places_build, wait)


def _places_build():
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
                       for url, _min in DIAG_TARGETS},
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
    first_url = DIAG_TARGETS[0][0]
    for url, min_bytes in DIAG_TARGETS:
        started = time.time()
        try:
            with opener.open(urllib.request.Request(url), timeout=DIAG_TIMEOUT) as response:
                code = response.getcode()
                raw = response.read(max(4096, min_bytes + 1024))
                ok = 200 <= code < 400 and len(raw) >= min_bytes
                checks[url] = {"ok": ok, "code": code,
                               "ms": int((time.time() - started) * 1000),
                               "error": "" if ok else
                               f"мало данных ({len(raw)} из {min_bytes} байт)"}
                if url == first_url:
                    exit_ip = raw[:64].decode("utf-8", "replace").strip()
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
        "exit_ip": exit_ip if checks.get(first_url, {}).get("ok") else None,
        "checks": checks,
    }


def _ping_targets():
    """До PING_LIMIT узлов, по кругу между провайдерами, без паузы и текущего.

    Каждый проход начинается со следующего узла провайдера, поэтому за
    несколько проходов пинги копятся по всему списку, а не по первым 40.
    """
    order = providers.enabled_order(_providers, settings_snapshot())
    covered = _unified_covered()
    with _lock:
        current = (_state["provider"], _state["server"])
    per_provider = []
    lengths = {}
    for name in order:
        if name != "unified" and name in covered:
            continue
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
    # Итог обхода в журнал не пишем: каждые 5 минут это будило спящий винт.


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

_CACHE_LOCK = threading.Lock()
_CACHE = {"status": None, "places": None}
_CACHE_BUSY = {"status": False, "places": False}


def _cached_build(name, builder, timeout):
    """Отдаём последний удачный ответ, не дожидаясь загрузки каталогов.

    Список серверов строится через каталоги провайдеров: когда те тормозят
    или отдают 503, сборка тянется десятки секунд. Окну нужен ответ быстро,
    поэтому первое построение ждём целиком, а дальше обновляем в фоне —
    и только одной сборкой за раз, чтобы не плодить потоки.
    """
    with _CACHE_LOCK:
        old = _CACHE.get(name)
        owned = not _CACHE_BUSY.get(name)
        if owned:
            _CACHE_BUSY[name] = True
    generation = _STATE_GEN

    def work():
        started = time.time()
        try:
            data = builder()
            spent = time.time() - started
            if spent > 5:
                log_throttled(("slow-cache", name),
                              f"cache {name}: собиралось {spent:.0f} с",
                              period=3600)
            # Пока собирали, сервер могли переключить — такой ответ уже старый
            # и не должен попасть в кэш даже после его сброса (пустота лучше
            # старого ответа: следующий запрос соберёт свежий).
            if generation == _STATE_GEN:
                with _CACHE_LOCK:
                    _CACHE[name] = data
        except Exception as e:  # noqa: BLE001 - старый ответ всё равно лучше пустоты
            log(f"cache {name}: ошибка {type(e).__name__}: {e}")
        finally:
            with _CACHE_LOCK:
                _CACHE_BUSY[name] = False

    if not owned:
        # Кто-то уже строит — не запускаем вторую сборку, а ждём готового.
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with _CACHE_LOCK:
                if _CACHE.get(name) is not None:
                    return _CACHE[name]
            time.sleep(0.1)
        with _CACHE_LOCK:
            return _CACHE.get(name) or {"ok": True, "pending": True}

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    if old is not None:
        # Прошлый ответ уже есть — отдаём его сразу, обновление идёт в фоне
        # (stale-while-revalidate). Ждём сборку только на пустом кэше.
        return old
    thread.join(timeout)
    with _CACHE_LOCK:
        return _CACHE.get(name) or {"ok": True, "pending": True}


def status_payload(wait=0.0):
    return _cached_build("status", _status_build, wait)


def _status_build():
    with _lock:
        provider = _state["provider"]
        server = _state["server"]
        auto = _state["autoswitch"]
        last_check = _state["last_check"]
        fails = _state["fails"]
        error = _state["last_error"]
        started = _state["started_at"]
        last_activity = _state["last_activity"]
        active_conns = _state["active_conns"]
        traffic_ok = _state["traffic_ok"]
        last_deep_check = _state["last_deep_check"]
        deep_error = _state["deep_error"]
    # Пинг — тот же реестр замеров, что и в списке серверов (одно число).
    latency = latency_ms(provider, server)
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
    # Только из памяти: сборка статуса не должна ждать каталоги провайдеров.
    if current is not None and hasattr(current, "entry"):
        try:
            item = current.entry(server, cached_only=True)
        except TypeError:
            item = None
        except Exception:
            item = None
        if item:
            node_source = item.get("source")
    if current is not None and hasattr(current, "candidates"):
        try:
            candidates = current.candidates(limit=3, exclude={server},
                                            cached_only=True)
        except TypeError:
            candidates = []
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
        "traffic_ok": traffic_ok,
        "last_deep_check": last_deep_check,
        "deep_error": deep_error,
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


def handle_control(client, line, headers=None):
    """Обрабатывает служебные пути. Возвращает True, если запрос обслужен.

    Изменяющие и дорогие запросы требуют X-Bridge-Token. Пинг и чтение
    статуса оставлены открытыми для SELF-TEST и внешних проверок.
    """
    path = line.split(" ")[1] if len(line.split(" ")) > 1 else ""
    if not path.startswith("/bunny-bridge"):
        return False

    protected = ("/bunny-bridge-switch", "/bunny-bridge-autoswitch",
                 "/bunny-bridge-stop", "/bunny-bridge-check",
                 "/bunny-bridge-diag")
    if path.startswith(protected) and not _token_ok(headers):
        log_throttled(("control-auth", path[:40]),
                      f"control: отклонён запрос без токена ({path[:80]})")
        respond_text(client, "bridge: forbidden", "403 Forbidden")
        return True

    if path.startswith("/bunny-bridge-ping"):
        respond_text(client, f"OK {VERSION}")
        return True

    if path.startswith("/bunny-bridge-status"):
        # После сброса кэша (переключение сервера) ждём сборку не дольше 1 с:
        # список теперь собирается из готовых данных и укладывается в доли секунды.
        respond_json(client, status_payload(1.0))
        return True

    if path.startswith("/bunny-bridge-servers"):
        servers = server_rows()
        best = ({"provider": servers[0]["provider"], "key": servers[0]["key"]}
                if servers else None)
        respond_json(client, {"servers": servers, "best": best,
                              "places": place_rows(servers)})
        return True

    if path.startswith("/bunny-bridge-places"):
        respond_json(client, places_payload(1.0))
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
        if ok:
            kick_check(quick=True)  # сразу и быстро проверяем новый узел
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
        respond_json(client, {"ok": ok, "status": status_payload(4.0)})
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
    # Служебные пути (/bunny-bridge-*) обслуживаем первыми: окно не должно
    # получать 503 только потому, что ProxyBridge занял все слоты трафиком.
    control = False
    try:
        client.settimeout(120)
        first = client.recv(65536)
        if not first:
            return
        line = first.split(b"\r\n", 1)[0].decode("latin1", "ignore")
        parts = line.split(" ")
        path = parts[1] if len(parts) > 1 else ""
        control = path.startswith("/bunny-bridge")
    except OSError:
        try:
            client.close()
        except OSError:
            pass
        return

    slot = False
    if not control:
        slot = _conn_slots.acquire(blocking=False)
    if not control and not slot:
        # Потолок одновременных соединений: лишние не обслуживаем и сразу
        # закрываем, чтобы потоки не росли бесконечно. Служебные запросы
        # окна (/bunny-bridge-*) в этот счёт не входят.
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
        headers = {}
        for raw in first.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
            if b":" in raw:
                key, _, value = raw.partition(b":")
                headers[key.decode("latin1", "ignore").strip().lower()] = \
                    value.decode("latin1", "ignore").strip()

        if handle_control(client, line, headers):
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
                (b"proxy-authorization", b"proxy-connection", b"expect:"))]
            forwarded = b"\r\n".join([lines[0]] + kept) + b"\r\nConnection: close\r\n\r\n"
            upstream.settimeout(TUNNEL_IDLE_SEC)
            client.settimeout(TUNNEL_IDLE_SEC)
            upstream.sendall(forwarded + body)
            # Тело запроса может не поместиться в первый recv (например, POST
            # на обычный http://). Досылаем остаток по Content-Length; chunked
            # в HTTP-прокси не поддерживаем — HTTPS идёт через CONNECT.
            try:
                length = int(headers.get("content-length", "0") or 0)
            except (TypeError, ValueError):
                length = 0
            remaining = max(0, length - len(body))
            while remaining > 0:
                chunk = client.recv(min(65536, remaining))
                if not chunk:
                    break
                upstream.sendall(chunk)
                remaining -= len(chunk)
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
        if slot:
            _conn_slots.release()


def is_our_bridge(timeout=1.5):
    try:
        s = socket.create_connection(LISTEN, timeout=timeout)
        s.sendall(b"GET /bunny-bridge-ping HTTP/1.0\r\n"
                  b"Host: 127.0.0.1\r\n\r\n")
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
    load_control_token()
    load_settings()

    if is_our_bridge():
        print("bridge already running")
        return 0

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
        f"install_id={'есть' if _INSTALL_ID else 'нет'} "
        f"control_token={'есть' if _CONTROL_TOKEN else 'нет'}")

    # Автоподбор не должен задерживать открытие порта: GUI видит пинг сразу,
    # а лучший узел выбирается в фоне.
    threading.Thread(target=autoconnect_best, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=ping_loop, daemon=True).start()

    while True:
        client, _addr = server.accept()
        threading.Thread(target=handle_client, args=(client,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
