"""Bunny VPN session provider.

Получает логин/пароль HTTP-прокси Bunny через официальный API расширения:
    POST https://bal.clause.su/api/proxy-session/v2

Основной путь — API (браузер не нужен). Если API недоступен или вернул ошибку,
используется fallback: чтение живой сессии из кэша любого Chromium-профиля,
где установлено расширение Bunny. Резерв можно отключить флагом
allow_browser_cache (галочка в GUI, ключ settings.json).

Модуль ничего не печатает и не логирует пароли.
"""

import glob
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid

API_BASE = "https://bal.clause.su"
SESSION_URL = API_BASE + "/api/proxy-session/v2"
LOAD_URL = API_BASE + "/api/server-load-20261111-ext1"
CATALOG_URL = API_BASE + "/api/extension-servers-20261111-ext1"

# Бесплатные серверы Bunny (fallback, если каталог недоступен).
SERVERS = [
    "frankfurt", "frankfurt_backup_5", "frankfurt_backup_7",
    "frankfurt_backup_8", "frankfurt_backup_9", "frankfurt_backup_10",
    "frankfurt_backup_11", "frankfurt_backup_13", "frankfurt_backup_14",
    "frankfurt_backup_15", "frankfurt_backup_16", "frankfurt_backup_17",
    "frankfurt_backup_18", "frankfurt_backup_19", "frankfurt_backup_20",
    "frankfurt_backup_21", "frankfurt_backup_22", "frankfurt_backup_23",
    "frankfurt_backup_24", "frankfurt_backup_25", "frankfurt_backup_26",
    "frankfurt_backup_27", "frankfurt_backup_28", "netherlands_backup_8",
    "netherlands_backup_9", "netherlands_backup_10", "netherlands_free",
    "vienna_free", "vienna_free_2", "vienna_free_3", "vienna_free_5",
    "vienna_free_6",
]
SERVER_TITLES = {
    key: ("Франкфурт" if key.startswith("frankfurt")
          else "Вена" if key.startswith("vienna")
          else "Нидерланды")
    for key in SERVERS
}

EXTENSION_ID = "lklimgabcbcgnpdmhcgeomcpigimjdfe"
CLIENT_VERSION = "2.0.76"
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
SESSION_TTL_DEFAULT_MS = 30 * 60 * 1000
REFRESH_SKEW_MS = 90 * 1000  # обновлять за 90 секунд до истечения
RATE_LIMIT_PAUSE_SEC = 60.0  # пауза к API после ответа 429

# Сертификат bal.clause.su проверяем по-настоящему: подмена ответа API означает
# утечку логина/пароля прокси посторонним.
_SSL = ssl.create_default_context()

# API и каталоги — напрямую, мимо системного прокси: при старте моста прокси
# указывает на него же (8899), и запросы получают 502 вместо сессии.
urllib.request.install_opener(
    urllib.request.build_opener(urllib.request.ProxyHandler({})))


class SessionError(Exception):
    """Не удалось получить сессию ни через API, ни из браузера."""


def _is_rate_limited(error):
    """Похоже ли на ограничение частоты (HTTP 429 / too many requests)."""
    text = str(error).lower()
    return "http 429" in text or "too many request" in text


# ---------------------------------------------------------------- install id

def get_install_id(path):
    """Читает UUID из файла или создаёт новый. Файл — обычный текст."""
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                value = f.read().strip()
            if re.match(r"^[0-9a-fA-F-]{36}$", value):
                return value
    except OSError:
        pass
    value = str(uuid.uuid4())
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(value + "\n")
    except OSError:
        pass
    return value


# ---------------------------------------------------------------- helpers

def _pick(d, *names):
    for n in names:
        v = d.get(n)
        if v not in (None, ""):
            return v
    return None


def _to_ms(value):
    """ttlSeconds / ttlMs / ttl / expiresInSeconds -> expires_at (ms)."""
    if value is None:
        return 0
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0
    if num <= 0:
        return 0
    now = int(time.time() * 1000)
    # ttlSeconds обычно 1800; ttlMs — уже миллисекунды.
    if num >= 10_000_000:
        return now + int(num)
    return now + int(num * 1000)


def _normalize(raw):
    """Приводит ответ API / запись из кэша к единому виду."""
    if not isinstance(raw, dict):
        return None
    server = raw.get("server") or raw.get("proxy") or raw.get("endpoint") or {}
    auth = (raw.get("auth") or raw.get("credentials") or raw.get("proxyAuth")
            or raw.get("proxyAuthSession") or raw)
    if not isinstance(server, dict) or not isinstance(auth, dict):
        return None
    host = _pick(server, "host") or _pick(raw, "host")
    port = _pick(server, "port") or _pick(raw, "port")
    scheme = (_pick(server, "scheme") or _pick(raw, "scheme") or "http").lower()
    username = _pick(auth, "username", "login", "user")
    password = _pick(auth, "password", "pass")
    if not (host and port and username and password):
        return None
    expires = _pick(raw, "expiresAt")
    try:
        expires = int(expires) if expires else 0
    except (TypeError, ValueError):
        expires = 0
    if not expires:
        expires = _to_ms(_pick(auth, "ttlMs", "ttlSeconds", "expiresInSeconds", "ttl")
                         or _pick(raw, "ttlMs", "ttlSeconds", "expiresInSeconds", "ttl"))
    if not expires:
        expires = int(time.time() * 1000) + SESSION_TTL_DEFAULT_MS
    return {
        "scheme": scheme,
        "host": str(host),
        "port": int(port),
        "username": str(username),
        "password": str(password),
        "expires_at": expires,
        "server_key": raw.get("serverKey"),
        "source": raw.get("source") or "api",
    }


# ---------------------------------------------------------------- API

def request_session(server_key, install_id, timeout=15):
    """Запрашивает новую сессию через API. Бросает SessionError."""
    body = json.dumps({
        "actualServer": server_key,
        "installId": install_id,
        "version": CLIENT_VERSION,
        "client": "chrome-extension",
        "supportedProxySchemes": ["http"],
    }).encode("utf-8")
    req = urllib.request.Request(SESSION_URL, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            pass
        raise SessionError(f"api http {e.code} {detail}".strip())
    except Exception as e:
        raise SessionError(f"api {type(e).__name__}: {e}")

    try:
        data = json.loads(payload)
    except ValueError:
        raise SessionError("api bad json")
    if not isinstance(data, dict) or data.get("success") is False:
        raise SessionError("api rejected: " + str(data.get("error") or data)[:200])
    session = _normalize(data)
    if not session:
        raise SessionError("api response has no usable session")
    session["server_key"] = data.get("serverKey") or server_key
    session["source"] = "api"
    return session


def server_load(timeout=10):
    """Нагрузка серверов (необязательно). Возвращает {key: int(load)} или {}."""
    try:
        req = urllib.request.Request(LOAD_URL, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        servers = data.get("servers")
        if not isinstance(servers, dict):
            return {}
        load = {}
        for key, item in servers.items():
            if not isinstance(item, dict) or item.get("proxyOnline") is not True:
                continue
            try:
                load[key] = int(item.get("load"))
            except (TypeError, ValueError):
                continue
        return load
    except Exception:
        return {}


CATALOG_CACHE_TTL_MS = 3600 * 1000


def _cache_path(cache_dir):
    base = cache_dir or os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "catalog_cache.json")


def _read_catalog_cache(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("keys"), list):
            return data
    except (OSError, ValueError):
        pass
    return None


_CATALOG_MEM = {}  # путь -> {"at": мс, "keys": [...]} — свежесть без записи на диск


def catalog_keys(cache_dir=None, timeout=8):
    """Ключи бесплатных серверов из каталога. Никогда не бросает."""
    path = _cache_path(cache_dir)
    mem = _CATALOG_MEM.get(path)
    now = int(time.time() * 1000)
    if mem and now - int(mem.get("at") or 0) < CATALOG_CACHE_TTL_MS:
        return list(mem["keys"])
    cached = _read_catalog_cache(path)
    if cached and now - int(cached.get("at") or 0) < CATALOG_CACHE_TTL_MS:
        _CATALOG_MEM[path] = cached
        return [str(k) for k in cached["keys"]]

    try:
        req = urllib.request.Request(CATALOG_URL, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        servers = data.get("servers")
        if not isinstance(servers, list):
            raise ValueError("bad payload")
        keys = [str(item["key"]) for item in servers
                if isinstance(item, dict)
                and item.get("product") == "free"
                and item.get("enabled") is True
                and item.get("key")]
        _CATALOG_MEM[path] = {"at": now, "keys": keys}
        old_keys = (list(cached["keys"]) if cached
                    else list(mem["keys"]) if mem else None)
        # Файл переписываем, только если ключи изменились или его нет:
        # одинаковый каталог не должен каждые 5 минут будить винт.
        if old_keys != keys or not os.path.isfile(path):
            try:
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump({"at": now, "keys": keys}, f)
                os.replace(tmp, path)
            except OSError:
                pass
        return keys
    except Exception:
        if cached:
            return [str(k) for k in cached["keys"]]
        return list(SERVERS)


def ordered_keys(cache_dir=None):
    """Ключи каталога, отсортированные по нагрузке; без данных — в конце."""
    keys = catalog_keys(cache_dir)
    if not keys:
        return list(SERVERS)
    load = server_load()
    return sorted(keys, key=lambda k: (0, load[k]) if k in load else (1, 0))


# ---------------------------------------------------------------- browser fallback

def _browser_bases():
    local = os.environ.get("LOCALAPPDATA", os.path.expanduser(r"~\AppData\Local"))
    return [
        os.path.join(local, "Yandex", "YandexBrowser", "User Data"),
        os.path.join(local, "Yandex", "YandexBrowserBeta", "User Data"),
        os.path.join(local, "Google", "Chrome", "User Data"),
        os.path.join(local, "Chromium", "User Data"),
        os.path.join(local, "Microsoft", "Edge", "User Data"),
    ]


def browser_extension_dirs():
    """Папки Local Extension Settings только для расширения Bunny."""
    dirs = []
    for base in _browser_bases():
        if not os.path.isdir(base):
            continue
        for profile in glob.glob(os.path.join(base, "*")):
            candidate = os.path.join(profile, "Local Extension Settings", EXTENSION_ID)
            if os.path.isdir(candidate):
                dirs.append(candidate)
    return dirs


def read_browser_sessions():
    """Все найденные живые сессии из кэша браузеров (список dict)."""
    now = int(time.time() * 1000)
    found = []
    for directory in browser_extension_dirs():
        data = b""
        for pattern in ("*.ldb", "*.log"):
            for path in glob.glob(os.path.join(directory, pattern)):
                try:
                    with open(path, "rb") as f:
                        data += f.read()
                except OSError:
                    pass
        if not data:
            continue
        for marker in [m.start() for m in re.finditer(b"expiresAt", data)]:
            window = data[max(0, marker - 900):marker + 200]
            for match in re.finditer(rb"\{[^\x00]{20,900}?\}", window):
                try:
                    value = json.loads(match.group(0).decode("utf-8", "ignore"))
                except Exception:
                    continue
                if not isinstance(value, dict):
                    continue
                if not ("username" in value and "password" in value):
                    continue
                normalized = _normalize(value)
                if not normalized:
                    continue
                if normalized["expires_at"] <= now:
                    continue
                normalized["source"] = "browser"
                found.append(normalized)
    found.sort(key=lambda s: s["expires_at"], reverse=True)
    return found


# ---------------------------------------------------------------- manager

class SessionManager:
    """Кэширует сессию на сервер, обновляет по истечении, умеет fallback."""

    def __init__(self, install_id, log=None, allow_browser_cache=True):
        self.install_id = install_id
        self._log = log or (lambda message: None)
        self.allow_browser_cache = bool(allow_browser_cache)
        self._lock = threading.Lock()
        self._cache = {}          # server_key -> session
        self._key_locks = {}      # server_key -> Lock (single-flight)
        self._fetch_ts = {}       # server_key -> время последней удачной загрузки
        self._last_error = ""
        self._paused_until = 0.0  # до этого времени API не дёргаем (был 429)
        self._fail_until = {}     # server_key -> до какого времени не дёргать API

    @property
    def last_error(self):
        return self._last_error

    @property
    def paused_for(self):
        """Сколько секунд ещё действует пауза после 429 (0 — паузы нет)."""
        with self._lock:
            left = self._paused_until - time.time()
        return max(0, int(round(left)))

    def invalidate(self, server_key=None):
        with self._lock:
            if server_key is None:
                self._cache.clear()
            else:
                self._cache.pop(server_key, None)

    def _fresh(self, session):
        return bool(session) and session["expires_at"] - REFRESH_SKEW_MS > int(time.time() * 1000)

    def _key_lock(self, server_key):
        """Один замок на ключ сервера: сетевой запрос сессии делает один поток."""
        with self._lock:
            lock = self._key_locks.get(server_key)
            if lock is None:
                lock = threading.Lock()
                self._key_locks[server_key] = lock
            return lock

    def _cached_or_pause(self, server_key, force):
        """Свежая сессия или кэш во время паузы после 429; иначе None."""
        now = time.time()
        with self._lock:
            cached = self._cache.get(server_key)
            pause_left = self._paused_until - now
            fail_left = self._fail_until.get(server_key, 0.0) - now
        if pause_left > 0 and cached:
            self._log(f"api paused {int(pause_left)}s after 429: "
                      f"cached session for {server_key}")
            return cached
        if cached and not force and self._fresh(cached):
            return cached
        if fail_left > 0 and not force:
            raise SessionError(
                f"api unavailable for {server_key} ({int(fail_left)}s)")
        return None

    def get(self, server_key, force=False):
        """Возвращает сессию. force=True — игнорировать кэш, но не паузу после 429.

        После ответа 429 API молчит RATE_LIMIT_PAUSE_SEC секунд: в это время
        отдаём закэшированную сессию (даже подстаревшую), а не долбим сервер.

        Запросы «single-flight»: если десять потоков одновременно просят одну
        и ту же сессию, в API идёт один запрос, остальные ждут и берут результат.
        """
        cached = self._cached_or_pause(server_key, force)
        if cached is not None:
            return cached

        started = time.monotonic()
        with self._key_lock(server_key):
            # Пока ждали замок, соседний поток мог уже получить сессию.
            cached = self._cached_or_pause(server_key, force)
            if cached is not None:
                return cached
            if force:
                # force не должен превращаться в шторм: если сосед только что
                # обновил сессию, отдаём её вместо восьмого запроса подряд.
                with self._lock:
                    cached = self._cache.get(server_key)
                    fetched_at = self._fetch_ts.get(server_key, 0.0)
                if cached and fetched_at >= started:
                    return cached
            return self._fetch_session(server_key)

    def _fetch_session(self, server_key):
        now = time.time()
        with self._lock:
            pause_left = self._paused_until - now

        if pause_left > 0:
            # Пауза, а кэша нет: API нельзя, остаётся браузерный резерв.
            self._last_error = f"api paused {int(pause_left)}s after 429"
            self._log(f"{self._last_error} for {server_key}")
        else:
            # 1. API
            try:
                session = request_session(server_key, self.install_id)
                with self._lock:
                    self._cache[server_key] = session
                    self._fetch_ts[server_key] = time.monotonic()
                    self._paused_until = 0.0
                    self._fail_until.pop(server_key, None)
                self._last_error = ""
                return session
            except SessionError as e:
                self._last_error = str(e)
                self._log(f"api session failed for {server_key}: {e}")
                delay = 600.0 if "503" in str(e) or "unavailable" in str(e).lower() \
                    else 180.0
                with self._lock:
                    self._fail_until[server_key] = time.time() + delay
                    if _is_rate_limited(e):
                        self._paused_until = time.time() + RATE_LIMIT_PAUSE_SEC
                if _is_rate_limited(e):
                    self._log(f"api 429: пауза {int(RATE_LIMIT_PAUSE_SEC)} с "
                              f"перед следующим запросом сессии")

        # 2. Fallback: кэш браузера (только если резерв разрешён в настройках)
        if not self.allow_browser_cache:
            self._log(f"browser fallback disabled for {server_key}")
            raise SessionError(self._last_error or "session unavailable")

        try:
            for session in read_browser_sessions():
                # Берём только сессию именно этого сервера: запись без ключа
                # может принадлежать другому узлу, и трафик уйдёт не туда.
                if session.get("server_key") != server_key:
                    continue
                with self._lock:
                    self._cache[server_key] = session
                self._last_error = "api unavailable, used browser cache"
                self._log(f"browser fallback session for {server_key}")
                return session
        except Exception as e:
            self._log(f"browser fallback failed: {type(e).__name__}: {e}")

        raise SessionError(self._last_error or "session unavailable")

    def peek(self, server_key):
        """Возвращает свежую закэшированную сессию или None."""
        with self._lock:
            s = self._cache.get(server_key)
            return s if s and self._fresh(s) else None
