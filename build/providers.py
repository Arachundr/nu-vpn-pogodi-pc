"""Реестр провайдеров BunnySwitch.

Провайдер — источник upstream-прокси (host, port, login, pass). Мост умеет
держать несколько провайдеров одновременно и переключаться между ними
(failover), если текущий лёг.

Интерфейс провайдера:
    .title -> str
    .servers() -> [(key, title), ...]
    .get(key, force=False) -> {host, port, username, password, expires_at, source}
    .invalidate(key=None) -> None
Любой сбой -> ProviderError.

Только стандартная библиотека. Пароли не логируются.
"""

import hashlib
import json
import os
import re
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import bunny_api

CATALOG_URL = ("https://raw.githubusercontent.com/Arachundr/"
               "nu-vpn-pogodi-catalog/master/servers.json")
CATALOG_TIMEOUT = 8
CATALOG_TTL = 1800            # 30 минут — и в памяти, и на диске
CATALOG_RETRY_PAUSE = 60      # не чаще раза в минуту, если каталога и кэша нет

DEFAULT_PROVIDERS = {
    "unified": {
        "type": "unified",
        "title": "Общий каталог",
        "enabled": True,
        "url": CATALOG_URL,
        "timeout": CATALOG_TIMEOUT,
        "cache_ttl": CATALOG_TTL,
    },
    "bunny": {
        "type": "bunny",
        "title": "Bunny VPN",
        "enabled": True,
    },
    "dp": {
        "type": "json_config",
        "title": "Dark-Proxy",
        "enabled": True,
        "url": "https://token.dark-proxy.ru/pphakoegbpaabllnkbjadgpjckkbgdkp.php",
        "key": "auto",
        "session_ttl": 180,
    },
    "censor": {
        "type": "censor",
        "title": "Censor Tracker",
        "enabled": True,
        "session_ttl": 600,
        "list_ttl": 900,
        "connect_timeout": 10,
        # Релеи Censor отвечают 403 на CONNECT к любому порту, кроме 443.
        # Без этого мост долбит их впустую и забивает лог.
        "allow_ports": [443],
        "limits": "Общий бесплатный пул, релеи в РФ, выход ЕС, ~700 мс дозвон",
    },
}
DEFAULT_FAILOVER = ["unified", "bunny", "dp", "browsec", "censor"]

JSON_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
JSON_TIMEOUT = 8
JSON_TTL_DEFAULT = 180

_SSL = ssl.create_default_context()
_URI_RE = re.compile(r"^(?:(?P<user>[^:@/\s]+):(?P<pwd>[^@/\s]*)@)?"
                     r"(?P<host>[^:@/\s]+):(?P<port>\d+)$")


class ProviderError(Exception):
    """Провайдер не смог отдать сессию."""


def _pick(data, *names):
    for name in names:
        value = data.get(name)
        if value not in (None, ""):
            return value
    return None


def _parse_uri(text):
    """'login:pass@host:port' -> dict или None."""
    if not isinstance(text, str):
        return None
    match = _URI_RE.match(text.strip())
    if not match:
        return None
    host = match.group("host")
    port = match.group("port")
    user = match.group("user") or ""
    pwd = match.group("pwd") or ""
    if user and not pwd:
        # 'login@host:port' — пароль пустой, такой узел бесполезен
        return None
    return {
        "host": host,
        "port": int(port),
        "username": user,
        "password": pwd,
    }


# ---------------------------------------------------------------- base

class Provider:
    """Базовый класс провайдера: общий «паспорт» возможностей.

    Паспорт описывает, что умеет провайдер, не зная деталей его API:
    как соединяться (scheme), нужна ли авторизация (auth), откуда берутся
    узлы (source), как часто ротировать сессию (rotate), какие порты
    допустимы (allow_ports), какой таймаут дозвона (connect_timeout).

    Любой ключ паспорта можно переопределить в settings.json — значения
    читает apply_passport(), битые значения не роняют инициализацию.
    """

    type = None
    scheme = "http"
    auth = "basic"            # basic|none|query
    source = "remote_json"    # remote_json|api|local_store|manual
    rotate = "per_request"    # per_request|per_session
    allow_ports = None        # None = любые порты, иначе список int
    connect_timeout = 8.0
    health_url = "https://api.ipify.org"
    limits = ""
    via = ""                  # ключ провайдера-«носителя»: дозвон через него
    session_ttl = JSON_TTL_DEFAULT

    _PASSPORT_LOWER = ("scheme", "auth", "source", "rotate")
    _PASSPORT_TEXT = ("health_url", "limits", "via")

    def __init__(self, name, config, install_id=None, log=None):
        self.name = str(name)
        self.config = config if isinstance(config, dict) else {}
        self.log = log or (lambda message: None)
        self.title = str(self.config.get("title") or self.type or self.name)
        self.enabled = bool(self.config.get("enabled", True))
        self.apply_passport(self.config)

    # -- паспорт
    def apply_passport(self, cfg):
        """Переопределяет class-атрибуты паспорта значениями из settings.json."""
        if not isinstance(cfg, dict):
            return

        for field in self._PASSPORT_LOWER:
            if field not in cfg:
                continue
            value = cfg.get(field)
            if value in (None, ""):
                continue
            if not isinstance(value, str):
                self._passport_warn(field, value, "ожидалась строка")
                continue
            setattr(self, field, value.strip().lower())

        for field in self._PASSPORT_TEXT:
            if field not in cfg:
                continue
            value = cfg.get(field)
            if value in (None, ""):
                continue
            if not isinstance(value, str):
                self._passport_warn(field, value, "ожидалась строка")
                continue
            setattr(self, field, value.strip())

        if "allow_ports" in cfg:
            raw = cfg.get("allow_ports")
            if raw is None:
                self.allow_ports = None
            elif isinstance(raw, (list, tuple)):
                ports = []
                bad = False
                for item in raw:
                    try:
                        port = int(item)
                    except (TypeError, ValueError):
                        bad = True
                        break
                    if not 0 < port < 65536:
                        bad = True
                        break
                    ports.append(port)
                if bad:
                    self._passport_warn("allow_ports", raw, "битый список портов")
                elif ports:
                    self.allow_ports = ports
                else:
                    self.allow_ports = None
            else:
                self._passport_warn("allow_ports", raw, "ожидался список портов")

        if "connect_timeout" in cfg:
            value = cfg.get("connect_timeout")
            if value not in (None, ""):
                try:
                    timeout = float(value)
                except (TypeError, ValueError):
                    timeout = 0.0
                if timeout > 0:
                    self.connect_timeout = timeout
                else:
                    self._passport_warn("connect_timeout", value, "ожидалось число > 0")

        if "session_ttl" in cfg:
            value = cfg.get("session_ttl")
            if value not in (None, ""):
                try:
                    ttl = int(value)
                except (TypeError, ValueError):
                    ttl = 0
                if ttl > 0:
                    self.session_ttl = ttl
                else:
                    self._passport_warn("session_ttl", value, "ожидалось целое > 0")

    def _passport_warn(self, field, value, reason):
        try:
            self.log(f"provider {self.name}: паспорт {field}={value!r}: {reason}, "
                     f"оставлен дефолт {getattr(self, field, None)!r}")
        except Exception:
            pass

    # -- интерфейс провайдера
    def servers(self):
        raise NotImplementedError

    def get(self, key=None, force=False):
        raise NotImplementedError

    def peek(self, key=None):
        raise NotImplementedError

    def invalidate(self, key=None):
        raise NotImplementedError

    def selftest(self, extra_ports=(80,)):
        """Локальные проверки без обращения к сети к цели: список чеков."""
        checks = []

        def add(name, ok, detail=""):
            checks.append({"provider": self.name, "check": name,
                           "ok": bool(ok), "detail": str(detail)})

        add("passport", True, passport(self))

        keys = []
        try:
            keys = [key for key, _title in self.servers()]
        except Exception as e:
            add("servers", False, f"{type(e).__name__}: {e}")
        else:
            add("servers", bool(keys), f"серверов {len(keys)}")

        session = None
        if keys:
            try:
                session = self.get(keys[0], force=False)
            except Exception as e:
                add("session", False, f"{type(e).__name__}: {e}")
            else:
                add("session", True,
                    f"{session.get('host')}:{session.get('port')}")
        if session:
            ports = list(extra_ports) + [session.get("port")]
            for port in ports:
                if port in (None, ""):
                    continue
                try:
                    allowed = port_allowed(self, port)
                except Exception as e:
                    add(f"port {port}", False, f"{type(e).__name__}: {e}")
                else:
                    add(f"port {port}", allowed,
                        "разрешён" if allowed else "запрещён паспортом")
        return checks


# ---------------------------------------------------------------- bunny


class BunnyProvider(Provider):
    """Тонкая обёртка над bunny_api.SessionManager."""

    type = "bunny"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        allow_cache = self.config.get("allow_browser_cache", True)
        self.allow_browser_cache = bool(allow_cache)
        self._manager = bunny_api.SessionManager(
            install_id, log=log, allow_browser_cache=self.allow_browser_cache)

    def servers(self):
        try:
            keys = bunny_api.ordered_keys(None)
        except Exception:
            keys = bunny_api.SERVERS
        return [(key, bunny_api.SERVER_TITLES.get(key, key)) for key in keys]

    def get(self, key, force=False):
        try:
            return self._manager.get(key, force=force)
        except bunny_api.SessionError as e:
            raise ProviderError(str(e))

    def invalidate(self, key=None):
        # Во время паузы после 429 закэшированная сессия ещё рабочая:
        # не выбрасываем её, иначе пауза останется без резерва.
        if self._manager.paused_for:
            return
        self._manager.invalidate(key)

    def peek(self, key=None):
        return self._manager.peek(key or getattr(self, "key", None))


# ---------------------------------------------------------------- json_config


class JsonConfigProvider(Provider):
    """Один HTTP-конфиг со списком прокси: каждый запрос — новый узел."""

    type = "json_config"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        self.url = self.config.get("url") or ""
        self.key = str(self.config.get("key") or "auto")
        try:
            ttl = int(self.config.get("session_ttl") or JSON_TTL_DEFAULT)
        except (TypeError, ValueError):
            ttl = JSON_TTL_DEFAULT
        if ttl <= 0:
            ttl = JSON_TTL_DEFAULT
        self.session_ttl = ttl
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._get_lock = threading.Lock()  # single-flight: один сетевой запрос
        self._cache = None          # (expires_ts, session)
        self._cache_key = ""
        self._fail = None

    def servers(self):
        return [(self.key, "Авто-пул")]

    def invalidate(self, key=None):
        with self._lock:
            self._cache = None
            self._cache_key = ""
            self._fail = None

    def _fetch(self):
        if not self.url:
            raise ProviderError("json_config: url not configured")
        request = urllib.request.Request(self.url, headers={"User-Agent": JSON_UA})
        try:
            with urllib.request.urlopen(request, timeout=JSON_TIMEOUT, context=_SSL) as resp:
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raise ProviderError(f"json_config http {e.code}")
        except Exception as e:
            raise ProviderError(f"json_config {type(e).__name__}: {e}")
        try:
            return json.loads(body)
        except ValueError:
            raise ProviderError("json_config bad json")

    def _parse(self, data):
        """Плоский {host,port,login,pass} или {servers: {name: 'login:pass@host:port'}}."""
        if not isinstance(data, dict):
            raise ProviderError("json_config unexpected payload")

        candidates = []
        servers = data.get("servers")
        if isinstance(servers, dict):
            candidates = list(servers.values())
        elif isinstance(servers, list):
            candidates = list(servers)

        for item in candidates:
            if isinstance(item, str):
                parsed = _parse_uri(item)
                if parsed:
                    return parsed
            elif isinstance(item, dict):
                host = _pick(item, "host", "ip", "addr")
                port = _pick(item, "port")
                user = _pick(item, "login", "username", "user")
                pwd = _pick(item, "pass", "password")
                if host and port and user and pwd:
                    try:
                        port_int = int(port)
                    except (TypeError, ValueError):
                        continue
                    return {"host": str(host), "port": port_int,
                            "username": str(user), "password": str(pwd)}
                if host and port:
                    try:
                        port_int = int(port)
                    except (TypeError, ValueError):
                        continue
                    return {"host": str(host), "port": port_int,
                            "username": "", "password": ""}

        host = _pick(data, "host", "ip", "addr")
        port = _pick(data, "port")
        user = _pick(data, "login", "username", "user")
        pwd = _pick(data, "pass", "password")
        if host and port and user and pwd:
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                raise ProviderError("json_config bad port")
            return {"host": str(host), "port": port_int,
                    "username": str(user), "password": str(pwd)}
        raise ProviderError("json_config has no usable proxy")

    def get(self, key=None, force=False):
        """Single-flight: параллельные потоки получают один сетевой запрос."""
        cached = self._peek_or_fail(force)
        if cached is not None:
            return cached
        with self._get_lock:
            cached = self._peek_or_fail(force)
            if cached is not None:
                return cached
            return self._fetch_session(key)

    def _peek_or_fail(self, force):
        now = time.time()
        with self._lock:
            if self._fail and now < self._fail[0]:
                raise ProviderError(self._fail[1])
            cached = self._cache
        if cached and not force and now < cached[0]:
            return dict(cached[1])
        return None

    def _fetch_session(self, key):
        now = time.time()
        try:
            parsed = self._parse(self._fetch())
        except Exception as e:
            with self._lock:
                self._fail = (time.time() + 15, str(e))
            raise

        with self._lock:
            self._fail = None
        expires_at = int((now + self.session_ttl) * 1000)
        session = {
            "host": parsed["host"],
            "port": int(parsed["port"]),
            "username": parsed["username"],
            "password": parsed["password"],
            "expires_at": expires_at,
            "source": "json_config",
        }
        with self._lock:
            self._cache = (now + self.session_ttl, session)
            self._cache_key = str(key or self.key)
        return dict(session)

    def peek(self, key=None):
        """Возвращает закэшированную сессию, если свежая, иначе None."""
        now = time.time()
        with self._lock:
            cached = self._cache
        if cached and now < cached[0]:
            return dict(cached[1])
        return None


# ---------------------------------------------------------------- browsec

BROWSEC_API_URLS = [
    "https://e4.bmtr.org/api/v1",
    "https://e5.bmtr.org/api/v1",
    "https://dikpnngjfcoep.cloudfront.net/api/v1",
]

# Бесплатные страны Browsec (premium требует логин/пароль аккаунта).
BROWSEC_COUNTRY_TITLES = {
    "lv": "Browsec Латвия",
    "lt": "Browsec Литва",
    "de": "Browsec Германия",
    "nl": "Browsec Нидерланды",
    "uk": "Browsec Британия",
    "us": "Browsec США",
    "sg": "Browsec Сингапур",
}
BROWSEC_DEFAULT_COUNTRIES = ["lv", "lt", "de", "nl", "uk", "us", "sg"]


class BrowsecProvider(Provider):
    """Browsec: список узлов из /api/v1/servers, узлы — HTTPS-прокси без авторизации.

    `cid` (client id) Browsec ждёт в виде `local-<sha256>`; если в конфиге его нет,
    он выводится из install_id — так же, как это делает само расширение.
    """

    type = "browsec"
    scheme = "https"
    auth = "none"
    source = "api"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        cfg = self.config
        cid = str(cfg.get("cid") or "").strip()
        if not cid:
            seed = str(install_id or name)
            cid = "local-" + hashlib.sha256(seed.encode()).hexdigest()
        self.cid = cid
        urls = cfg.get("urls")
        if isinstance(urls, str):
            urls = [urls]
        self.urls = [u.rstrip("/") for u in (urls or BROWSEC_API_URLS)
                     if isinstance(u, str) and u]
        self.default_country = str(cfg.get("country") or "lv").lower()
        # Белый список стран: в GUI и в переключении видны только они.
        # Пусто/нет ключа — отдаём весь бесплатный пул Browsec.
        only = cfg.get("countries")
        if isinstance(only, str):
            only = [only]
        self.only = {str(c).lower() for c in only} if isinstance(only, list) else set()
        # Узлы Browsec душат всплески: долгий таймаут только копит висяки,
        # поэтому дозвон короткий, а решение «уходить дальше» принимает мост.
        try:
            self.connect_timeout = float(cfg.get("connect_timeout") or 8)
        except (TypeError, ValueError):
            self.connect_timeout = 8.0
        if self.connect_timeout <= 0:
            self.connect_timeout = 8.0
        try:
            ttl = int(cfg.get("session_ttl") or JSON_TTL_DEFAULT)
        except (TypeError, ValueError):
            ttl = JSON_TTL_DEFAULT
        self.session_ttl = ttl if ttl > 0 else JSON_TTL_DEFAULT
        try:
            list_ttl = int(cfg.get("list_ttl") or 900)
        except (TypeError, ValueError):
            list_ttl = 900
        self.list_ttl = list_ttl if list_ttl > 0 else 900
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._pool_lock = threading.Lock()  # single-flight для списка стран
        self._pool = {}          # country -> [(host, port), ...]
        self._pool_ts = 0.0
        self._pool_error = None  # (until_ts, message)
        self._cache = {}         # country -> (expires_ts, session)
        self._cursor = {}        # country -> следующий индекс узла
        self._fail = None        # (until_ts, message)

    # -- список стран
    def servers(self):
        with self._lock:
            codes = list(self._pool) or list(BROWSEC_DEFAULT_COUNTRIES)
        if self.only:
            codes = [c for c in codes if c in self.only]
        order = {c: i for i, c in enumerate(BROWSEC_DEFAULT_COUNTRIES)}
        codes.sort(key=lambda c: (order.get(c, 99), c))
        return [(c, BROWSEC_COUNTRY_TITLES.get(c, c.upper())) for c in codes]

    def invalidate(self, key=None):
        with self._lock:
            self._fail = None
            if key is None:
                self._cache.clear()
            else:
                self._cache.pop(str(key).lower(), None)

    def _refresh_pool(self):
        now = time.time()
        with self._lock:
            if self._pool and now - self._pool_ts < self.list_ttl:
                return dict(self._pool)
            if self._pool_error and now < self._pool_error[0]:
                raise ProviderError(self._pool_error[1])

        # Single-flight: список стран грузит один поток, остальные ждут его
        # результат. Раньше после рестарта моста в API уходило до шести
        # параллельных запросов (и это давало 429).
        with self._pool_lock:
            now = time.time()
            with self._lock:
                if self._pool and now - self._pool_ts < self.list_ttl:
                    return dict(self._pool)
                if self._pool_error and now < self._pool_error[0]:
                    raise ProviderError(self._pool_error[1])

            last = "browsec: no api urls"
            for base in self.urls:
                url = f"{base}/servers?stdomains=1&cid={urllib.parse.quote(self.cid)}"
                request = urllib.request.Request(url, headers={
                    "User-Agent": JSON_UA,
                    "Cache-Control": "no-cache, no-store, must-revalidate",
                    "Pragma": "no-cache",
                })
                try:
                    with urllib.request.urlopen(request, timeout=JSON_TIMEOUT,
                                                context=_SSL) as resp:
                        data = json.loads(resp.read().decode("utf-8", "replace"))
                except Exception as e:
                    last = f"browsec {base}: {type(e).__name__}"
                    continue

                countries = data.get("countries") if isinstance(data, dict) else None
                if not isinstance(countries, dict):
                    last = "browsec bad payload"
                    continue
                pool = {}
                for code, info in countries.items():
                    if not isinstance(info, dict):
                        continue
                    nodes = []
                    for item in (info.get("servers") or []):
                        if not isinstance(item, dict):
                            continue
                        host = item.get("host")
                        port = item.get("port")
                        if not host or not port:
                            continue
                        try:
                            nodes.append((str(host), int(port)))
                        except (TypeError, ValueError):
                            continue
                    if nodes:
                        pool[str(code).lower()] = nodes
                if not pool:
                    last = "browsec no free servers"
                    continue
                with self._lock:
                    self._pool = pool
                    self._pool_ts = now
                    self._pool_error = None
                self._log(f"browsec: стран в пуле {len(pool)} ({base})")
                return dict(pool)

            with self._lock:
                self._pool_error = (time.time() + 15, last)
            raise ProviderError(last)

    def get(self, key=None, force=False):
        code = str(key or self.default_country).lower()
        if self.only and code not in self.only:
            raise ProviderError(f"browsec: страна '{code}' не включена в конфиге")
        now = time.time()
        with self._lock:
            if self._fail and now < self._fail[0]:
                raise ProviderError(self._fail[1])
            cached = self._cache.get(code)
        if cached and not force and now < cached[0]:
            return dict(cached[1])

        pool = self._refresh_pool()
        nodes = pool.get(code)
        if not nodes:
            raise ProviderError(f"browsec: нет узлов для '{code}'")

        with self._lock:
            index = self._cursor.get(code, 0) % len(nodes)
            self._cursor[code] = index + 1
        host, port = nodes[index]
        session = {
            "host": host,
            "port": int(port),
            "username": "",
            "password": "",
            "scheme": "https",
            "expires_at": int((now + self.session_ttl) * 1000),
            "source": f"browsec:{code}",
        }
        with self._lock:
            self._cache[code] = (now + self.session_ttl, session)
        return dict(session)

    def peek(self, key=None):
        code = str(key or self.default_country).lower()
        now = time.time()
        with self._lock:
            cached = self._cache.get(code)
        if cached and now < cached[0]:
            return dict(cached[1])
        return None


# ---------------------------------------------------------------- censor

CENSOR_LIST_URLS = [
    "https://cozyquokka.net/api/proxy-list/",
]

# Сколько секунд держим «релей не отвечает», прежде чем пробовать снова.
CENSOR_FAIL_PAUSE = 15


class CensorProvider(Provider):
    """Censor Tracker: публичный список релеев, узлы — TLS-прокси без авторизации.

    Расширение Censor Tracker ставить не нужно: список прокси публичный, его
    получает и само расширение. Ответ — JSON-массив записей
    {name, server, port, pingHost, pingPort, weight, active}; рабочими считаем
    active == true и weight > 0.

    Список кэшируется на list_ttl секунд (по умолчанию 900): API отдаёт его без
    кэш-заголовков. Сессия кэшируется отдельно на каждое релево имя, поэтому
    страница и её подзапросы идут через один и тот же узел.
    """

    type = "censor"
    scheme = "https"
    auth = "none"
    source = "remote_json"
    rotate = "per_session"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        cfg = self.config
        urls = cfg.get("urls")
        if isinstance(urls, str):
            urls = [urls]
        self.urls = [u.rstrip("/") for u in (urls or CENSOR_LIST_URLS)
                     if isinstance(u, str) and u]
        self.default_node = str(cfg.get("node") or "").strip()
        try:
            self.list_ttl = int(cfg.get("list_ttl") or 900)
        except (TypeError, ValueError):
            self.list_ttl = 900
        if self.list_ttl <= 0:
            self.list_ttl = 900
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._pool_lock = threading.Lock()   # single-flight для списка релеев
        self._pool = {}                      # name -> (host, port)
        self._pool_ts = 0.0
        self._pool_error = None              # (until_ts, message)
        self._cache = {}                     # name -> (expires_ts, session)

    # -- список релеев
    def servers(self):
        """Имена рабочих релеев. Список грузится один раз и живёт list_ttl.

        Сеть здесь — только при первом обращении (иначе GUI не смог бы
        переключиться на провайдера, у которого ещё нет ни одной строки).
        Ошибку не поднимаем: GUI показывает пустой список, а мост напишет
        причину в лог.
        """
        self._ensure_pool()
        with self._lock:
            names = list(self._pool.keys())
        return [(key, self._title(key)) for key in names]

    @staticmethod
    def _title(key):
        return "CT · " + str(key)

    def _ensure_pool(self):
        now = time.time()
        with self._lock:
            if self._pool and now - self._pool_ts < self.list_ttl:
                return
            if self._pool_error and now < self._pool_error[0]:
                return
        try:
            self._refresh_pool()
        except Exception as e:
            self._log(f"censor: список релеев недоступен: {type(e).__name__}: {e}")

    def _refresh_pool(self):
        with self._pool_lock:
            now = time.time()
            with self._lock:
                if self._pool and now - self._pool_ts < self.list_ttl:
                    return
                if self._pool_error and now < self._pool_error[0]:
                    raise ProviderError(self._pool_error[1])

            last = "censor: no list urls"
            for base in self.urls:
                url = f"{base}/" if not base.endswith("/") else base
                request = urllib.request.Request(url, headers={
                    "User-Agent": JSON_UA,
                    "Cache-Control": "no-cache, no-store, must-revalidate",
                    "Pragma": "no-cache",
                })
                try:
                    with urllib.request.urlopen(request, timeout=JSON_TIMEOUT,
                                                context=_SSL) as resp:
                        data = json.loads(resp.read().decode("utf-8", "replace"))
                except Exception as e:
                    last = f"censor {base}: {type(e).__name__}"
                    continue

                pool = self._parse_pool(data)
                if not pool:
                    last = "censor: нет рабочих релеев"
                    continue
                with self._lock:
                    self._pool = pool
                    self._pool_ts = now
                    self._pool_error = None
                self._log(f"censor: релеев в пуле {len(pool)} ({base})")
                return

            with self._lock:
                self._pool_error = (time.time() + CENSOR_FAIL_PAUSE, last)
            raise ProviderError(last)

    @staticmethod
    def _parse_pool(data):
        """JSON-массив записей -> {name: (host, port)} только для рабочих."""
        if not isinstance(data, list):
            return {}
        pool = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            if not item.get("active"):
                continue
            try:
                weight = float(item.get("weight") or 0)
            except (TypeError, ValueError):
                continue
            if weight <= 0:
                continue
            host = _pick(item, "server", "host")
            port = _pick(item, "port")
            if not host or not port:
                continue
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                continue
            if not 0 < port_int < 65536:
                continue
            key = str(_pick(item, "name", "key") or f"{host}:{port_int}")
            pool[key] = (str(host), port_int)
        return pool

    # -- сессии
    def invalidate(self, key=None):
        with self._lock:
            if key is None:
                self._cache.clear()
            else:
                self._cache.pop(str(key), None)

    def _node(self, key):
        name = str(key or self.default_node or "").strip()
        with self._lock:
            pool = dict(self._pool)
        if not pool:
            self._refresh_pool()
            with self._lock:
                pool = dict(self._pool)
        if not pool:
            raise ProviderError("censor: нет рабочих релеев")
        if name and name in pool:
            return name, pool[name]
        # Пустой или неизвестный ключ — берём первый рабочий: так health-check
        # моста не падает, пока пользователь не выбрал релей вручную.
        first = next(iter(pool))
        return first, pool[first]

    def get(self, key=None, force=False):
        now = time.time()
        name, endpoint = self._node(key)
        with self._lock:
            cached = self._cache.get(name)
        if cached and not force and now < cached[0]:
            return dict(cached[1])

        host, port = endpoint
        session = {
            "host": host,
            "port": int(port),
            "username": "",
            "password": "",
            "scheme": "https",
            "expires_at": int((now + self.session_ttl) * 1000),
            "source": f"censor:{name}",
        }
        with self._lock:
            self._cache[name] = (now + self.session_ttl, session)
        return dict(session)

    def peek(self, key=None):
        name = str(key or self.default_node or "").strip()
        now = time.time()
        with self._lock:
            cached = self._cache.get(name)
        if cached and now < cached[0]:
            return dict(cached[1])
        return None


# ---------------------------------------------------------------- unified

# Источники, узлы которых работают только как HTTPS-прокси на 443.
UNIFIED_HTTPS_ONLY = ("browsec", "censor")


class UnifiedProvider(Provider):
    """Единый пул узлов из общего каталога (servers.json).

    Каталог — плоский список узлов с полями id, source, key, label, scheme,
    host, port, needs_auth, exit_ip, ping_ms, status. Берём только status==ok
    и сортируем по ping_ms (null — в конце). Сессии для bunny/dp берутся у
    существующих провайдеров по key, censor/browsec — прямо из каталога.

    Сеть не роняет мост: при сбое подставляется дисковый кэш, а если нет и
    его — servers() просто пуст, get() бросает ProviderError (мост уйдёт на
    провайдерный failover). Секреты не логируются.
    """

    type = "unified"
    scheme = "http"
    auth = "none"
    source = "catalog"
    rotate = "per_session"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        cfg = self.config
        self.url = str(cfg.get("url") or CATALOG_URL)
        try:
            self.timeout = float(cfg.get("timeout") or CATALOG_TIMEOUT)
        except (TypeError, ValueError):
            self.timeout = float(CATALOG_TIMEOUT)
        if self.timeout <= 0:
            self.timeout = float(CATALOG_TIMEOUT)
        try:
            self.cache_ttl = int(cfg.get("cache_ttl") or CATALOG_TTL)
        except (TypeError, ValueError):
            self.cache_ttl = CATALOG_TTL
        if self.cache_ttl <= 0:
            self.cache_ttl = CATALOG_TTL
        try:
            ttl = int(cfg.get("session_ttl") or JSON_TTL_DEFAULT)
        except (TypeError, ValueError):
            ttl = JSON_TTL_DEFAULT
        self.session_ttl = ttl if ttl > 0 else JSON_TTL_DEFAULT
        self.cache_path = str(cfg.get("cache_path") or os.path.join(
            tempfile.gettempdir(), "nuvpn-unified-catalog.json"))
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._fetch_lock = threading.Lock()
        self._entries = {}       # id -> entry (только ok)
        self._order = []         # id по возрастанию ping_ms
        self._ts = 0.0
        self._retry_at = 0.0
        self._cache = {}         # id -> (expires_ts, session)
        self._registry = {}

    def bind(self, registry):
        """Подключает реестр, чтобы брать сессии bunny/dp у их провайдеров."""
        self._registry = dict(registry or {})

    def _delegate(self, source):
        for name, provider in self._registry.items():
            if provider is self:
                continue
            if name == source and getattr(provider, "type", None) != self.type:
                return provider
        wanted = {"bunny": "bunny", "dp": "json_config"}.get(source)
        if not wanted:
            return None
        for provider in self._registry.values():
            if provider is not self and getattr(provider, "type", None) == wanted:
                return provider
        return None

    # -- каталог
    def _http_catalog(self):
        request = urllib.request.Request(self.url, headers={"User-Agent": JSON_UA})
        with urllib.request.urlopen(request, timeout=self.timeout,
                                    context=_SSL) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    def _read_cache(self):
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and data.get("servers") else None

    def _write_cache(self, data):
        tmp = self.cache_path + ".tmp"
        try:
            parent = os.path.dirname(self.cache_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, self.cache_path)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass

    def _parse_catalog(self, data):
        servers = data.get("servers") if isinstance(data, dict) else data
        if not isinstance(servers, list):
            raise ProviderError("unified: bad catalog")
        entries = {}
        for item in servers:
            if not isinstance(item, dict) or item.get("status") != "ok":
                continue
            source = str(item.get("source") or "").strip().lower()
            key = str(item.get("key") or "").strip()
            ident = str(item.get("id") or (f"{source}:{key}" if source else ""))
            host = item.get("host")
            port = item.get("port")
            if not ident or not source or not host or not port:
                continue
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                continue
            if not 0 < port_int < 65536:
                continue
            ping = item.get("ping_ms")
            try:
                ping = int(ping) if ping is not None else None
            except (TypeError, ValueError):
                ping = None
            entries[ident] = {
                "id": ident,
                "source": source,
                "key": key or ident,
                "label": str(item.get("label") or ident),
                "scheme": str(item.get("scheme") or "http").lower(),
                "host": str(host),
                "port": port_int,
                "needs_auth": bool(item.get("needs_auth")),
                "ping_ms": ping,
            }
        return entries

    def _load(self, force=False):
        now = time.time()
        with self._lock:
            if self._entries and not force and now - self._ts < self.cache_ttl:
                return
            if not self._entries and now < self._retry_at:
                return
        with self._fetch_lock:
            now = time.time()
            with self._lock:
                if self._entries and not force and now - self._ts < self.cache_ttl:
                    return
                if not self._entries and now < self._retry_at:
                    return

            fresh = False
            try:
                data = self._http_catalog()
                fresh = True
            except Exception as e:
                self._log(f"unified: каталог недоступен: {type(e).__name__}: {e}")
                data = self._read_cache()

            entries = {}
            if data is not None:
                try:
                    entries = self._parse_catalog(data)
                except Exception as e:
                    self._log(f"unified: битый каталог: {type(e).__name__}: {e}")
                    data = self._read_cache()
                    if data is not None:
                        try:
                            entries = self._parse_catalog(data)
                        except Exception:
                            entries = {}

            if not entries:
                with self._lock:
                    self._retry_at = time.time() + CATALOG_RETRY_PAUSE
                return

            order = sorted(
                entries,
                key=lambda ident: (entries[ident]["ping_ms"] is None,
                                   entries[ident]["ping_ms"] or 0, ident))
            with self._lock:
                self._entries = entries
                self._order = order
                self._ts = time.time()
                self._retry_at = 0.0
            if fresh:
                self._write_cache(data)
            self._log(f"unified: узлов в пуле {len(entries)} "
                      f"({'сеть' if fresh else 'кэш'})")

    def _ensure(self):
        try:
            self._load()
        except Exception as e:
            self._log(f"unified: загрузка каталога упала: {type(e).__name__}: {e}")

    def servers(self):
        self._ensure()
        with self._lock:
            order = list(self._order)
            entries = dict(self._entries)
        return [(ident, entries[ident]["label"]) for ident in order]

    def entry(self, key=None):
        self._ensure()
        with self._lock:
            item = self._entries.get(str(key or ""))
        return dict(item) if item else None

    def candidates(self, limit=3, exclude=None):
        """Ближайшие узлы пула по ping_ms (для /bunny-bridge-status)."""
        self._ensure()
        skip = set(exclude or [])
        with self._lock:
            order = list(self._order)
            entries = dict(self._entries)
        out = []
        for ident in order:
            if ident in skip:
                continue
            item = entries[ident]
            out.append({"id": ident, "label": item["label"],
                        "source": item["source"], "ping_ms": item["ping_ms"]})
            if len(out) >= limit:
                break
        return out

    def node_allow_ports(self, key=None):
        """Порт-политика конкретного узла: censor/browsec — только 443."""
        item = self.entry(key)
        if item and item["source"] in UNIFIED_HTTPS_ONLY:
            return [443]
        return None

    # -- сессии
    def _build_session(self, item, force=False):
        source = item["source"]
        if source in ("bunny", "dp"):
            delegate = self._delegate(source)
            if delegate is None:
                raise ProviderError(f"unified: провайдер {source} не подключён")
            session = dict(delegate.get(item["key"], force=force))
        else:
            now = time.time()
            session = {
                "host": item["host"],
                "port": item["port"],
                "username": "",
                "password": "",
                "scheme": item["scheme"] or "https",
                "expires_at": int((now + self.session_ttl) * 1000),
            }
        session["source"] = item["id"]
        session.setdefault("scheme", item["scheme"])
        return session

    def get(self, key=None, force=False):
        self._ensure()
        ident = str(key or "")
        now = time.time()
        with self._lock:
            item = self._entries.get(ident)
            cached = self._cache.get(ident)
        if item is None:
            raise ProviderError(f"unified: узел {ident!r} недоступен")
        if cached and not force and now < cached[0]:
            return dict(cached[1])
        session = self._build_session(item, force=force)
        with self._lock:
            self._cache[ident] = (now + self.session_ttl, session)
        return dict(session)

    def peek(self, key=None):
        ident = str(key or "")
        now = time.time()
        with self._lock:
            cached = self._cache.get(ident)
        if cached and now < cached[0]:
            return dict(cached[1])
        return None

    def invalidate(self, key=None):
        with self._lock:
            if key is None:
                self._cache.clear()
            else:
                self._cache.pop(str(key), None)
            item = self._entries.get(str(key or ""))
        if item and item["source"] in ("bunny", "dp"):
            delegate = self._delegate(item["source"])
            if delegate is not None:
                try:
                    delegate.invalidate(item["key"])
                except Exception:
                    pass


# ---------------------------------------------------------------- passport


def port_allowed(provider, port):
    """Разрешён ли порт паспортом провайдера. None = любые порты."""
    allowed = getattr(provider, "allow_ports", None)
    if allowed is None:
        return True
    try:
        target = int(port)
    except (TypeError, ValueError):
        return False
    if isinstance(allowed, (int, str)):
        allowed = [allowed]
    for item in allowed:
        try:
            if target == int(item):
                return True
        except (TypeError, ValueError):
            continue
    return False


def passport(provider):
    """Поля паспорта провайдера для статуса/диагностики (без секретов)."""
    scheme = str(getattr(provider, "scheme", "http") or "http").lower()
    allow_ports = getattr(provider, "allow_ports", None)
    if allow_ports is not None:
        try:
            allow_ports = [int(item) for item in allow_ports]
        except (TypeError, ValueError):
            allow_ports = None
    try:
        connect_timeout = float(getattr(provider, "connect_timeout", 8.0))
    except (TypeError, ValueError):
        connect_timeout = 8.0
    return {
        "scheme": scheme,
        "allow_ports": allow_ports,
        "limits": str(getattr(provider, "limits", "") or ""),
        "source": str(getattr(provider, "source", "") or ""),
        "auth": str(getattr(provider, "auth", "") or ""),
        "rotate": str(getattr(provider, "rotate", "") or ""),
        "connect_timeout": connect_timeout,
        "health_url": str(getattr(provider, "health_url", "") or ""),
        "via": str(getattr(provider, "via", "") or ""),
    }


def selftest_all(settings, install_id, names=None, log=print):
    """Прогоняет selftest() по включённым (или указанным) провайдерам."""
    emit = log or (lambda message: None)
    registry, _normalized = build_registry(settings, install_id, emit)
    wanted = None
    if names:
        wanted = [str(name) for name in names]

    report = []
    for name, provider in registry.items():
        if wanted is not None and name not in wanted:
            continue
        if wanted is None and not getattr(provider, "enabled", True):
            continue
        try:
            checks = provider.selftest()
        except Exception as e:
            report.append({"provider": name, "check": "selftest", "ok": False,
                           "detail": f"{type(e).__name__}: {e}"})
            continue
        for check in checks or []:
            report.append(dict(check))
    return report


# ---------------------------------------------------------------- registry

_TYPES = {cls.type: cls for cls in Provider.__subclasses__()
          if getattr(cls, "type", None)}


def _copy_defaults():
    out = {}
    for name, cfg in DEFAULT_PROVIDERS.items():
        out[name] = dict(cfg)
    return out


def build_registry(settings, install_id, log=None):
    """Собирает {name: provider} и нормализованный settings."""
    if not isinstance(settings, dict):
        settings = {}
    raw = settings.get("providers")
    if not isinstance(raw, dict) or not raw:
        raw = _copy_defaults()

    # Верхнеуровневый allow_browser_cache (галочка GUI) относится к Bunny:
    # аккуратно переносим его в конфиг провайдера, не затирая явное значение.
    top_cache = settings.get("allow_browser_cache")
    if isinstance(top_cache, bool):
        bunny_cfg = raw.get("bunny")
        if isinstance(bunny_cfg, dict) and "allow_browser_cache" not in bunny_cfg:
            bunny_cfg = dict(bunny_cfg)
            bunny_cfg["allow_browser_cache"] = top_cache
            raw = dict(raw)
            raw["bunny"] = bunny_cfg

    registry = {}
    normalized = {}
    for name, cfg in raw.items():
        if not isinstance(cfg, dict):
            if log:
                log(f"provider {name}: bad config, skipped")
            continue
        kind = str(cfg.get("type") or "json_config")
        cls = _TYPES.get(kind)
        if cls is None:
            if log:
                log(f"provider {name}: unknown type {kind}, skipped")
            continue
        try:
            registry[str(name)] = cls(str(name), cfg, install_id, log)
        except Exception as e:
            if log:
                log(f"provider {name}: init failed {type(e).__name__}: {e}")
            continue
        normalized[str(name)] = dict(cfg)

    if not registry:
        # страховка: без bunny_api работать нечему
        registry["bunny"] = BunnyProvider("bunny", DEFAULT_PROVIDERS["bunny"], install_id, log)
        normalized["bunny"] = dict(DEFAULT_PROVIDERS["bunny"])

    # Unified берёт сессии у bunny/dp, поэтому реестр подключаем после сборки.
    for provider in registry.values():
        if isinstance(provider, UnifiedProvider):
            provider.bind(registry)

    failover = settings.get("failover")
    if not isinstance(failover, list) or not failover:
        failover = list(DEFAULT_FAILOVER)
    failover = [str(x) for x in failover]

    settings["providers"] = normalized
    settings["failover"] = failover
    return registry, settings


def enabled_order(registry, settings):
    """Порядок перебора: активный первым, дальше failover, только включённые."""
    if not isinstance(settings, dict):
        settings = {}
    order = []
    active = settings.get("provider")
    if active in registry and registry[active].enabled:
        order.append(active)

    failover = settings.get("failover")
    if not isinstance(failover, list):
        failover = DEFAULT_FAILOVER
    for name in failover:
        if name in registry and registry[name].enabled and name not in order:
            order.append(name)

    for name, provider in registry.items():
        if provider.enabled and name not in order:
            order.append(name)
    return order
