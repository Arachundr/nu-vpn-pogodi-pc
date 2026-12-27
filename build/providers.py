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
import hmac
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

# Каталоги провайдеров — напрямую, мимо системного прокси: при старте моста
# прокси указывает на него же (8899), и запросы получают 502 вместо списка.
urllib.request.install_opener(
    urllib.request.build_opener(urllib.request.ProxyHandler({})))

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
    "rusvpn": {
        "type": "rusvpn",
        "title": "RusVPN",
        "enabled": True,
        "url": "https://api.chetvinternprdo.space/api/free/b8305112fba/config",
        "timeout": 8,
        "cache_ttl": 600,
    },
    "anonvpn": {
        "type": "anonvpn",
        "title": "AnonVPN",
        "enabled": True,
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
    health_url = "https://core.telegram.org/"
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
        self._last_info = ""
        self.apply_passport(self.config)

    def _log_once(self, message):
        """Пишет информационное сообщение, только если текст изменился.

        Повтор одного и того же «узлов в пуле 11» каждые 5 минут — лишний
        и шум, и запись на диск (на спящем винте это его раскрутка).
        """
        if message != getattr(self, "_last_info", ""):
            self._last_info = message
            (getattr(self, "_log", None) or self.log)(message)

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
            with urllib.request.urlopen(request, timeout=JSON_TIMEOUT) as resp:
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
                    with urllib.request.urlopen(request, timeout=JSON_TIMEOUT) as resp:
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
                self._log_once(f"browsec: стран в пуле {len(pool)} ({base})")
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
            self._log_once(f"censor: список релеев недоступен: {type(e).__name__}: {e}")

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
                    with urllib.request.urlopen(request, timeout=JSON_TIMEOUT) as resp:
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
                self._log_once(f"censor: релеев в пуле {len(pool)} ({base})")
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


# ---------------------------------------------------------------- rusvpn

RUSVPN_URL = "https://api.chetvinternprdo.space/api/free/b8305112fba/config"
RUSVPN_TIMEOUT = 8
RUSVPN_CACHE_TTL = 600


class RusVpnProvider(Provider):
    """RusVPN: публичный список узлов, прокси без авторизации.

    Ответ API — объект {ok, servers: [{id, country, city, countryCode,
    domain, port, scheme}], ...}. Каждый сервер превращается в узел
    host=domain, port (443 по умолчанию), scheme (https по умолчанию).

    Список кэшируется в памяти на cache_ttl секунд, иначе сборщик дёргал бы
    API на каждый узел.
    """

    type = "rusvpn"
    scheme = "https"
    auth = "none"
    source = "remote_json"
    rotate = "per_session"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        cfg = self.config
        self.url = str(cfg.get("url") or RUSVPN_URL)
        try:
            self.timeout = float(cfg.get("timeout") or RUSVPN_TIMEOUT)
        except (TypeError, ValueError):
            self.timeout = RUSVPN_TIMEOUT
        try:
            self.cache_ttl = int(cfg.get("cache_ttl") or RUSVPN_CACHE_TTL)
        except (TypeError, ValueError):
            self.cache_ttl = RUSVPN_CACHE_TTL
        if self.cache_ttl <= 0:
            self.cache_ttl = RUSVPN_CACHE_TTL
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._load_lock = threading.Lock()   # single-flight для списка узлов
        self._nodes = {}                     # id -> {host, port, scheme}
        self._titles = {}                    # id -> 'Город · страна'
        self._nodes_ts = 0.0

    # -- список узлов
    def servers(self):
        """Пары (id, 'Город · страна'). Список грузится один раз и живёт cache_ttl."""
        nodes, titles = self._ensure_nodes()
        return [(key, titles.get(key) or key) for key in nodes]

    def _ensure_nodes(self):
        now = time.time()
        with self._lock:
            if self._nodes and now - self._nodes_ts < self.cache_ttl:
                return dict(self._nodes), dict(self._titles)
        # network
        with self._load_lock:
            now = time.time()
            with self._lock:
                if self._nodes and now - self._nodes_ts < self.cache_ttl:
                    return dict(self._nodes), dict(self._titles)

            request = urllib.request.Request(self.url, headers={
                "User-Agent": JSON_UA,
                "Accept": "application/json",
            })
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                raise ProviderError(f"rusvpn: сервер ответил ошибкой HTTP {e.code}")
            except urllib.error.URLError as e:
                raise ProviderError(f"rusvpn: не удалось подключиться к API: {e.reason}")
            except Exception as e:
                raise ProviderError(f"rusvpn: ошибка запроса: {type(e).__name__}: {e}")

            if not isinstance(data, dict) or not data.get("ok"):
                raise ProviderError("rusvpn: API вернул ответ без ok")
            nodes, titles = self._parse_nodes(data.get("servers"))
            if not nodes:
                raise ProviderError("rusvpn: в ответе API нет доступных серверов")

            with self._lock:
                self._nodes = nodes
                self._titles = titles
                self._nodes_ts = now
            self._log_once(f"rusvpn: серверов в списке {len(nodes)}")
            return dict(nodes), dict(titles)

    @staticmethod
    def _parse_nodes(raw):
        """servers -> ({id: {host,port,scheme}}, {id: title}) только для рабочих."""
        nodes = {}
        titles = {}
        if not isinstance(raw, list):
            return nodes, titles
        for item in raw:
            if not isinstance(item, dict):
                continue
            key = _pick(item, "id")
            host = _pick(item, "domain", "host")
            if not key or not host:
                continue
            key = str(key)
            try:
                port = int(_pick(item, "port") or 443)
            except (TypeError, ValueError):
                continue
            if not 0 < port < 65536:
                continue
            scheme = str(_pick(item, "scheme") or "https").strip().lower()
            city = str(_pick(item, "city") or "").strip()
            country = str(_pick(item, "country") or "").strip()
            title = " · ".join(part for part in (city, country) if part) or key
            nodes[key] = {"host": str(host), "port": port, "scheme": scheme}
            titles[key] = title
        return nodes, titles

    # -- узел
    def invalidate(self, key=None):
        with self._lock:
            if key is None:
                self._nodes.clear()
                self._titles.clear()
                self._nodes_ts = 0.0
            else:
                self._nodes.pop(str(key), None)
                self._titles.pop(str(key), None)

    def get(self, key=None, force=False):
        nodes, _ = self._ensure_nodes()
        name = str(key or "").strip()
        node = nodes.get(name)
        if node is None:
            raise ProviderError(f"rusvpn: сервер '{name}' не найден")
        session = dict(node)
        session.setdefault("username", "")
        session.setdefault("password", "")
        session["expires_at"] = int((time.time() + self.session_ttl) * 1000)
        return session

    def peek(self, key=None):
        name = str(key or "").strip()
        with self._lock:
            node = self._nodes.get(name)
        if not node:
            return None
        session = dict(node)
        session.setdefault("username", "")
        session.setdefault("password", "")
        session["expires_at"] = int((time.time() + self.session_ttl) * 1000)
        return session


# ---------------------------------------------------------------- anonvpn

# Параметры протокола AnonVPN 3.3.4 (снято с расширения Chrome).
ANONVPN_HMAC_KEY_HEX = (
    "901734b2192c892f416365f223a6b91717780030770ec6c2f5d8bcab379037f8")
ANONVPN_SHARED_SECRET_HEX = (
    "98b84a9c7dd4a12f29b6eb074642174a7e4fff4255b0d2a344d17a6e847505b4")
ANONVPN_HKDF_INFO = b"AnonVPN-ProxyList-v1"
ANONVPN_EXT_ID = "pieoffaiheelaipjennepjbhnbdhcfck"
ANONVPN_EXT_VERSION = "3.3.4"
ANONVPN_PROTO_VERSION = "1"

# Домены API: пробуем по порядку, рабочий запоминаем. apiget.ru (главный у
# расширения) сюда не входит: он отвечает 403 version_too_old — приманка.
ANONVPN_DOMAINS = [
    "https://t8qr6.1150.ru", "https://m4yw6.adsdzr.ru",
    "https://c9iv8.booktabs.ru", "https://d2vw9.bot-support.ru",
    "https://v9zj4.construct2free.ru", "https://x9af6.convetra.ru",
    "https://g8wk8.apiget.ru", "https://p8ez7.foofle.ru",
    "https://i6va4.ets2multiplayer.ru", "https://c2pt2.pro100kino.ru",
    "https://k5pu6.sibirlife.ru", "https://d7ak3.steamcatalog.ru",
    "https://q8ci2.unkill.ru", "https://w3rm9.ipgeo.ru",
    "https://x2rm3.1150.ru",
]

ANONVPN_TIMEOUT = 10
ANONVPN_LIST_TTL = 300            # список free-узлов, 5 минут
ANONVPN_CRED_TTL = 6 * 3600       # пароли node_cred, 6 часов
ANONVPN_CRED_BATCH = 8            # не больше 8 узлов за один node_cred.php
ANONVPN_FAIL_PAUSE = 15
ANONVPN_DISK_TTL = 6 * 3600       # дисковый кэш узлов, 6 часов
ANONVPN_CACHE_VERSION = 1

# S-бокс AES и обратный к нему.
_AES_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16,
)
_AES_INV_SBOX = (
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e,
    0x81, 0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32,
    0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49,
    0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50,
    0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05,
    0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41,
    0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8,
    0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b,
    0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59,
    0x27, 0x80, 0xec, 0x5f, 0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d,
    0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63,
    0x55, 0x21, 0x0c, 0x7d,
)


def _anonvpn_sk2():
    """Второй ключ подписи, спрятанный в расширении массивом D."""
    d = [241, 95, 213, 213, 191, 154, 159, 24, 231, 0, 244, 212, 120, 164,
         148, 122, 228, 119, 152, 168, 244, 244, 51, 146, 97, 39, 88, 197,
         139, 238, 82, 148]
    out = bytearray(32)
    for i in range(32):
        out[31 - i] = (d[i] ^ 0x5c ^ ((i * 13 + 29) & 0xff)) & 0xff
    return bytes(out)


def _anonvpn_sign(uid, ts, nonce):
    """(sig, sig2) от строки uid|ts|nonce|ext_id|ext_version."""
    sig_input = f"{uid}|{ts}|{nonce}|{ANONVPN_EXT_ID}|{ANONVPN_EXT_VERSION}".encode()
    sig = hmac.new(bytes.fromhex(ANONVPN_HMAC_KEY_HEX), sig_input,
                   hashlib.sha256).hexdigest()
    sig2 = hmac.new(_anonvpn_sk2(), sig_input, hashlib.sha256).hexdigest()
    return sig, sig2


def _base36(value):
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    value = int(value)
    if value <= 0:
        return "0"
    out = ""
    while value:
        value, rem = divmod(value, 36)
        out = digits[rem] + out
    return out


def _anonvpn_new_uid():
    """u_<время base36>_<случайное 5 байт base36, 8 знаков>."""
    stamp = _base36(int(time.time() * 1000))
    tail = _base36(int.from_bytes(os.urandom(5), "big")).rjust(8, "0")
    return f"u_{stamp}_{tail}"


def _gmul(a, b):
    """Умножение в GF(2^8) по модулю AES."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return p & 0xff


def _aes256_expand_key(key):
    """32-байтовый ключ -> 15 раундовых ключей по 16 байт."""
    if len(key) != 32:
        raise ValueError("AES-256: ключ должен быть 32 байта")
    words = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        temp = list(words[i - 1])
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_AES_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = ((rcon << 1) ^ 0x1b) & 0xff if rcon & 0x80 else (rcon << 1) & 0xff
        elif i % 8 == 4:
            temp = [_AES_SBOX[b] for b in temp]
        words.append([words[i - 8][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for rnd in range(15):
        flat = []
        for col in range(4):
            flat.extend(words[4 * rnd + col])
        round_keys.append(flat)
    return round_keys


def _inv_shift_rows(state):
    for row in (1, 2, 3):
        old = [state[row + 4 * col] for col in range(4)]
        for col in range(4):
            state[row + 4 * col] = old[(col - row) % 4]


def _inv_mix_columns(state):
    for col in range(4):
        i = 4 * col
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = (_gmul(a0, 14) ^ _gmul(a1, 11) ^
                    _gmul(a2, 13) ^ _gmul(a3, 9))
        state[i + 1] = (_gmul(a0, 9) ^ _gmul(a1, 14) ^
                        _gmul(a2, 11) ^ _gmul(a3, 13))
        state[i + 2] = (_gmul(a0, 13) ^ _gmul(a1, 9) ^
                        _gmul(a2, 14) ^ _gmul(a3, 11))
        state[i + 3] = (_gmul(a0, 11) ^ _gmul(a1, 13) ^
                        _gmul(a2, 9) ^ _gmul(a3, 14))


def _aes256_decrypt_block(round_keys, block):
    state = list(block)
    for i in range(16):
        state[i] ^= round_keys[14][i]
    for rnd in range(13, 0, -1):
        _inv_shift_rows(state)
        state = [_AES_INV_SBOX[b] for b in state]
        for i in range(16):
            state[i] ^= round_keys[rnd][i]
        _inv_mix_columns(state)
    _inv_shift_rows(state)
    state = [_AES_INV_SBOX[b] for b in state]
    for i in range(16):
        state[i] ^= round_keys[0][i]
    return bytes(state)


def _aes256_cbc_decrypt(key, iv, ciphertext):
    """AES-256-CBC без снятия паддинга (парный к _pkcs7_unpad)."""
    if len(iv) != 16:
        raise ValueError("AES-256-CBC: IV должен быть 16 байт")
    if len(ciphertext) % 16:
        raise ValueError("AES-256-CBC: длина шифротекста не кратна 16")
    round_keys = _aes256_expand_key(key)
    prev = bytes(iv)
    out = bytearray()
    for offset in range(0, len(ciphertext), 16):
        block = ciphertext[offset:offset + 16]
        plain = _aes256_decrypt_block(round_keys, block)
        out.extend(bytes(a ^ b for a, b in zip(plain, prev)))
        prev = block
    return bytes(out)


def _pkcs7_unpad(data):
    """Снимает PKCS7-паддинг, проверяя его корректность."""
    if not data:
        raise ValueError("PKCS7: пустые данные")
    pad = data[-1]
    if not 1 <= pad <= 16 or pad > len(data):
        raise ValueError("PKCS7: неверный паддинг")
    if data[-pad:] != bytes([pad]) * pad:
        raise ValueError("PKCS7: неверный паддинг")
    return data[:-pad]


def _hkdf_sha256(ikm, salt, info, length):
    """HKDF-SHA256 (RFC 5869): extract + expand."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _anonvpn_is_public_ipv4(text):
    """Строго валидный публичный IPv4: без ведущих нулей и служебных сетей."""
    if not isinstance(text, str):
        return False
    parts = text.split(".")
    if len(parts) != 4:
        return False
    octets = []
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        value = int(part)
        if value > 255:
            return False
        octets.append(value)
    a, b, c, _d = octets
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    if a == 192 and b == 0 and c == 2:
        return False
    if a == 198 and b == 51 and c == 100:
        return False
    if a == 203 and b == 0 and c == 113:
        return False
    return True


def _anonvpn_decrypt_envelope(uid, envelope):
    """Конверт {v,ts,iv,ct,mac} -> dict. ProviderError при сбое проверки."""
    if not isinstance(envelope, dict):
        raise ProviderError("anonvpn: ответ не конверт")
    try:
        ts = int(envelope["ts"])
        iv = bytes.fromhex(str(envelope["iv"]))
        ciphertext = bytes.fromhex(str(envelope["ct"]))
        mac = str(envelope["mac"])
    except (KeyError, TypeError, ValueError) as e:
        raise ProviderError(f"anonvpn: битый конверт ({type(e).__name__})")

    km = _hkdf_sha256(bytes.fromhex(ANONVPN_SHARED_SECRET_HEX),
                      f"{uid}|{ts}".encode(), ANONVPN_HKDF_INFO, 64)
    enc_key, mac_key = km[:32], km[32:64]
    expected = hmac.new(
        mac_key, f"{ANONVPN_EXT_ID}|{ANONVPN_EXT_VERSION}".encode() + iv + ciphertext,
        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, mac):
        raise ProviderError("anonvpn: MAC конверта не совпал")

    plain = _pkcs7_unpad(_aes256_cbc_decrypt(enc_key, iv, ciphertext))
    try:
        return json.loads(plain.decode("utf-8"))
    except ValueError as e:
        raise ProviderError(f"anonvpn: разбор конверта ({type(e).__name__})")


class AnonVpnProvider(Provider):
    """AnonVPN: free-узлы из зашифрованного списка, пароли — из node_cred.

    Протокол снят с расширения AnonVPN 3.3.4: подписанный POST, ответ —
    зашифрованный конверт (HKDF + AES-256-CBC + HMAC). Всё на стандартной
    библиотеке, без cryptography: AES-256 реализован здесь же.

    Список free-узлов кэшируется на list_ttl (300 с), пароли — на
    cred_ttl (6 ч). Домены перебираются по порядку, рабочий запоминается.
    """

    type = "anonvpn"
    scheme = "http"
    auth = "basic"
    source = "api"
    rotate = "per_session"

    def __init__(self, name, config, install_id=None, log=None):
        super().__init__(name, config, install_id, log)
        cfg = self.config
        domains = cfg.get("domains")
        if isinstance(domains, str):
            domains = [domains]
        self.domains = [d.rstrip("/") for d in (domains or ANONVPN_DOMAINS)
                        if isinstance(d, str) and d]
        try:
            self.timeout = float(cfg.get("timeout") or ANONVPN_TIMEOUT)
        except (TypeError, ValueError):
            self.timeout = float(ANONVPN_TIMEOUT)
        if self.timeout <= 0:
            self.timeout = float(ANONVPN_TIMEOUT)
        self.list_ttl = ANONVPN_LIST_TTL
        self.cred_ttl = ANONVPN_CRED_TTL
        cache_path = cfg.get("cache_path")
        if not isinstance(cache_path, str) or not cache_path.strip():
            cache_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "..", "dist", "config", "anonvpn_cache.json")
        self.cache_path = os.path.normpath(cache_path)
        self._log = log or (lambda message: None)
        self._lock = threading.Lock()
        self._load_lock = threading.Lock()   # single-flight списка узлов
        self._cred_lock = threading.Lock()   # single-flight паролей
        self._cache_lock = threading.Lock()  # ленивый дисковый кэш
        self._cache = None                   # загружается при первом обращении
        self._disk_saved_at = 0              # saved_at, реально лежащий на диске
        self._domain = ""
        self._nodes = {}                     # "host:port" -> {host,port,title}
        self._nodes_ts = 0.0
        self._nodes_error = None             # (until_ts, message)
        self._creds = {}                     # "host:port" -> (expires_ts, {username,password})
        self._sessions = {}                  # "host:port" -> (expires_ts, session)

    # -- запросы
    def _domain_order(self):
        active = self._domain
        order = [active] if active else []
        order.extend(d for d in self.domains if d != active)
        return order

    def _post(self, domain, path, payload):
        uid = _anonvpn_new_uid()
        ts = int(time.time())
        nonce = os.urandom(16).hex()
        sig, sig2 = _anonvpn_sign(uid, ts, nonce)
        headers = {
            "User-Agent": JSON_UA,
            "Content-Type": "application/json",
            "X-AnonVPN-Proto": ANONVPN_PROTO_VERSION,
            "X-AnonVPN-Version": ANONVPN_EXT_VERSION,
            "X-AnonVPN-ExtID": ANONVPN_EXT_ID,
            "X-AnonVPN-UID": uid,
            "X-AnonVPN-Timestamp": str(ts),
            "X-AnonVPN-Nonce": nonce,
            "X-AnonVPN-Sig": sig,
            "X-AnonVPN-Sig2": sig2,
        }
        data = json.dumps(payload).encode() if payload is not None else b""
        request = urllib.request.Request(domain + path, data=data,
                                         headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                body = resp.read()
        except urllib.error.HTTPError as e:
            raise ProviderError(f"HTTP {e.code}")
        except Exception as e:
            raise ProviderError(f"{type(e).__name__}: {e}")
        return uid, body

    def _request_envelope(self, path, payload):
        """POST по всем доменам до первого валидного конверта."""
        last = "нет доменов"
        for domain in self._domain_order():
            try:
                uid, body = self._post(domain, path, payload)
                envelope = json.loads(body.decode("utf-8", "replace"))
                data = _anonvpn_decrypt_envelope(uid, envelope)
            except Exception as e:
                last = f"{domain}: {type(e).__name__}: {e}"
                continue
            self._domain = domain
            return data
        raise ProviderError(f"anonvpn: все домены недоступны ({last})")

    # -- дисковый кэш
    def _cache_empty(self):
        return {"version": ANONVPN_CACHE_VERSION, "saved_at": 0,
                "domain": "", "nodes": {}, "creds": {}}

    def _cache_loaded(self):
        """Ленивая загрузка: None -> читаем файл, ошибки глотаем."""
        if self._cache is None:
            data = None
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                data = None
            if not isinstance(data, dict):
                data = self._cache_empty()
            for key in ("nodes", "creds"):
                if not isinstance(data.get(key), dict):
                    data[key] = {}
            try:
                self._disk_saved_at = int(data.get("saved_at") or 0)
            except (TypeError, ValueError):
                self._disk_saved_at = 0
            self._cache = data
        return self._cache

    def _cache_write(self):
        """Атомарная запись; при любой ошибке просто живём без кэша."""
        tmp = None
        try:
            folder = os.path.dirname(self.cache_path) or "."
            os.makedirs(folder, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=folder, prefix=".anonvpn-",
                                       suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._cache, f, ensure_ascii=False)
            os.replace(tmp, self.cache_path)
            tmp = None
            try:
                self._disk_saved_at = int(self._cache.get("saved_at") or 0)
            except (TypeError, ValueError):
                self._disk_saved_at = int(time.time())
        except Exception:
            pass
        finally:
            if tmp:
                try:
                    os.remove(tmp)
                except Exception:
                    pass

    def _cache_save_nodes(self, nodes):
        now = int(time.time())
        new_nodes = {key: dict(node) for key, node in nodes.items()}
        with self._cache_lock:
            data = self._cache_loaded()
            same = (data.get("nodes") == new_nodes
                    and data.get("domain") == self._domain)
            data["version"] = ANONVPN_CACHE_VERSION
            data["saved_at"] = now
            data["domain"] = self._domain
            data["nodes"] = new_nodes
            # Тот же список и диск уже не старый — не переписываем файл
            # каждые 5 минут (на спящем винте это его раскрутка).
            if same and now - self._disk_saved_at < ANONVPN_DISK_TTL - 1800:
                return
            self._cache_write()

    def _cache_save_creds(self, updates):
        now = time.time()
        with self._cache_lock:
            data = self._cache_loaded()
            creds = dict(data.get("creds") or {})
            for key, (expires, info) in updates.items():
                creds[key] = {"u": info["username"], "p": info["password"],
                              "exp": int(expires)}
            new_creds = {
                key: value for key, value in creds.items()
                if isinstance(value, dict)
                and int(value.get("exp") or 0) > now
                and value.get("u") and value.get("p")}
            if new_creds == data.get("creds"):
                return  # пароли те же — файл не трогаем
            data["creds"] = new_creds
            self._cache_write()

    def _cache_nodes(self):
        """Годные узлы с диска: не старше 6 ч и только публичные адреса."""
        now = time.time()
        with self._cache_lock:
            data = self._cache_loaded()
            try:
                saved_at = int(data.get("saved_at") or 0)
            except (TypeError, ValueError):
                saved_at = 0
            if not saved_at or now - saved_at > ANONVPN_DISK_TTL:
                return {}
            raw = data.get("nodes") or {}
            nodes = {}
            for key, node in raw.items():
                if not isinstance(node, dict):
                    continue
                host = node.get("host")
                if not _anonvpn_is_public_ipv4(host):
                    continue
                try:
                    port = int(node.get("port"))
                except (TypeError, ValueError):
                    continue
                if not 0 < port < 65536:
                    continue
                title = node.get("title") or str(host)
                nodes[f"{host}:{port}"] = {"host": str(host), "port": port,
                                           "title": str(title)}
            return nodes

    def _cache_credential(self, key):
        """Не истёкший пароль с диска в виде (expires_ts, cred)."""
        now = time.time()
        with self._cache_lock:
            data = self._cache_loaded()
            entry = (data.get("creds") or {}).get(key)
            if not isinstance(entry, dict):
                return None
            try:
                expires = int(entry.get("exp") or 0)
            except (TypeError, ValueError):
                return None
            if expires <= now or not entry.get("u") or not entry.get("p"):
                return None
            return expires, {"username": str(entry["u"]),
                             "password": str(entry["p"])}

    # -- список узлов
    @staticmethod
    def _parse_proxies(data):
        proxies = data.get("proxies") if isinstance(data, dict) else None
        if not isinstance(proxies, list):
            return {}
        nodes = {}
        for item in proxies:
            if not isinstance(item, dict) or item.get("type") != "free":
                continue
            host = item.get("host")
            port = item.get("port")
            if not host or not port:
                continue
            if not _anonvpn_is_public_ipv4(host):
                continue
            try:
                port_int = int(port)
            except (TypeError, ValueError):
                continue
            if not 0 < port_int < 65536:
                continue
            country = str(item.get("country") or "").strip()
            key = f"{host}:{port_int}"
            title = f"{country} · {host}" if country else str(host)
            nodes[key] = {"host": str(host), "port": port_int, "title": title}
        return nodes

    def _ensure_nodes(self):
        now = time.time()
        with self._lock:
            if self._nodes and now - self._nodes_ts < self.list_ttl:
                return dict(self._nodes)
            if self._nodes_error and now < self._nodes_error[0]:
                raise ProviderError(self._nodes_error[1])
        with self._load_lock:
            now = time.time()
            with self._lock:
                if self._nodes and now - self._nodes_ts < self.list_ttl:
                    return dict(self._nodes)
                if self._nodes_error and now < self._nodes_error[0]:
                    raise ProviderError(self._nodes_error[1])
            error = None
            nodes = {}
            try:
                data = self._request_envelope(
                    f"/AnonVPN/version/{ANONVPN_EXT_VERSION}/proxy_list.php", None)
                nodes = self._parse_proxies(data)
            except ProviderError as e:
                error = e
            if nodes:
                self._cache_save_nodes(nodes)
                with self._lock:
                    self._nodes = nodes
                    self._nodes_ts = time.time()
                    self._nodes_error = None
                self._log_once(f"anonvpn: узлов в пуле {len(nodes)} ({self._domain})")
                return dict(nodes)
            # Пустой/поддельный ответ или сетевой сбой — берём прошлый
            # удачный список с диска, если он ещё свежий.
            disk_nodes = self._cache_nodes()
            if disk_nodes:
                with self._lock:
                    self._nodes = disk_nodes
                    self._nodes_ts = time.time()
                    self._nodes_error = None
                self._log_once(f"anonvpn: узлов из дискового кэша {len(disk_nodes)}")
                return dict(disk_nodes)
            if error is not None:
                message = str(error)
            else:
                message = ("anonvpn: сервер отдал пустой или тестовый "
                           "список, узлов нет")
            with self._lock:
                self._nodes_error = (time.time() + ANONVPN_FAIL_PAUSE, message)
            raise ProviderError(message)

    def servers(self):
        nodes = self._ensure_nodes()
        return [(key, nodes[key]["title"]) for key in nodes]

    # -- пароли
    def _fetch_credentials(self, keys):
        keys = [str(key) for key in keys if key]
        for start in range(0, len(keys), ANONVPN_CRED_BATCH):
            batch = keys[start:start + ANONVPN_CRED_BATCH]
            data = self._request_envelope(
                f"/AnonVPN/version/{ANONVPN_EXT_VERSION}/node_cred.php",
                {"nodes": batch})
            creds = data.get("creds") if isinstance(data, dict) else None
            if not isinstance(creds, dict):
                continue
            now = time.time()
            updates = {}
            with self._lock:
                for key, info in creds.items():
                    if not isinstance(info, dict):
                        continue
                    user = info.get("username")
                    pwd = info.get("password")
                    if not user or not pwd:
                        continue
                    entry = (now + self.cred_ttl,
                             {"username": str(user), "password": str(pwd)})
                    self._creds[str(key)] = entry
                    updates[str(key)] = entry
            if updates:
                self._cache_save_creds(updates)

    def _credential(self, key, force=False):
        now = time.time()
        with self._lock:
            entry = self._creds.get(key)
        if entry and not force and now < entry[0]:
            return entry[1]
        with self._cred_lock:
            now = time.time()
            with self._lock:
                entry = self._creds.get(key)
            if entry and not force and now < entry[0]:
                return entry[1]
            try:
                self._fetch_credentials([key])
            except ProviderError:
                pass
            with self._lock:
                entry = self._creds.get(key)
            if entry and time.time() < entry[0]:
                return entry[1]
        disk = self._cache_credential(key)
        if disk:
            expires, cred = disk
            with self._lock:
                self._creds[key] = (expires, cred)
            return cred
        raise ProviderError(f"anonvpn: не удалось получить пароль для узла {key}")

    # -- сессии
    def get(self, key=None, force=False):
        name = str(key or "").strip()
        nodes = self._ensure_nodes()
        node = nodes.get(name)
        if node is None:
            raise ProviderError(f"anonvpn: узел '{name}' не найден в списке")
        now = time.time()
        with self._lock:
            cached = self._sessions.get(name)
        if cached and not force and now < cached[0]:
            return dict(cached[1])

        cred = self._credential(name, force=force)
        session = {
            "host": node["host"],
            "port": int(node["port"]),
            "scheme": "http",
            "username": cred["username"],
            "password": cred["password"],
            "expires_at": int((time.time() + self.session_ttl) * 1000),
            "source": "anonvpn",
        }
        with self._lock:
            self._sessions[name] = (time.time() + self.session_ttl, session)
        return dict(session)

    def peek(self, key=None):
        name = str(key or "").strip()
        now = time.time()
        with self._lock:
            cached = self._sessions.get(name)
        if cached and now < cached[0]:
            return dict(cached[1])
        return None

    def invalidate(self, key=None):
        with self._lock:
            if key is None:
                self._sessions.clear()
                self._creds.clear()
            else:
                name = str(key)
                self._sessions.pop(name, None)
                self._creds.pop(name, None)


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
        self._cache_fp = None    # последний записанный/прочитанный каталог
        self._fail_logged = False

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
        with urllib.request.urlopen(request, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    def _read_cache(self):
        try:
            with open(self.cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        if not (isinstance(data, dict) and data.get("servers")):
            return None
        self._cache_fp = json.dumps(data, ensure_ascii=False)
        return data

    def _write_cache(self, data):
        payload = json.dumps(data, ensure_ascii=False)
        if payload == self._cache_fp:
            return  # тот же каталог: файл не трогаем, спящий винт не будим
        tmp = self.cache_path + ".tmp"
        try:
            parent = os.path.dirname(self.cache_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(payload)
            os.replace(tmp, self.cache_path)
            self._cache_fp = payload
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
                self._fail_logged = False
            except Exception as e:
                if not self._fail_logged:
                    self._fail_logged = True
                    self._log(f"unified: каталог недоступен: {type(e).__name__}: {e}")
                if self._entries:
                    # Список уже в памяти: старые узлы остаются, к диску не лезем.
                    with self._lock:
                        self._ts = time.time()
                    return
                data = self._read_cache()

            entries = {}
            if data is not None:
                try:
                    entries = self._parse_catalog(data)
                except Exception as e:
                    self._log_once(f"unified: битый каталог: {type(e).__name__}: {e}")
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
            self._log_once(f"unified: узлов в пуле {len(entries)} "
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

    def entry(self, key=None, cached_only=False):
        if not cached_only:
            self._ensure()
        with self._lock:
            item = self._entries.get(str(key or ""))
        return dict(item) if item else None

    def candidates(self, limit=3, exclude=None, cached_only=False):
        """Ближайшие узлы пула по ping_ms (для /bunny-bridge-status)."""
        if not cached_only:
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
    else:
        missing = [n for n in DEFAULT_PROVIDERS if n not in raw]
        if missing:
            raw = dict(raw)
            for name in missing:
                raw[name] = dict(DEFAULT_PROVIDERS[name])
                if log:
                    log(f"provider {name}: добавлен из умолчаний")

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
