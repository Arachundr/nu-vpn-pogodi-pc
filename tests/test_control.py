# -*- coding: utf-8 -*-
"""Управляющие HTTP-пути моста /ping, /status, /switch (Фаза 9).

Мост поднимается на свободном тестовом порту (127.0.0.1) во временной
папке. Сеть наружу не нужна: имена серверов Bunny и страны Browsec
известны статически, сессия (peek) может отсутствовать.
"""

import http.client
import json
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import bunny_bridge  # noqa: E402


def _test_settings():
    return {
        "provider": "bunny",
        "current_server": "frankfurt",
        "autoswitch": True,
        "providers": {
            "bunny": {"type": "bunny"},
            "browsec": {"type": "browsec", "cid": "local-test"},
        },
        "failover": ["bunny", "browsec"],
    }


class ControlApiTest(unittest.TestCase):
    def setUp(self):
        self.base, self.settings_path, self.logs = _helpers.make_temp_app()
        self._saved = (bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR,
                       bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE)
        self._saved_token = bunny_bridge._CONTROL_TOKEN
        self._saved_listen = bunny_bridge.LISTEN
        bunny_bridge._CONTROL_TOKEN = "test-token"
        self._saved_latency = dict(bunny_bridge._LATENCY)
        # Список Bunny в тестах статический: живой каталог API делает набор
        # серверов непредсказуемым и ходит в сеть.
        self._saved_keys = bunny_bridge.bunny_api.ordered_keys
        bunny_bridge.bunny_api.ordered_keys = lambda cache_dir=None: [
            "frankfurt", "netherlands_free", "vienna_free"]
        _helpers.point_bridge_at(bunny_bridge, self.settings_path, self.logs)
        _helpers.write_settings(self.settings_path, _test_settings())
        bunny_bridge._INSTALL_ID = ""
        bunny_bridge.load_settings()
        # build_registry добавляет в реестр провайдеров из умолчаний (rusvpn и
        # др.), а они ходят в сеть. Тест должен быть без сети: оставляем только
        # статические bunny и browsec, остальных выключаем.
        for name, provider in bunny_bridge._providers.items():
            if name not in ("bunny", "browsec"):
                provider.enabled = False

        # Настоящий TCP-сервер на свободном порту: тот же handle_client,
        # что и в main(), но без health-loop и без os._exit в /stop.
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        bunny_bridge.LISTEN = ("127.0.0.1", self.port)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def tearDown(self):
        self._stop.set()
        try:
            self.server.close()
        except OSError:
            pass
        self._thread.join(timeout=2)
        bunny_bridge.bunny_api.ordered_keys = self._saved_keys
        bunny_bridge._CONTROL_TOKEN = self._saved_token
        bunny_bridge.LISTEN = self._saved_listen
        bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR, \
            bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE = self._saved
        bunny_bridge._LATENCY.clear()
        bunny_bridge._LATENCY.update(self._saved_latency)
        _helpers.remove_tree(self.base)

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _addr = self.server.accept()
            except OSError:
                return
            threading.Thread(target=bunny_bridge.handle_client,
                             args=(client,), daemon=True).start()

    def get(self, path, token="test-token"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            headers = {"X-Bridge-Token": token} if token is not None else {}
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, body
        finally:
            conn.close()

    def test_ping(self):
        status, body = self.get("/bunny-bridge-ping")
        self.assertEqual(status, 200)
        self.assertTrue(body.startswith("OK BunnySwitch bridge v3"), body)
        self.assertIn("v3", body)

    def test_status_lists_servers_and_providers(self):
        status, body = self.get("/bunny-bridge-status")
        self.assertEqual(status, 200)
        import json
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], bunny_bridge.VERSION)
        self.assertEqual(data["provider"], "bunny")
        rows = data["servers"]
        bunny_keys = sorted(item["key"] for item in rows if item["provider"] == "bunny")
        self.assertEqual(bunny_keys,
                         ["frankfurt", "netherlands_free", "vienna_free"])
        # Список общий: видны узлы всех включённых провайдеров, не только Bunny.
        self.assertTrue(any(item["provider"] == "browsec" for item in rows), rows)
        for item in rows:
            self.assertIn("ping_ms", item)
            self.assertIn("alive", item)
            self.assertIn("current", item)
            self.assertIn("title", item)
        current = [item for item in rows if item["current"]]
        self.assertEqual(len(current), 1)
        self.assertEqual(current[0]["provider"], "bunny")
        self.assertEqual(current[0]["key"], "frankfurt")
        expected_best = ({"provider": rows[0]["provider"], "key": rows[0]["key"]}
                         if rows else None)
        self.assertEqual(data["best"], expected_best)
        provider_keys = [item["key"] for item in data["providers"]]
        self.assertIn("bunny", provider_keys)
        self.assertIn("browsec", provider_keys)
        self.assertEqual(data["active_conns"], 0)

    def test_candidates_prefer_low_ping(self):
        bunny_bridge.record_latency("bunny", "vienna_free", True, 30)
        bunny_bridge.record_latency("bunny", "netherlands_free", True, 160)
        bunny_bridge.record_latency("bunny", "frankfurt", True, 900)
        chain = bunny_bridge._candidate_chain()
        bunny = [server for provider, server in chain if provider == "bunny"]
        self.assertEqual(bunny, ["vienna_free", "netherlands_free", "frankfurt"])
        bunny_bridge._NODE_FAILS[("bunny", "vienna_free")] = (2, 1e18)
        try:
            chain = bunny_bridge._candidate_chain()
        finally:
            bunny_bridge._NODE_FAILS.pop(("bunny", "vienna_free"), None)
        bunny = [server for provider, server in chain if provider == "bunny"]
        self.assertEqual(bunny, ["netherlands_free", "frankfurt", "vienna_free"])

    def test_switch_server_updates_state_and_settings(self):
        status, body = self.get("/bunny-bridge-switch?server=netherlands_free")
        self.assertEqual(status, 200)
        import json
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["server"], "netherlands_free")

        saved = _helpers.read_settings(self.settings_path)
        self.assertEqual(saved["current_server"], "netherlands_free")
        self.assertEqual(saved["provider"], "bunny")

        _status, status_body = self.get("/bunny-bridge-status")
        self.assertEqual(json.loads(status_body)["server"], "netherlands_free")

    def test_switch_encoded_provider_colon(self):
        # GUI кодирует "bunny:netherlands_free" как "bunny%3Anetherlands_free"
        # (Uri.EscapeDataString). Мост обязан раскодировать запрос.
        status, body = self.get("/bunny-bridge-switch?server=bunny%3Anetherlands_free")
        self.assertEqual(status, 200, body)
        import json
        data = json.loads(body)
        self.assertTrue(data["ok"], body)
        self.assertEqual(data["server"], "netherlands_free")
        saved = _helpers.read_settings(self.settings_path)
        self.assertEqual(saved["current_server"], "netherlands_free")
        self.assertEqual(saved["provider"], "bunny")

    def test_switch_to_other_provider(self):
        # Browsec отдаёт статический список стран, сеть не нужна.
        status, body = self.get("/bunny-bridge-switch?server=de")
        self.assertEqual(status, 200)
        import json
        data = json.loads(body)
        self.assertTrue(data["ok"], body)
        self.assertEqual(data["provider"], "browsec")
        self.assertEqual(data["server"], "de")
        saved = _helpers.read_settings(self.settings_path)
        self.assertEqual(saved["provider"], "browsec")
        self.assertEqual(saved["current_server"], "de")

    def test_switch_unknown_server_is_rejected(self):
        status, body = self.get("/bunny-bridge-switch?server=does-not-exist")
        self.assertEqual(status, 400)
        import json
        self.assertFalse(json.loads(body)["ok"])
        # Состояние не изменилось.
        saved = _helpers.read_settings(self.settings_path)
        self.assertEqual(saved["current_server"], "frankfurt")

    def test_servers_endpoint(self):
        status, body = self.get("/bunny-bridge-servers")
        self.assertEqual(status, 200)
        import json
        data = json.loads(body)
        bunny = [item for item in data["servers"] if item["provider"] == "bunny"]
        self.assertEqual(len(bunny), 3)
        for item in data["servers"]:
            self.assertIn("ping_ms", item)
            self.assertIn("alive", item)
            self.assertIn("current", item)
        self.assertIn("places", data)
        self.assertTrue(data["places"])
        if data["servers"]:
            self.assertEqual(data["best"], {"provider": data["servers"][0]["provider"],
                                            "key": data["servers"][0]["key"]})
        else:
            self.assertIsNone(data["best"])

    def test_places_endpoint(self):
        status, body = self.get("/bunny-bridge-places")
        self.assertEqual(status, 200)
        import json
        data = json.loads(body)
        self.assertEqual(data["current_place"], "Германия")
        self.assertTrue(data["autoswitch"])
        germany = [item for item in data["places"]
                   if item["place"] == "Германия" and item["short"] == "BN"]
        self.assertEqual(len(germany), 1)
        place = germany[0]
        self.assertEqual(place["name"], "Германия · BN")
        self.assertEqual(place["best_key"], "frankfurt")
        self.assertTrue(place["current"])
        for field in ("provider", "short", "best_title", "host", "port",
                      "ping_ms", "alive", "total", "providers", "current"):
            self.assertIn(field, place)
        self.assertIn("bunny", place["providers"])

    def test_place_grouping_dedup_and_providers(self):
        from unittest import mock
        rows = [
            {"provider": "bunny", "key": "frankfurt_backup_5", "title": "Франкфурт",
             "ping_ms": 700, "alive": True, "current": False},
            {"provider": "bunny", "key": "frankfurt_backup_7", "title": "Германия · BN",
             "ping_ms": 173, "alive": True, "current": False},
            {"provider": "unified", "key": "bunny:frankfurt_backup_7",
             "title": "Германия · BN", "ping_ms": 120, "alive": True, "current": True},
            {"provider": "censor", "key": "ct-relay-ru-14", "title": "Россия · CT",
             "ping_ms": 260, "alive": True, "current": False},
            {"provider": "dp", "key": "auto", "title": "Авто-пул",
             "ping_ms": 400, "alive": True, "current": False},
            {"provider": "unified", "key": "dp:auto", "title": "Россия · DP",
             "ping_ms": 300, "alive": True, "current": False},
            {"provider": "browsec", "key": "lv", "title": "Browsec Латвия · lv",
             "ping_ms": None, "alive": True, "current": False},
            {"provider": "anonvpn", "key": "1.2.3.4:1000", "title": "SE · 1.2.3.4",
             "ping_ms": None, "alive": True, "current": False},
        ]
        addresses = {
            "frankfurt_backup_7": ("1.2.3.4", 6443),
            "bunny:frankfurt_backup_7": ("1.2.3.4", 6443),
            "auto": ("45.130.130.220", 8000),
            "dp:auto": ("45.130.130.220", 8000),
        }
        with mock.patch.object(
                bunny_bridge, "_node_address",
                side_effect=lambda provider, key: addresses.get(key, (None, None))):
            places = bunny_bridge.place_rows(rows)

        self.assertEqual([item["name"] for item in places],
                         ["Германия · BN", "Россия · CT", "Россия · DP",
                          "Латвия · BR", "Швеция · AV"])
        keys = [(item["place"], item["short"]) for item in places]
        self.assertEqual(len(keys), len(set(keys)))
        seen = set()
        for item in places:
            if item["host"]:
                address = (item["host"], item["port"])
                self.assertNotIn(address, seen)
                seen.add(address)

        germany = places[0]
        self.assertEqual(germany["provider"], "bunny")
        self.assertEqual(germany["best_key"], "frankfurt_backup_7")
        self.assertEqual(germany["ping_ms"], 120)
        self.assertEqual(germany["providers"], ["bunny", "unified"])
        self.assertEqual(germany["total"], 2)
        self.assertTrue(germany["current"])

        dp = [item for item in places if item["short"] == "DP"][0]
        self.assertEqual(dp["provider"], "dp")
        self.assertEqual(dp["best_key"], "auto")
        self.assertEqual(dp["ping_ms"], 300)
        self.assertEqual(dp["providers"], ["dp", "unified"])
        self.assertEqual(dp["total"], 1)
        self.assertTrue(all(item["short"] != "UN" for item in places))

    def test_autoconnect_prefers_fastest_live_node(self):
        bunny_bridge.record_latency("bunny", "frankfurt", False)
        bunny_bridge.record_latency("bunny", "netherlands_free", True, 40)
        bunny_bridge.record_latency("bunny", "vienna_free", True, 200)
        self.assertTrue(bunny_bridge.autoconnect_best())
        self.assertEqual(bunny_bridge.current_provider(), "bunny")
        self.assertEqual(bunny_bridge.current_server(), "netherlands_free")
        saved = _helpers.read_settings(self.settings_path)
        self.assertEqual(saved["current_server"], "netherlands_free")
        # Узел без адреса (у Bunny сессии ещё нет) остаётся допустимым.
        self.assertIsNone(bunny_bridge._providers["bunny"].peek("netherlands_free"))

    def test_diag_endpoint_hides_password(self):
        import json
        from unittest import mock

        class Response:
            def __init__(self, code, body):
                self.code, self.body = code, body

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def getcode(self):
                return self.code

            def read(self, _size=None):
                return self.body

        class Opener:
            def open(self, request, timeout=None):
                self.timeout = timeout
                if "ipify" in request.full_url:
                    return Response(200, b"9.8.7.6")
                if request.full_url.endswith(".png"):
                    return Response(200, b"\x89PNG" + b"x" * 5000)
                return Response(200, b"ok")

        opener = Opener()
        session = {"host": "1.2.3.4", "port": 8080, "scheme": "http",
                   "username": "user", "password": "super-secret", "expires_at": 0}
        with mock.patch.object(bunny_bridge, "get_session", return_value=session), \
                mock.patch.object(bunny_bridge.urllib.request, "build_opener",
                                  return_value=opener):
            status, body = self.get("/bunny-bridge-diag")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["exit_ip"], "9.8.7.6")
        self.assertEqual(data["current"], "bunny:frankfurt")
        self.assertEqual(len(data["checks"]), 4)
        self.assertTrue(any(url.endswith(".png") for url in data["checks"]))
        self.assertNotIn("super-secret", body)
        self.assertNotIn("user:super-secret", body)

    def test_mutating_control_requires_token(self):
        status, _body = self.get("/bunny-bridge-autoswitch?on=0", token=None)
        self.assertEqual(status, 403)
        status, _body = self.get("/bunny-bridge-autoswitch?on=0", token="wrong")
        self.assertEqual(status, 403)
        status, body = self.get("/bunny-bridge-autoswitch?on=0")
        self.assertEqual(status, 200, body)
        self.assertFalse(json.loads(body)["autoswitch"])

    def test_read_only_endpoints_stay_open(self):
        status, body = self.get("/bunny-bridge-status", token=None)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ok"])

    def test_is_our_bridge_sees_test_server(self):
        self.assertTrue(bunny_bridge.is_our_bridge(timeout=2))


if __name__ == "__main__":
    unittest.main()
