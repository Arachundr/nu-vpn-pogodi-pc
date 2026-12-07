# -*- coding: utf-8 -*-
"""Управляющие HTTP-пути моста /ping, /status, /switch (Фаза 9).

Мост поднимается на свободном тестовом порту (127.0.0.1) во временной
папке. Сеть наружу не нужна: имена серверов Bunny и страны Browsec
известны статически, сессия (peek) может отсутствовать.
"""

import http.client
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

    def get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path)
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
        if data["servers"]:
            self.assertEqual(data["best"], {"provider": data["servers"][0]["provider"],
                                            "key": data["servers"][0]["key"]})
        else:
            self.assertIsNone(data["best"])


if __name__ == "__main__":
    unittest.main()
