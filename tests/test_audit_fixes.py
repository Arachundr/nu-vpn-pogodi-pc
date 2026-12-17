# -*- coding: utf-8 -*-
"""Правки после аудита 17.12.2026: быстрый статус, один пинг, пауза провайдера.

Сеть наружу не нужна: провайдеры статические (bunny + browsec), проверка
трафика подменяется.
"""

import http.client
import json
import os
import socket
import sys
import threading
import time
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


class AuditFixesTest(unittest.TestCase):
    def setUp(self):
        self.base, self.settings_path, self.logs = _helpers.make_temp_app()
        self._saved = (bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR,
                       bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE)
        self._saved_token = bunny_bridge._CONTROL_TOKEN
        self._saved_listen = bunny_bridge.LISTEN
        self._saved_keys = bunny_bridge.bunny_api.ordered_keys
        self._saved_cache = (dict(bunny_bridge._CACHE),
                             dict(bunny_bridge._CACHE_BUSY))
        self._saved_latency = dict(bunny_bridge._LATENCY)
        self._saved_rows = dict(bunny_bridge._PROVIDER_ROWS)
        self._saved_fail = dict(bunny_bridge._PROVIDER_FAIL)
        self._saved_pin = bunny_bridge._MANUAL_PIN
        self._saved_check_at = bunny_bridge._CHECK_AT
        self._saved_check = bunny_bridge.check_current
        bunny_bridge._CONTROL_TOKEN = "test-token"
        bunny_bridge.bunny_api.ordered_keys = lambda cache_dir=None: [
            "frankfurt", "netherlands_free", "vienna_free"]
        _helpers.point_bridge_at(bunny_bridge, self.settings_path, self.logs)
        _helpers.write_settings(self.settings_path, _test_settings())
        bunny_bridge._INSTALL_ID = ""
        bunny_bridge.load_settings()
        for name, provider in bunny_bridge._providers.items():
            if name not in ("bunny", "browsec"):
                provider.enabled = False
        bunny_bridge._CACHE["status"] = None
        bunny_bridge._CACHE["places"] = None
        bunny_bridge._CACHE_BUSY["status"] = False
        bunny_bridge._CACHE_BUSY["places"] = False
        bunny_bridge._LATENCY.clear()
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._PROVIDER_BUSY.clear()

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(64)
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
        bunny_bridge.check_current = self._saved_check
        bunny_bridge.bunny_api.ordered_keys = self._saved_keys
        bunny_bridge._CONTROL_TOKEN = self._saved_token
        bunny_bridge.LISTEN = self._saved_listen
        bunny_bridge._MANUAL_PIN = self._saved_pin
        bunny_bridge._CHECK_AT = self._saved_check_at
        bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR, \
            bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE = self._saved
        bunny_bridge._CACHE["status"], bunny_bridge._CACHE["places"] = \
            self._saved_cache[0]["status"], self._saved_cache[0]["places"]
        bunny_bridge._CACHE_BUSY.update(self._saved_cache[1])
        bunny_bridge._LATENCY.clear()
        bunny_bridge._LATENCY.update(self._saved_latency)
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_ROWS.update(self._saved_rows)
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._PROVIDER_FAIL.update(self._saved_fail)
        _helpers.remove_tree(self.base)

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _addr = self.server.accept()
            except OSError:
                return
            threading.Thread(target=bunny_bridge.handle_client,
                             args=(client,), daemon=True).start()

    def get(self, path, token="test-token", timeout=10):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            headers = {"X-Bridge-Token": token} if token is not None else {}
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, body
        finally:
            conn.close()

    def test_status_and_list_show_same_ping(self):
        bunny_bridge.record_latency("bunny", "frankfurt", True, 137)
        status, body = self.get("/bunny-bridge-status")
        self.assertEqual(status, 200, body)
        data = json.loads(body)
        if data.get("pending"):
            status, body = self.get("/bunny-bridge-status")
            data = json.loads(body)
        self.assertEqual(data["server"], "frankfurt")
        self.assertEqual(data["latency_ms"], 137)
        row = [item for item in data["servers"]
               if item["provider"] == "bunny" and item["key"] == "frankfurt"]
        self.assertEqual(row[0]["ping_ms"], 137)
        _status, places_body = self.get("/bunny-bridge-places")
        places = json.loads(places_body)["places"]
        current = [p for p in places if p["current"]]
        self.assertEqual(current[0]["ping_ms"], 137)
        # Пинг в статусе не зависит от старого значения в состоянии.
        bunny_bridge._state["latency_ms"] = 9999
        with bunny_bridge._lock:
            bunny_bridge._STATE_GEN += 1
        status, body = self.get("/bunny-bridge-status")
        data = json.loads(body)
        if not data.get("pending"):
            self.assertEqual(data["latency_ms"], 137)

    def test_unreachable_provider_is_paused(self):
        calls = {"n": 0}

        class DeadProvider(object):
            def servers(self):
                calls["n"] += 1
                raise RuntimeError("timeout")

        dead = DeadProvider()
        bunny_bridge.provider_servers("dead_test", dead, first_wait=1.0)
        deadline = time.time() + 2.0
        while calls["n"] == 0 and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(calls["n"], 1)
        # До конца паузы повторный запрос не запускает новую попытку.
        started = time.monotonic()
        for _index in range(5):
            self.assertEqual(
                bunny_bridge.provider_servers("dead_test", dead, first_wait=1.0), [])
        self.assertLess(time.monotonic() - started, 0.5)
        time.sleep(0.1)
        self.assertEqual(calls["n"], 1, "недоступный провайдер дёргался повторно")

    def test_switch_returns_fresh_status_at_once(self):
        bunny_bridge.check_current = lambda *args, **kwargs: None
        bunny_bridge._state["traffic_ok"] = True
        bunny_bridge._state["latency_ms"] = 400
        bunny_bridge.record_latency("bunny", "frankfurt", True, 400)
        status, body = self.get("/bunny-bridge-status")
        self.assertEqual(status, 200)
        if json.loads(body).get("pending"):
            self.get("/bunny-bridge-status")

        started = time.monotonic()
        status, body = self.get(
            "/bunny-bridge-switch?server=bunny%3Anetherlands_free")
        self.assertEqual(status, 200, body)
        took = time.monotonic() - started
        self.assertLess(took, 2.0, "переключение ждало сборку")

        started = time.monotonic()
        status, body = self.get("/bunny-bridge-status")
        took = time.monotonic() - started
        data = json.loads(body)
        self.assertFalse(data.get("pending"), body)
        self.assertLess(took, 2.0, "статус после переключения ждал сборку")
        self.assertEqual(data["server"], "netherlands_free")
        self.assertEqual(data["provider"], "bunny")
        self.assertIsNone(data["traffic_ok"],
                          "старый 'подключено' переехал на новый сервер")
        self.assertIsNone(data["latency_ms"],
                          "старый пинг переехал на новый сервер")


if __name__ == "__main__":
    unittest.main()
