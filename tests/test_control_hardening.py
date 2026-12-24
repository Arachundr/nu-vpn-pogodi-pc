# -*- coding: utf-8 -*-
"""Защита моста от залипаний: лимит соединений, кэш статуса, ручной выбор.

Эти тесты появились после трёх реальных поломок (13.12.2026):
  1. окно получало 503, когда ProxyBridge занимал все слоты соединений;
  2. /status ждал каталоги провайдеров десятки секунд;
  3. автопереключение отбирало сервер, выбранный человеком.

Сеть наружу не нужна: мост поднимается на свободном порту, провайдеры
статически известны (bunny + browsec), probe_server подменяется.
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


class HardeningTest(unittest.TestCase):
    def setUp(self):
        self.base, self.settings_path, self.logs = _helpers.make_temp_app()
        self._saved = (bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR,
                       bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE)
        self._saved_token = bunny_bridge._CONTROL_TOKEN
        self._saved_listen = bunny_bridge.LISTEN
        self._saved_keys = bunny_bridge.bunny_api.ordered_keys
        self._saved_cache = (dict(bunny_bridge._CACHE),
                             dict(bunny_bridge._CACHE_BUSY))
        self._saved_pin = bunny_bridge._MANUAL_PIN
        self._saved_check_at = bunny_bridge._CHECK_AT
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
            started = time.monotonic()
            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, body, time.monotonic() - started
        finally:
            conn.close()

    # 1. Служебный запрос не должен упираться в лимит соединений.

    def test_control_survives_full_conn_slots(self):
        drained = 0
        while bunny_bridge._conn_slots.acquire(blocking=False):
            drained += 1
            if drained > 400:
                break
        try:
            status, body, took = self.get("/bunny-bridge-ping")
            self.assertEqual(status, 200, body)
            self.assertTrue(body.startswith("OK "), body)
            self.assertLess(took, 2.0)
            # Оконный статус тоже должен пройти.
            status, body, took = self.get("/bunny-bridge-status")
            self.assertEqual(status, 200, body)
            self.assertNotIn("too many connections", body)
            self.assertLess(took, 6.0)
        finally:
            for _index in range(drained):
                bunny_bridge._conn_slots.release()

    def test_traffic_still_gets_503_at_limit(self):
        it = self.get("/bunny-bridge-status")  # прогреть кэш, слоты свободны
        self.assertEqual(it[0], 200)
        drained = 0
        while bunny_bridge._conn_slots.acquire(blocking=False):
            drained += 1
            if drained > 400:
                break
        try:
            # Обычный прокси-запрос (не служебный) обязан получить отказ.
            status, body, _took = self.get("http://example.com/", token=None)
            self.assertEqual(status, 503, body)
        finally:
            for _index in range(drained):
                bunny_bridge._conn_slots.release()

    # 2. Статус отвечает из кэша, даже если сборка зависла.

    def test_status_answers_while_builder_is_slow(self):
        status, body, _took = self.get("/bunny-bridge-status")
        self.assertEqual(status, 200, body)
        first = json.loads(body)
        self.assertEqual(first["server"], "frankfurt")

        calls = {"n": 0}

        def slow_build():
            calls["n"] += 1
            time.sleep(3)
            data = dict(first)
            data["server"] = "netherlands_free"
            return data

        saved = bunny_bridge._status_build
        bunny_bridge._status_build = slow_build
        try:
            threads = []
            results = []
            for _index in range(4):
                thread = threading.Thread(
                    target=lambda: results.append(self.get("/bunny-bridge-status")))
                thread.start()
                threads.append(thread)
            for thread in threads:
                thread.join(timeout=5)
            for status, body, took in results:
                self.assertEqual(status, 200)
                self.assertLess(took, 2.0, "статус ждал медленную сборку")
                self.assertEqual(json.loads(body)["server"], "frankfurt",
                                 "должен отдаваться прошлый удачный ответ")
            self.assertLessEqual(calls["n"], 1,
                                 "вторая сборка запускалась параллельно")
        finally:
            bunny_bridge._status_build = saved

    def test_first_status_is_pending_not_blocking(self):
        def slow_build():
            time.sleep(3)
            return {"ok": True, "server": "x"}

        saved = bunny_bridge._status_build
        bunny_bridge._status_build = slow_build
        try:
            status, body, took = self.get("/bunny-bridge-status")
            self.assertEqual(status, 200)
            self.assertLess(took, 2.0, "первый статус не должен ждать сборку")
            self.assertTrue(json.loads(body).get("pending"), body)
        finally:
            bunny_bridge._status_build = saved
            time.sleep(3.2)  # дать фоновой сборке закончить
            bunny_bridge._CACHE["status"] = None
            bunny_bridge._CACHE_BUSY["status"] = False

    # 3. Мёртвый сервер меняется, даже если его выбрали руками; живой ручной
    #    выбор проверками не трогается.

    def test_dead_manual_server_is_not_held_for_five_minutes(self):
        from unittest import mock
        calls = []

        def fake_candidate(tried, port):
            calls.append(tried)
            return None, []

        bunny_bridge._MANUAL_PIN = time.time() + 100
        with mock.patch.object(bunny_bridge, "probe_server",
                               return_value=(False, None, "dead")), \
                mock.patch.object(bunny_bridge, "_next_usable_candidate",
                                  side_effect=fake_candidate):
            bunny_bridge._state["fails"] = 1
            bunny_bridge._state["autoswitch"] = True
            bunny_bridge.check_current()
        self.assertTrue(calls, "мёртвый узел должен смениться без 5 минут ожидания")

    def test_live_manual_server_is_not_switched(self):
        from unittest import mock
        calls = []

        def fake_candidate(tried, port):
            calls.append(tried)
            return (("bunny", "vienna_free"), [])

        bunny_bridge._MANUAL_PIN = time.time() + 100
        with mock.patch.object(bunny_bridge, "probe_server",
                               return_value=(True, 100, "")), \
                mock.patch.object(bunny_bridge, "_next_usable_candidate",
                                  side_effect=fake_candidate):
            bunny_bridge._state["fails"] = 0
            bunny_bridge._state["autoswitch"] = True
            bunny_bridge.check_current()
        self.assertEqual(calls, [], "живой ручной сервер не трогаем")

    def test_manual_switch_sets_pin_and_kicks_check(self):
        checked = {"n": 0}
        started = threading.Event()

        def fake_check(*args, **kwargs):
            checked["n"] += 1
            started.set()

        saved = bunny_bridge.check_current
        bunny_bridge.check_current = fake_check
        bunny_bridge._CHECK_AT = 0
        try:
            before = time.time()
            status, body, _took = self.get(
                "/bunny-bridge-switch?server=bunny%3Anetherlands_free")
            self.assertEqual(status, 200, body)
            self.assertTrue(json.loads(body)["ok"], body)
            self.assertGreaterEqual(bunny_bridge._MANUAL_PIN, before + 200)
            self.assertTrue(started.wait(2), "проверка трафика не запустилась")
            self.assertEqual(checked["n"], 1)
        finally:
            bunny_bridge.check_current = saved

    def test_kick_check_is_rate_limited(self):
        calls = []
        saved = bunny_bridge.check_current
        bunny_bridge.check_current = lambda *args, **kwargs: calls.append(time.time())
        try:
            bunny_bridge._CHECK_AT = 0
            bunny_bridge.kick_check()
            bunny_bridge.kick_check()
            time.sleep(0.6)
        finally:
            bunny_bridge.check_current = saved
            bunny_bridge._CHECK_AT = 0
        self.assertEqual(len(calls), 1, "две проверки подряд — только одна")

    def test_stale_build_does_not_overwrite_newer_state(self):
        self.get("/bunny-bridge-status")  # прогреть кэш
        started = threading.Event()

        def slow_build():
            started.set()
            time.sleep(1.0)
            return {"ok": True, "server": "STALE"}

        saved = bunny_bridge._status_build
        bunny_bridge._status_build = slow_build
        try:
            thread = threading.Thread(target=lambda: self.get("/bunny-bridge-status"))
            thread.start()
            self.assertTrue(started.wait(2))
            # Пока сборка шла, сервер переключили: её ответ уже неверный.
            bunny_bridge._STATE_GEN += 1
            thread.join(timeout=3)
            time.sleep(1.2)
            # Фоновый поток проверки может честно сбросить кэш в None — это
            # тоже не запись устаревшего ответа.
            with bunny_bridge._CACHE_LOCK:
                current = bunny_bridge._CACHE.get("status")
            if current is not None:
                self.assertNotEqual(current.get("server"), "STALE",
                                    "запоздавший ответ перезаписал новый статус")
        finally:
            bunny_bridge._status_build = saved
            bunny_bridge._CACHE["status"] = None
            bunny_bridge._CACHE_BUSY["status"] = False

    def test_autoswitch_flag_off_still_allows_manual(self):
        status, body, _took = self.get("/bunny-bridge-autoswitch?on=0")
        self.assertEqual(status, 200, body)
        status, body, _took = self.get(
            "/bunny-bridge-switch?server=bunny%3Avienna_free")
        self.assertEqual(status, 200, body)
        self.assertTrue(json.loads(body)["ok"], body)
        self.assertEqual(json.loads(body)["server"], "vienna_free")


if __name__ == "__main__":
    unittest.main()
