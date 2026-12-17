# -*- coding: utf-8 -*-
"""Single-flight: параллельные запросы не превращаются в шторм к API.

Аудит 23.11: после перезапуска моста шесть потоков одновременно шли в API
провайдера (Browsec — список стран, Bunny — сессия), что давало 429.
Теперь на каждый ключ один сетевой запрос, остальные ждут результат.
"""

import json
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import bunny_api  # noqa: E402
import providers  # noqa: E402


def _run_parallel(call, threads=8):
    """Запускает call() в нескольких потоках одновременно, возвращает результаты."""
    barrier = threading.Barrier(threads)
    results = []
    errors = []
    lock = threading.Lock()

    def worker():
        try:
            barrier.wait(timeout=5)
            value = call()
            with lock:
                results.append(value)
        except Exception as e:  # noqa: BLE001 - тест должен увидеть любую ошибку
            with lock:
                errors.append(e)

    pool = [threading.Thread(target=worker) for _ in range(threads)]
    for t in pool:
        t.start()
    for t in pool:
        t.join(timeout=10)
    return results, errors


class SessionSingleFlightTest(unittest.TestCase):
    def setUp(self):
        self._saved = bunny_api.request_session
        self.calls = 0
        self.calls_lock = threading.Lock()

    def tearDown(self):
        bunny_api.request_session = self._saved

    def _fake_request(self, server_key, install_id):
        # Медленный ответ: без single-flight все восемь потоков успевают войти.
        with self.calls_lock:
            self.calls += 1
        time.sleep(0.2)
        return {"host": "proxy.test", "port": 443, "username": "",
                "password": "", "expires_at": int(time.time() * 1000) + 600000,
                "source": "api"}

    def test_one_api_request_for_parallel_gets(self):
        bunny_api.request_session = self._fake_request
        manager = bunny_api.SessionManager("install-test", log=lambda m: None,
                                           allow_browser_cache=False)
        results, errors = _run_parallel(lambda: manager.get("frankfurt"))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(self.calls, 1, "должен уйти ровно один запрос сессии")
        self.assertEqual(len({r["host"] for r in results}), 1)

    def test_force_does_not_stampede(self):
        bunny_api.request_session = self._fake_request
        manager = bunny_api.SessionManager("install-test", log=lambda m: None,
                                           allow_browser_cache=False)
        results, errors = _run_parallel(lambda: manager.get("frankfurt", force=True))
        self.assertEqual(errors, [])
        self.assertEqual(self.calls, 1)
        self.assertEqual(len(results), 8)

    def test_503_is_cached_and_not_repeated(self):
        calls = [0]

        def fail(server_key, install_id, timeout=15):
            calls[0] += 1
            raise bunny_api.SessionError(
                'api http 503 {"success":false,"error":"proxy_auth_session_unavailable"}')

        bunny_api.request_session = fail
        manager = bunny_api.SessionManager("install-test", log=lambda m: None,
                                           allow_browser_cache=False)
        for _ in range(3):
            with self.assertRaises(bunny_api.SessionError):
                manager.get("vienna_free_3")
        self.assertEqual(calls[0], 1, "после 503 API не должно дёргаться снова")


class _FakeResponse(object):
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ProviderSingleFlightTest(unittest.TestCase):
    def setUp(self):
        self._saved = providers.urllib.request.urlopen
        self.calls = 0
        self.calls_lock = threading.Lock()

    def tearDown(self):
        providers.urllib.request.urlopen = self._saved

    def _fake_urlopen(self, request, timeout=None, context=None):
        with self.calls_lock:
            self.calls += 1
        time.sleep(0.2)
        return _FakeResponse({"countries": {
            "de": {"servers": [{"host": "9.9.9.9", "port": 443}]},
        }})

    def test_browsec_pool_loaded_once(self):
        providers.urllib.request.urlopen = self._fake_urlopen
        provider = providers.BrowsecProvider(
            "browsec", {"type": "browsec", "cid": "local-test"}, log=lambda m: None)
        results, errors = _run_parallel(lambda: provider.get("de"))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(self.calls, 1, "список стран должен грузиться один раз")
        self.assertEqual({r["host"] for r in results}, {"9.9.9.9"})

    def test_json_config_fetched_once(self):
        calls = [0]
        calls_lock = threading.Lock()

        def fake_fetch():
            with calls_lock:
                calls[0] += 1
            time.sleep(0.2)
            return {"servers": ["1.1.1.1:8080"]}

        provider = providers.JsonConfigProvider(
            "dp", {"type": "json_config", "url": "http://example.invalid/list"},
            log=lambda m: None)
        provider._fetch = fake_fetch
        results, errors = _run_parallel(lambda: provider.get())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(calls[0], 1, "конфиг провайдера должен грузиться один раз")


if __name__ == "__main__":
    unittest.main()
