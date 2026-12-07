# -*- coding: utf-8 -*-
"""Unified-провайдер: фильтр status, сортировка ping, кэш-фолбэк, пауза узла.

Сеть не используется: каталог кладётся в дисковый кэш, url указывает на
заведомо закрытый порт (мгновенный отказ), поэтому проверяется именно
фолбэк на кэш.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import providers  # noqa: E402
import bunny_bridge  # noqa: E402

DEAD_URL = "http://127.0.0.1:1/catalog.json"

CATALOG = {
    "version": 1,
    "servers": [
        {"id": "bunny:slow", "source": "bunny", "key": "slow",
         "label": "Bunny slow", "scheme": "http", "host": "10.0.0.2",
         "port": 6443, "needs_auth": True, "ping_ms": 500, "status": "ok"},
        {"id": "censor:fast", "source": "censor", "key": "fast",
         "label": "CT fast", "scheme": "https", "host": "10.0.0.1",
         "port": 45678, "needs_auth": False, "ping_ms": 100, "status": "ok"},
        {"id": "dp:auto", "source": "dp", "key": "auto",
         "label": "DP auto", "scheme": "http", "host": "10.0.0.3",
         "port": 8000, "needs_auth": True, "ping_ms": None, "status": "ok"},
        {"id": "browsec:lv", "source": "browsec", "key": "lv",
         "label": "Browsec fail", "scheme": "https", "host": "10.0.0.4",
         "port": 443, "needs_auth": False, "ping_ms": 50, "status": "fail"},
    ],
}


class _FakeDelegate(object):
    def __init__(self, session):
        self.session = dict(session)
        self.invalidated = []

    def get(self, key=None, force=False):
        return dict(self.session)

    def invalidate(self, key=None):
        self.invalidated.append(key)


class UnifiedCatalogTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="unified-test-")
        self.cache = os.path.join(self.dir, "catalog.json")
        providers.UnifiedProvider("unified", {
            "type": "unified", "url": DEAD_URL, "cache_path": self.cache,
            "timeout": 1,
        }, log=lambda m: None)._write_cache(CATALOG)

    def tearDown(self):
        _helpers.remove_tree(self.dir)

    def _provider(self):
        return providers.UnifiedProvider("unified", {
            "type": "unified", "url": DEAD_URL, "cache_path": self.cache,
            "timeout": 1,
        }, log=lambda m: None)

    def test_only_ok_and_sorted_by_ping_null_last(self):
        provider = self._provider()
        keys = [key for key, _title in provider.servers()]
        self.assertEqual(keys, ["censor:fast", "bunny:slow", "dp:auto"])

    def test_network_failure_falls_back_to_disk_cache(self):
        provider = self._provider()

        def boom():
            raise OSError("network down")

        provider._http_catalog = boom
        keys = [key for key, _title in provider.servers()]
        self.assertEqual(keys, ["censor:fast", "bunny:slow", "dp:auto"])

    def test_censor_session_direct_https_no_auth(self):
        provider = self._provider()
        session = provider.get("censor:fast", force=True)
        self.assertEqual(session["host"], "10.0.0.1")
        self.assertEqual(session["port"], 45678)
        self.assertEqual(session["scheme"], "https")
        self.assertEqual(session["username"], "")
        self.assertEqual(session["password"], "")
        self.assertEqual(session["source"], "censor:fast")

    def test_bunny_session_from_delegate(self):
        provider = self._provider()
        fake = _FakeDelegate({"host": "7.7.7.7", "port": 8080,
                              "username": "u", "password": "p",
                              "expires_at": 1, "source": "api"})
        provider.bind({"bunny": fake})
        session = provider.get("bunny:slow", force=True)
        self.assertEqual(session["host"], "7.7.7.7")
        self.assertEqual(session["source"], "bunny:slow")
        provider.invalidate("bunny:slow")
        self.assertEqual(fake.invalidated, ["slow"])

    def test_node_port_policy(self):
        provider = self._provider()
        self.assertEqual(provider.node_allow_ports("censor:fast"), [443])
        self.assertIsNone(provider.node_allow_ports("bunny:slow"))

    def test_candidates_exclude_current(self):
        provider = self._provider()
        cands = provider.candidates(limit=2, exclude={"censor:fast"})
        self.assertEqual([c["id"] for c in cands], ["bunny:slow", "dp:auto"])

    def test_unknown_node_raises(self):
        provider = self._provider()
        with self.assertRaises(providers.ProviderError):
            provider.get("nope", force=True)


class NodePauseTest(unittest.TestCase):
    def setUp(self):
        bunny_bridge._NODE_FAILS.clear()

    def tearDown(self):
        bunny_bridge._NODE_FAILS.clear()

    def test_two_failures_pause_then_success_clears(self):
        pair = ("test-provider", "test-node")
        bunny_bridge.note_node_result(*pair, False)
        self.assertFalse(bunny_bridge.node_paused(*pair))
        bunny_bridge.note_node_result(*pair, False)
        self.assertTrue(bunny_bridge.node_paused(*pair))
        bunny_bridge.note_node_result(*pair, True)
        self.assertFalse(bunny_bridge.node_paused(*pair))


if __name__ == "__main__":
    unittest.main()
