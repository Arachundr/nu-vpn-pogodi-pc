# -*- coding: utf-8 -*-
"""Правки после аудита 18.12.2026: один список, быстрый переход, честная проба.

Сеть наружу не нужна: провайдеры и сокеты подставные.
"""

import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import bunny_api  # noqa: E402
import bunny_bridge  # noqa: E402


class _FakeSocket(object):
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def shutdown(self, _how):
        pass


class HedgeTunnelTest(unittest.TestCase):
    def setUp(self):
        self._saved_auto = bunny_bridge._state["autoswitch"]
        self._saved_hedge = bunny_bridge.HEDGE_DELAY
        self._saved_dial = bunny_bridge.DIAL_TIMEOUT
        bunny_bridge._state["autoswitch"] = True
        bunny_bridge.HEDGE_DELAY = 0.2
        bunny_bridge.DIAL_TIMEOUT = 1.5
        saved_fails = dict(bunny_bridge._NODE_FAILS)
        self.addCleanup(self._restore, saved_fails)

    def _restore(self, saved_fails):
        bunny_bridge._state["autoswitch"] = self._saved_auto
        bunny_bridge.HEDGE_DELAY = self._saved_hedge
        bunny_bridge.DIAL_TIMEOUT = self._saved_dial
        bunny_bridge._NODE_FAILS.clear()
        bunny_bridge._NODE_FAILS.update(saved_fails)

    def _candidates(self):
        return [((("alt", "s1"), [])), ((None, []))]

    @mock.patch.object(bunny_bridge, "switch_target")
    @mock.patch.object(bunny_bridge, "note_node_result")
    @mock.patch.object(bunny_bridge, "get_session", return_value={"host": "x"})
    def test_current_hangs_alternate_wins_fast(self, _get, _note, switched):
        calls = []

        def fake_dial(provider, _session, _host, _port, timeout=None):
            calls.append(provider)
            if provider == "slow":
                time.sleep(5)
                raise TimeoutError("timed out")
            return _FakeSocket()

        with mock.patch.object(bunny_bridge, "current_provider",
                               return_value="slow"), \
                mock.patch.object(bunny_bridge, "current_server",
                                  return_value="s0"), \
                mock.patch.object(bunny_bridge, "port_error", return_value=None), \
                mock.patch.object(bunny_bridge, "_next_usable_candidate",
                                  side_effect=self._candidates()), \
                mock.patch.object(bunny_bridge, "dial_upstream",
                                  side_effect=fake_dial):
            started = time.monotonic()
            _upstream, used = bunny_bridge.open_tunnel("api.telegram.org", 443)
            took = time.monotonic() - started
        self.assertEqual(used, "s1")
        self.assertLess(took, 1.2, "зависший текущий узел не должен держать соединение")
        switched.assert_called_once_with("alt", "s1", reason="auto after failure")

    @mock.patch.object(bunny_bridge, "switch_target")
    @mock.patch.object(bunny_bridge, "note_node_result")
    @mock.patch.object(bunny_bridge, "get_session", return_value={"host": "x"})
    def test_healthy_current_does_not_race_alternates(self, _get, _note, switched):
        calls = []

        def fake_dial(provider, _session, _host, _port, timeout=None):
            calls.append(provider)
            return _FakeSocket()

        with mock.patch.object(bunny_bridge, "current_provider",
                               return_value="fast"), \
                mock.patch.object(bunny_bridge, "current_server",
                                  return_value="s0"), \
                mock.patch.object(bunny_bridge, "port_error", return_value=None), \
                mock.patch.object(bunny_bridge, "_next_usable_candidate",
                                  side_effect=self._candidates()), \
                mock.patch.object(bunny_bridge, "dial_upstream",
                                  side_effect=fake_dial):
            _upstream, used = bunny_bridge.open_tunnel("api.telegram.org", 443)
        self.assertEqual(used, "s0")
        self.assertEqual(calls, ["fast"], "запасные не должны дёргаться, пока текущий жив")
        switched.assert_not_called()


class DeepProbeTest(unittest.TestCase):
    def _probe(self, response):
        left, right = socket.socketpair()

        def server():
            try:
                right.recv(4096)
                right.sendall(response)
            finally:
                right.close()

        thread = threading.Thread(target=server, daemon=True)
        thread.start()

        class FakeSSL(object):
            def wrap_socket(self, sock, server_hostname=None):
                return sock

        fake_provider = type("P", (), {"health_url": "https://core.telegram.org/"})()
        try:
            with mock.patch.object(bunny_bridge, "dial_upstream",
                                   return_value=left), \
                    mock.patch.object(bunny_bridge, "get_provider",
                                      return_value=fake_provider), \
                    mock.patch.object(bunny_bridge.ssl, "create_default_context",
                                      return_value=FakeSSL()):
                return bunny_bridge._deep_probe("bunny", {}, timeout=3)
        finally:
            try:
                left.close()
            except OSError:
                pass
            thread.join(timeout=2)

    def test_short_body_is_not_connected(self):
        raw = (b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")
        with self.assertRaises(RuntimeError) as ctx:
            self._probe(raw)
        self.assertIn("мало данных", str(ctx.exception))

    def test_real_payload_passes(self):
        body = b"x" * 20000
        raw = (b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
               + b"\r\n\r\n" + body)
        ok, detail = self._probe(raw)
        self.assertTrue(ok)
        self.assertIn("HTTP 200", detail)


class SingleListTest(unittest.TestCase):
    class FakeUnified(object):
        enabled = True

        def __init__(self):
            self._lock = threading.Lock()
            entries = {
                "bunny:frankfurt_backup_18": {
                    "id": "bunny:frankfurt_backup_18", "source": "bunny",
                    "key": "frankfurt_backup_18", "label": "Германия · BN"},
                "censor:ct-relay-ru-12": {
                    "id": "censor:ct-relay-ru-12", "source": "censor",
                    "key": "ct-relay-ru-12", "label": "Россия · CT"},
            }
            self._entries = entries

        def servers(self):
            return [(k, v["label"]) for k, v in self._entries.items()]

        def _read_cache(self):
            return None

    class FakeBunny(object):
        enabled = True

        def servers(self):
            return [("frankfurt_backup_18", "Франкфурт"),
                    ("frankfurt_backup_7", "Франкфурт"),
                    ("vienna_free", "Вена")]

    class FakeBrowsec(object):
        enabled = True

        def servers(self):
            return [("lv", "Browsec Латвия")]

    def setUp(self):
        self._saved = dict(bunny_bridge._providers)
        self._saved_rows = dict(bunny_bridge._PROVIDER_ROWS)
        self._saved_fail = dict(bunny_bridge._PROVIDER_FAIL)
        self._saved_latency = dict(bunny_bridge._LATENCY)
        bunny_bridge._providers = {
            "unified": self.FakeUnified(),
            "bunny": self.FakeBunny(),
            "browsec": self.FakeBrowsec(),
        }
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._LATENCY.clear()

    def tearDown(self):
        bunny_bridge._providers = self._saved
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_ROWS.update(self._saved_rows)
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._PROVIDER_FAIL.update(self._saved_fail)
        bunny_bridge._LATENCY.clear()
        bunny_bridge._LATENCY.update(self._saved_latency)

    def test_no_duplicates_and_no_dead_bunny_keys(self):
        with mock.patch.object(bunny_bridge.providers, "enabled_order",
                               return_value=["unified", "bunny", "browsec"]):
            rows = bunny_bridge.server_rows()
        pairs = [(r["provider"], r["key"]) for r in rows]
        self.assertIn(("unified", "bunny:frankfurt_backup_18"), pairs)
        self.assertIn(("browsec", "lv"), pairs)
        self.assertNotIn(("bunny", "frankfurt_backup_18"), pairs,
                         "дубль того же узла не должен показываться")
        self.assertFalse(any(p == "bunny" for p, _k in pairs),
                         "мёртвые ключи Bunny не должны попадать в список")

    def test_candidate_chain_skips_duplicates(self):
        with mock.patch.object(bunny_bridge.providers, "enabled_order",
                               return_value=["unified", "bunny", "browsec"]):
            chain = bunny_bridge._candidate_chain()
        self.assertIn(("unified", "bunny:frankfurt_backup_18"), chain)
        self.assertIn(("unified", "censor:ct-relay-ru-12"), chain)
        self.assertNotIn(("bunny", "frankfurt_backup_18"), chain)
        self.assertNotIn(("bunny", "vienna_free"), chain)


class BrowserFallbackTest(unittest.TestCase):
    def test_session_without_server_key_is_rejected(self):
        manager = bunny_api.SessionManager("install", allow_browser_cache=True)
        wrong = {"host": "1.2.3.4", "port": 8080, "scheme": "http",
                 "username": "u", "password": "p", "expires_at": 9999999999999}
        with mock.patch.object(bunny_api, "request_session",
                               side_effect=bunny_api.SessionError("api http 503")), \
                mock.patch.object(bunny_api, "read_browser_sessions",
                                  return_value=[wrong]):
            with self.assertRaises(bunny_api.SessionError):
                manager.get("frankfurt_backup_18")

    def test_session_with_matching_key_is_used(self):
        manager = bunny_api.SessionManager("install", allow_browser_cache=True)
        good = {"host": "1.2.3.4", "port": 8080, "scheme": "http",
                "username": "u", "password": "p", "expires_at": 9999999999999,
                "server_key": "frankfurt_backup_18"}
        with mock.patch.object(bunny_api, "request_session",
                               side_effect=bunny_api.SessionError("api http 503")), \
                mock.patch.object(bunny_api, "read_browser_sessions",
                                  return_value=[good]):
            got = manager.get("frankfurt_backup_18")
        self.assertEqual(got["host"], "1.2.3.4")


if __name__ == "__main__":
    unittest.main()
