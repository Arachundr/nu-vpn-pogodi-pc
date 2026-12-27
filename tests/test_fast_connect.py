# -*- coding: utf-8 -*-
"""Быстрое подключение и живой узел при сбое одного сайта (27.12.2026).

Сеть наружу не нужна: сокеты и dial_upstream подставные.
"""

import os
import socket
import sys
import threading
import time
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import bunny_bridge  # noqa: E402


class FakeSSL(object):
    def wrap_socket(self, sock, server_hostname=None):
        return sock


class FakeProvider(object):
    health_url = "https://core.telegram.org/"


def _serve(sock, responder):
    def run():
        try:
            responder(sock)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def _drop(sock):
    sock.recv(4096)


def _ok(sock):
    sock.recv(4096)
    sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")


def _hang(sock):
    time.sleep(3.0)


class DeepProbeBackupTest(unittest.TestCase):
    def _run(self, core_responder, backup_responder, timeout=3):
        def dial(provider_key, session, host, port, timeout=None):
            left, right = socket.socketpair()
            if host == "core.telegram.org":
                _serve(right, core_responder)
            else:
                _serve(right, backup_responder)
            return left

        with mock.patch.object(bunny_bridge, "dial_upstream", side_effect=dial), \
                mock.patch.object(bunny_bridge, "get_provider",
                                  return_value=FakeProvider()), \
                mock.patch.object(bunny_bridge.ssl, "create_default_context",
                                  return_value=FakeSSL()):
            return bunny_bridge._deep_probe("bunny", {}, timeout=timeout)

    def test_backup_site_keeps_node_alive(self):
        ok, detail = self._run(_drop, _ok)
        self.assertTrue(ok)
        self.assertIn("HTTP 200", detail)

    def test_both_down_raises_with_both_errors(self):
        with self.assertRaises(RuntimeError) as ctx:
            self._run(_drop, _drop)
        text = str(ctx.exception)
        self.assertIn("core.telegram.org", text)
        self.assertIn("api.ipify.org", text)

    def test_hanging_site_does_not_hold_probe_past_timeout(self):
        started = time.time()
        with self.assertRaises(RuntimeError):
            self._run(_hang, _ok, timeout=0.7)
        self.assertLess(time.time() - started, 2.5)


class FastCheckTest(unittest.TestCase):
    def test_quick_kick_is_not_rate_limited(self):
        calls = []
        saved = bunny_bridge.check_current
        saved_at = bunny_bridge._CHECK_AT
        bunny_bridge.check_current = lambda *a, **k: calls.append(1)
        bunny_bridge._CHECK_AT = time.time()
        try:
            bunny_bridge.kick_check(quick=True)
            bunny_bridge.kick_check(quick=True)
            time.sleep(0.3)
        finally:
            bunny_bridge.check_current = saved
            bunny_bridge._CHECK_AT = saved_at
        self.assertEqual(len(calls), 2)

    def test_health_switch_marks_traffic_ok(self):
        state = bunny_bridge._state
        keys = ("provider", "server", "fails", "autoswitch", "traffic_ok",
                "latency_ms", "last_error", "deep_error", "last_check",
                "last_deep_check")
        saved = {k: state.get(k) for k in keys}
        self.addCleanup(lambda: state.update(saved))
        state.update(provider="unified", server="old", fails=1, autoswitch=True,
                     traffic_ok=None, latency_ms=None)

        def fake_probe(server, timeout=None, force=False, provider_key=None,
                       deep=False):
            if server == "old":
                return False, None, "dead"
            return True, 123, ""

        def fake_switch(provider_key, server_key, reason=""):
            state["provider"] = provider_key
            state["server"] = server_key
            state["fails"] = 0
            state["traffic_ok"] = None
            return True

        with mock.patch.object(bunny_bridge, "probe_server", side_effect=fake_probe), \
                mock.patch.object(bunny_bridge, "_next_usable_candidate",
                                  return_value=(("unified", "cand"), [])), \
                mock.patch.object(bunny_bridge, "switch_target", side_effect=fake_switch), \
                mock.patch.object(bunny_bridge, "note_node_result"), \
                mock.patch.object(bunny_bridge, "log", lambda *a, **k: None):
            self.assertFalse(bunny_bridge.check_current())
        self.assertEqual(state["server"], "cand")
        self.assertTrue(state["traffic_ok"])
        self.assertEqual(state["latency_ms"], 123)


class DirectApiTest(unittest.TestCase):
    def test_api_requests_bypass_system_proxy(self):
        opener = urllib.request._opener
        self.assertIsNotNone(opener)
        handlers = [h for h in opener.handlers
                    if isinstance(h, urllib.request.ProxyHandler)]
        # Пустой ProxyHandler({}) не ставит ни одного прокси-обработчика:
        # значит, urlopen не возьмёт HTTP_PROXY/системный прокси.
        self.assertEqual(handlers, [])

    def test_session_request_does_not_recreate_default_opener(self):
        # context=... заставил бы urlopen собрать новый opener с прокси из env,
        # и запрос к API снова ушёл бы в собственный мост (502 при старте).
        import bunny_api
        captured = {}

        def fake_urlopen(req, timeout=None, **kw):
            captured.update(kw)
            raise RuntimeError("stop")

        with mock.patch.object(urllib.request, "urlopen", fake_urlopen):
            with self.assertRaises(bunny_api.SessionError):
                bunny_api.request_session("frankfurt_backup_14", "install")
        self.assertNotIn("context", captured)


if __name__ == "__main__":
    unittest.main()
