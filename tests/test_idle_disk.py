# -*- coding: utf-8 -*-
"""Спящий винт: фоновые повторы не пишут в журнал и не переписывают кэш.

Проверяется, что одинаковые данные и повторные отказы не трогают диск:
на спящем HDD каждая такая запись — раскрутка и подвисание.
"""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import bunny_api  # noqa: E402
import bunny_bridge  # noqa: E402
import providers  # noqa: E402


class _BadProvider(object):
    def servers(self):
        raise RuntimeError("нет сети")


class IdleDiskTest(unittest.TestCase):
    def setUp(self):
        self.base, self.settings_path, self.logs = _helpers.make_temp_app()
        self._saved = (bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR,
                       bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE)
        _helpers.point_bridge_at(bunny_bridge, self.settings_path, self.logs)
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._PROVIDER_FAIL_LOGGED.clear()
        bunny_bridge._PROVIDER_BUSY.clear()

    def tearDown(self):
        bunny_bridge._PROVIDER_ROWS.clear()
        bunny_bridge._PROVIDER_FAIL.clear()
        bunny_bridge._PROVIDER_FAIL_LOGGED.clear()
        bunny_bridge._PROVIDER_BUSY.clear()
        bunny_bridge.SETTINGS, bunny_bridge.CONFIG_DIR, \
            bunny_bridge.LOGS_DIR, bunny_bridge.LOG_FILE = self._saved
        _helpers.remove_tree(self.base)

    def _log_text(self):
        try:
            with open(bunny_bridge.LOG_FILE, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def test_provider_failure_logged_once_per_episode(self):
        bad = _BadProvider()
        bunny_bridge.provider_servers("bad", bad, first_wait=1.0, ttl=0)
        bunny_bridge._PROVIDER_FAIL.clear()  # пауза прошла, пробуем снова
        bunny_bridge.provider_servers("bad", bad, first_wait=1.0, ttl=0)
        self.assertEqual(self._log_text().count("bad: список не получен"), 1)

    def test_health_failure_logged_once_per_episode(self):
        saved_probe = bunny_bridge.probe_server
        saved_note = bunny_bridge.note_node_result
        with bunny_bridge._lock:
            saved_state = dict(bunny_bridge._state)
            bunny_bridge._state.update(provider="p", server="s",
                                       fails=0, autoswitch=False)
        try:
            bunny_bridge.probe_server = lambda *a, **k: (False, None, "boom")
            bunny_bridge.note_node_result = lambda *a, **k: None
            bunny_bridge.check_current()
            bunny_bridge.check_current()
        finally:
            bunny_bridge.probe_server = saved_probe
            bunny_bridge.note_node_result = saved_note
            with bunny_bridge._lock:
                bunny_bridge._state.clear()
                bunny_bridge._state.update(saved_state)
        self.assertEqual(self._log_text().count("health p:s: FAIL"), 1)

    def test_unified_unchanged_catalog_not_rewritten(self):
        tmp = tempfile.mkdtemp(prefix="idle-unified-")
        try:
            cache = os.path.join(tmp, "catalog.json")
            logs = []
            prov = providers.UnifiedProvider("unified", {
                "type": "unified", "cache_path": cache, "timeout": 1,
            }, log=logs.append)
            prov._http_catalog = lambda: {
                "servers": [{"id": "u:1", "source": "bunny", "key": "1",
                             "host": "10.0.0.1", "port": 6443,
                             "status": "ok"}]}
            prov._load()
            before = os.stat(cache).st_mtime_ns
            time.sleep(0.02)
            prov._ts = 0.0  # будто прошёл cache_ttl
            prov._load()
            self.assertEqual(os.stat(cache).st_mtime_ns, before)
        finally:
            _helpers.remove_tree(tmp)

    def test_unified_failure_keeps_memory_and_logs_once(self):
        tmp = tempfile.mkdtemp(prefix="idle-unified-fail-")
        try:
            cache = os.path.join(tmp, "catalog.json")
            logs = []
            prov = providers.UnifiedProvider("unified", {
                "type": "unified", "cache_path": cache, "timeout": 1,
            }, log=logs.append)
            prov._http_catalog = lambda: {
                "servers": [{"id": "u:1", "source": "bunny", "key": "1",
                             "host": "10.0.0.1", "port": 6443,
                             "status": "ok"}]}
            prov._load()
            reads = []
            orig_read = prov._read_cache

            def counted_read():
                reads.append(1)
                return orig_read()

            prov._read_cache = counted_read
            prov._http_catalog = lambda: (_ for _ in ()).throw(OSError("нет сети"))
            for _ in range(2):
                prov._ts = 0.0
                prov._load()
            self.assertEqual([k for k, _t in prov.servers()], ["u:1"])
            self.assertEqual(len(reads), 0)  # в памяти есть список — диск не читаем
            fails = [m for m in logs if "каталог недоступен" in m]
            self.assertEqual(len(fails), 1)
        finally:
            _helpers.remove_tree(tmp)

    def test_anonvpn_same_nodes_and_creds_not_rewritten(self):
        tmp = tempfile.mkdtemp(prefix="idle-anonvpn-")
        try:
            cache = os.path.join(tmp, "anonvpn_cache.json")
            prov = providers.AnonVpnProvider("anonvpn", {
                "cache_path": cache}, log=lambda m: None)
            writes = []
            orig_write = prov._cache_write

            def counted_write():
                writes.append(1)
                return orig_write()

            prov._cache_write = counted_write
            nodes = {"1.2.3.4:8080": {"host": "1.2.3.4", "port": 8080,
                                     "title": "n"}}
            prov._domain = "d"
            prov._cache_save_nodes(nodes)
            prov._cache_save_nodes(dict(nodes))
            self.assertEqual(len(writes), 1)
            expires = time.time() + 3600
            updates = {"1.2.3.4:8080": (expires,
                                        {"username": "u", "password": "p"})}
            prov._cache_save_creds(updates)
            prov._cache_save_creds(updates)
            self.assertEqual(len(writes), 2)
        finally:
            _helpers.remove_tree(tmp)

    def test_bunny_catalog_same_keys_not_rewritten(self):
        tmp = tempfile.mkdtemp(prefix="idle-bunny-catalog-")
        payload = {"servers": [{"key": "a", "product": "free",
                                "enabled": True}]}

        class _Resp(object):
            def read(self):
                return json.dumps(payload).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        saved_urlopen = bunny_api.urllib.request.urlopen
        path = os.path.join(tmp, "catalog_cache.json")
        try:
            bunny_api.urllib.request.urlopen = lambda *a, **k: _Resp()
            bunny_api._CATALOG_MEM.pop(path, None)
            self.assertEqual(bunny_api.catalog_keys(tmp, timeout=1), ["a"])
            # Делаем и память, и файл «старыми», чтобы пошёл запрос в сеть.
            bunny_api._CATALOG_MEM.pop(path, None)
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"at": 0, "keys": ["a"]}, f)
            before = os.stat(path).st_mtime_ns
            time.sleep(0.02)
            self.assertEqual(bunny_api.catalog_keys(tmp, timeout=1), ["a"])
            self.assertEqual(os.stat(path).st_mtime_ns, before)
        finally:
            bunny_api.urllib.request.urlopen = saved_urlopen
            bunny_api._CATALOG_MEM.pop(path, None)
            _helpers.remove_tree(tmp)


if __name__ == "__main__":
    unittest.main()
