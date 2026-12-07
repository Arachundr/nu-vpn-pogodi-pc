# -*- coding: utf-8 -*-
"""AnonVPN: подпись, HKDF, AES-256-CBC, снятие паддинга, конверт.

Сетевых запросов нет: только проверочные векторы, снятые с расширения
AnonVPN 3.3.4 и NIST/RFC.
"""

import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _helpers  # noqa: E402

import providers  # noqa: E402


class Sk2Test(unittest.TestCase):
    def test_second_signing_key(self):
        self.assertEqual(
            providers._anonvpn_sk2().hex(),
            "78ad245ee56b196886548689e0c3d155c61b3e9d2437ce3e3ca898b2cdbe29b0")


class SignTest(unittest.TestCase):
    def test_fixed_vector(self):
        uid = "u_fixed_0001"
        ts = 1796671409
        nonce = "00112233445566778899aabbccddeeff"
        sig, sig2 = providers._anonvpn_sign(uid, ts, nonce)
        self.assertEqual(
            sig, "f0cc05e5bb80a5e3a631f5db8d5cdf34fea68342cbc8239e4b8d5830bd0a331d")
        self.assertEqual(
            sig2, "533f14aff4c0645d7c6f1c1f6d98d6c2d267ec26bfb165fad10d9f3772173d7d")


class UidTest(unittest.TestCase):
    def test_uid_matches_template(self):
        uid = providers._anonvpn_new_uid()
        self.assertRegex(uid, r"^u_[0-9a-z]+_[0-9a-z]+$")
        self.assertEqual(len(uid.rsplit("_", 1)[1]), 8)


class AesTest(unittest.TestCase):
    KEY = bytes.fromhex(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    CT = bytes.fromhex(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
    PT = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")

    def test_cbc_nist_vector_without_padding(self):
        self.assertEqual(
            providers._aes256_cbc_decrypt(self.KEY, self.IV, self.CT), self.PT)

    def test_vector_has_no_valid_pkcs7(self):
        # У вектора ровно 2 блока и паддинга нет: unpad обязан отказать.
        with self.assertRaises(ValueError):
            providers._pkcs7_unpad(self.PT)

    def test_pkcs7_unpad(self):
        self.assertEqual(providers._pkcs7_unpad(b"abc\x01"), b"abc")
        self.assertEqual(providers._pkcs7_unpad(b"ab" + b"\x02" * 2), b"ab")
        self.assertEqual(providers._pkcs7_unpad(bytes([16]) * 16), b"")

    def test_pkcs7_unpad_rejects_garbage(self):
        for bad in (b"", b"abc\x00", b"abc\x02", b"\x11" * 16):
            with self.assertRaises(ValueError):
                providers._pkcs7_unpad(bad)

    def test_bad_ciphertext_length(self):
        with self.assertRaises(ValueError):
            providers._aes256_cbc_decrypt(self.KEY, self.IV, b"short")


class HkdfTest(unittest.TestCase):
    def test_rfc5869_case1(self):
        okm = providers._hkdf_sha256(
            bytes.fromhex("0b" * 22),
            bytes.fromhex("000102030405060708090a0b0c"),
            bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
            42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865")


class EnvelopeTest(unittest.TestCase):
    UID = "u_mxdo4ugp_9r5hrd2n"
    ENVELOPE = {
        "v": 1, "ts": 1796672024,
        "iv": "c9970eb488af5ad4926e2f431d82d4e6",
        "ct": ("9c8cf9bf59b0c89a28f5b26fbedc5ea30eccadb60d307ae8735aeaf2ec"
               "b728d3f599e281ef41f6449ecea8e70a9a0446560f3c9cc338e582a29d089"
               "eba1f574b624a00b0e1f1a932c132011c69ce37af63d79b3051199704770f8"
               "9a36d25182dd918c6b6dd7ef6cbc23b5ec7c1948e2f424f2b993f17dc65e8"
               "f6fb72aa2d5a7db4c7d527c7c55291622cfee8d35948f8ffdca06a062d249"
               "77df11c04230cb7c60e76db7eaf54795e60e95e50e6e5efbe2ca239eef52d"
               "38d65c67dc98b11c2d63"),
        "mac": "47a8bd704a818dd4f7e660bd20abad5e08ff8f7ffdb02e230936a22d3caf2424",
    }

    def test_live_vector_decrypts_to_creds(self):
        data = providers._anonvpn_decrypt_envelope(self.UID, self.ENVELOPE)
        self.assertTrue(data.get("ok"))
        creds = data.get("creds")
        self.assertIsInstance(creds, dict)
        self.assertIn("92.243.74.143:29494", creds)
        self.assertTrue(creds["92.243.74.143:29494"]["username"])

    def test_garbage_envelope_raises_provider_error(self):
        with self.assertRaises(providers.ProviderError):
            providers._anonvpn_decrypt_envelope(
                self.UID, {"v": 1, "ts": 1, "iv": "00" * 16,
                           "ct": "00" * 16, "mac": "00" * 32})
        with self.assertRaises(providers.ProviderError):
            providers._anonvpn_decrypt_envelope(self.UID, "not-a-dict")


class AnonVpnParsingTest(unittest.TestCase):
    def test_only_free_nodes_are_taken(self):
        nodes = providers.AnonVpnProvider._parse_proxies({"proxies": [
            {"host": "1.2.3.4", "port": "25204", "type": "free",
             "country": "NL"},
            {"host": "5.6.7.8", "port": "8080", "type": "premium",
             "country": "US"},
        ]})
        self.assertEqual(list(nodes), ["1.2.3.4:25204"])
        self.assertEqual(nodes["1.2.3.4:25204"]["title"], "NL · 1.2.3.4")
        self.assertEqual(nodes["1.2.3.4:25204"]["port"], 25204)

    def test_testnet_nodes_are_dropped(self):
        nodes = providers.AnonVpnProvider._parse_proxies({"proxies": [
            {"host": "192.0.2.10", "port": "23444", "type": "free"},
            {"host": "198.51.100.20", "port": "25444", "type": "free"},
            {"host": "203.0.113.30", "port": "27444", "type": "free"},
            {"host": "203.0.113.31", "port": "28444", "type": "free"},
            {"host": "185.103.103.6", "port": "8080", "type": "free"},
            {"host": "92.243.74.143", "port": "29494", "type": "free"},
        ]})
        self.assertEqual(sorted(nodes),
                         ["185.103.103.6:8080", "92.243.74.143:29494"])


class PublicIpv4Test(unittest.TestCase):
    def test_public(self):
        self.assertTrue(providers._anonvpn_is_public_ipv4("185.103.103.6"))

    def test_rejected(self):
        for bad in ("192.0.2.5", "198.51.100.9", "203.0.113.7", "10.1.2.3",
                    "127.0.0.1", "169.254.1.1", "0.0.0.0", "не ip", "1.2.3"):
            self.assertFalse(providers._anonvpn_is_public_ipv4(bad), bad)


class DiskCacheTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="anonvpn-test-")
        self.cache = os.path.join(self.tmp, "anonvpn_cache.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _provider(self):
        return providers.AnonVpnProvider("anonvpn", {"cache_path": self.cache})

    def test_nodes_come_from_disk_without_network(self):
        first = self._provider()
        first._request_envelope = lambda path, payload: {"proxies": [
            {"host": "185.103.103.6", "port": "8080", "type": "free"},
            {"host": "192.0.2.5", "port": "23444", "type": "free"},
        ]}
        self.assertEqual(sorted(first._ensure_nodes()),
                         ["185.103.103.6:8080"])

        second = self._provider()

        def offline(path, payload):
            raise providers.ProviderError("offline")

        second._request_envelope = offline
        self.assertEqual(sorted(second._ensure_nodes()),
                         ["185.103.103.6:8080"])

    def test_expired_cached_password_is_not_used(self):
        now = int(time.time())
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({
                "version": 1, "saved_at": now, "domain": "test",
                "nodes": {"185.103.103.6:8080": {
                    "host": "185.103.103.6", "port": 8080, "title": "NL"}},
                "creds": {"185.103.103.6:8080": {
                    "u": "old", "p": "old", "exp": now - 60}},
            }, f)

        provider = self._provider()

        def offline(keys):
            raise providers.ProviderError("offline")

        provider._fetch_credentials = offline
        with self.assertRaises(providers.ProviderError):
            provider._credential("185.103.103.6:8080")


class RegistryTest(unittest.TestCase):
    def test_registered_in_defaults(self):
        self.assertIn("anonvpn", providers.DEFAULT_PROVIDERS)
        registry, _ = providers.build_registry({}, "install-id")
        self.assertIn("anonvpn", registry)
        self.assertEqual(registry["anonvpn"].name, "anonvpn")
        self.assertTrue(registry["anonvpn"].enabled)


if __name__ == "__main__":
    unittest.main()
