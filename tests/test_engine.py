from __future__ import annotations

import ast
import pathlib
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_engine_module() -> types.ModuleType:
    """Load only the Kivy-free engine section of xpt_wifi_suite.py for headless tests."""
    source = (REPO_ROOT / "xpt_wifi_suite.py").read_text(encoding="utf-8")
    marker = "# ==========================================================================\n# UI"
    engine_src = source.split(marker, 1)[0]
    mod = types.ModuleType("xpt_engine_only")
    exec(compile(engine_src, str(REPO_ROOT / "xpt_wifi_suite.py"), "exec"), mod.__dict__)
    return mod


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_engine_module()
        cls.engine = cls.mod.WiFiEngine()

    def test_full_files_parse_cleanly(self) -> None:
        for name in ("main.py", "xpt_wifi_suite.py"):
            src = (REPO_ROOT / name).read_text(encoding="utf-8")
            ast.parse(src, filename=name)

    def test_freq_to_channel_mhz_and_khz(self) -> None:
        fn = self.mod._freq_to_channel
        self.assertEqual(fn(2412), "1")
        self.assertEqual(fn(2437), "6")
        self.assertEqual(fn(2472), "13")
        self.assertEqual(fn(2484), "14")
        self.assertEqual(fn(2412000), "1")
        self.assertEqual(fn(5180000), "36")
        self.assertEqual(fn(5745), "149")
        self.assertEqual(fn(5955), "1")
        self.assertEqual(fn(0), "")

    def test_classify_security(self) -> None:
        classify = self.engine._classify
        self.assertEqual(classify("[WPA2-PSK-CCMP][RSN-SAE-CCMP]"), "WPA3")
        self.assertEqual(classify("RSN-PSK"), "WPA2")
        self.assertEqual(classify("WPA-TKIP"), "WPA")
        self.assertEqual(classify("WEP"), "WEP")
        self.assertEqual(classify("ESS"), "OPEN")

    def test_parse_wifi_qr(self) -> None:
        parsed = self.engine.parse_wifi_qr(r"WIFI:T:WPA;S:My\;Home\:Net;P:s3cr\;et\\pass;;")
        self.assertEqual(parsed["ssid"], "My;Home:Net")
        self.assertEqual(parsed["password"], r"s3cr;et\pass")
        self.assertEqual(parsed["security"], "WPA2")

        open_qr = self.engine.parse_wifi_qr("WIFI:T:nopass;S:GuestNet;P:;;")
        self.assertEqual(open_qr["ssid"], "GuestNet")
        self.assertEqual(open_qr["password"], "")
        self.assertEqual(open_qr["security"], "OPEN")

    def test_decode_qr_missing_file_does_not_crash(self) -> None:
        self.assertIsNone(self.engine.decode_qr(str(REPO_ROOT / "__does_not_exist__.png")))

    def test_run_permission_error_wrapped_as_engine_error(self) -> None:
        with mock.patch.object(self.mod.subprocess, "run", side_effect=PermissionError("SELinux denied")):
            with self.assertRaises(self.mod.EngineError):
                self.engine._run(["/system/bin/su", "-c", "id"])

    def test_newest_screenshot_handles_permission_error(self) -> None:
        with mock.patch.object(self.engine, "_screenshot_dirs", return_value=["/fake/dir"]):
            with mock.patch.object(self.mod.os.path, "isdir", return_value=True):
                with mock.patch.object(self.mod.os, "listdir", side_effect=PermissionError("denied")):
                    with self.assertRaises(self.mod.EngineError) as ctx:
                        self.engine.newest_screenshot()
                    self.assertIn("permission denied", str(ctx.exception).lower())

    def test_decode_latest_screenshot_reports_permission_status(self) -> None:
        with mock.patch.object(self.engine, "_android_qr_ok", return_value=False):
            with mock.patch.object(
                self.engine,
                "newest_screenshot",
                side_effect=self.mod.EngineError("Storage/Photos permission denied."),
            ):
                res = self.engine.decode_latest_screenshot()
                self.assertFalse(res["ok"])
                self.assertEqual(res["status"], "permission")

    def test_parse_wifi_config_store(self) -> None:
        xml = """
        <WifiConfigStoreData>
          <Network>
            <string name="SSID">&quot;LabNet&quot;</string>
            <string name="PreSharedKey">&quot;hunter2&quot;</string>
          </Network>
        </WifiConfigStoreData>
        """
        rows = self.engine._parse_wifi_config_store(xml)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "LabNet")
        self.assertIn("hunter2", rows[0]["password"])

    def test_parse_supplicant(self) -> None:
        conf = 'network={\n  ssid="Coffee"\n  psk="latte123"\n}\n'
        rows = self.engine._parse_supplicant(conf)
        self.assertEqual(rows, [{"ssid": "Coffee", "password": "latte123", "security": "WPA2"}])

    def test_parse_termux(self) -> None:
        sample = '[{"ssid":"Office","bssid":"AA:BB:CC:DD:EE:FF","level":-55,"capabilities":"[WPA2-PSK]","frequency":5180}]'
        rows = self.engine._parse_termux(sample)
        self.assertEqual(rows[0]["ssid"], "Office")
        self.assertEqual(rows[0]["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(rows[0]["signal"], 90)
        self.assertEqual(rows[0]["security"], "WPA2")

    def test_attempt_root_non_android(self) -> None:
        if not self.mod.IS_ANDROID:
            res = self.engine.attempt_root()
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "unsupported")

    def test_version_parsing_and_comparison(self) -> None:
        self.assertEqual(self.mod._parse_version("v1.3.0"), (1, 3, 0))
        self.assertTrue(self.mod._is_newer_version("v1.4.0", "1.3.0"))
        self.assertTrue(self.mod._is_newer_version("v1.10.0", "1.3.0"))
        self.assertTrue(self.mod._is_newer_version("v2.0", "1.9.9"))
        self.assertFalse(self.mod._is_newer_version("v1.3.0", "1.3.0"))
        self.assertFalse(self.mod._is_newer_version("v1.2.9", "1.3.0"))

    def test_check_for_update_detects_newer_release(self) -> None:
        fake_release = """
        {
          "tag_name": "v9.9.9",
          "html_url": "https://github.com/Eli-Mira/FWFE1/releases/tag/v9.9.9",
          "body": "Test release notes",
          "assets": [
            {"name": "fwfe1-9.9.9-debug.apk", "browser_download_url": "https://example.com/app.apk"},
            {"name": "FWFE1-v9.9.9-Windows-x64.zip", "browser_download_url": "https://example.com/win.zip"}
          ]
        }
        """
        with mock.patch.object(self.engine, "_fetch_text", return_value=fake_release):
            info = self.engine.check_for_update()
            self.assertTrue(info["ok"])
            self.assertTrue(info["available"])
            self.assertEqual(info["latest"], "v9.9.9")
            self.assertTrue(info["download_url"].startswith("https://example.com/"))

    def test_check_for_update_handles_offline_gracefully(self) -> None:
        with mock.patch.object(self.engine, "_fetch_text", side_effect=self.mod.EngineError("offline")):
            info = self.engine.check_for_update()
            self.assertFalse(info["ok"])
            self.assertFalse(info["available"])

    def test_band_and_signal_quality_helpers(self) -> None:
        self.assertEqual(self.mod._freq_to_band(2437), "2.4 GHz")
        self.assertEqual(self.mod._freq_to_band(2437000), "2.4 GHz")
        self.assertEqual(self.mod._freq_to_band(5180), "5 GHz")
        self.assertEqual(self.mod._freq_to_band(5955), "6 GHz")
        self.assertEqual(self.mod._signal_quality_label(85), "Excellent")
        self.assertEqual(self.mod._signal_quality_label(60), "Good")
        self.assertEqual(self.mod._signal_quality_label(40), "Fair")
        self.assertEqual(self.mod._signal_quality_label(20), "Weak")

    def test_local_credential_vault_save_and_reload(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            vault = str(pathlib.Path(tmp) / "keys.json")
            e1 = self.mod.WiFiEngine(vault_path=vault)
            self.assertIsNone(e1.lookup_saved_credential("HomeWiFi"))
            e1.save_local_credential("HomeWiFi", "my-known-pass", "WPA2", source="manual")
            found = e1.lookup_saved_credential("homewifi")
            self.assertIsNotNone(found)
            self.assertEqual(found["password"], "my-known-pass")
            self.assertEqual(found["source"], "manual")
            # Reload from disk
            e2 = self.mod.WiFiEngine(vault_path=vault)
            reloaded = e2.lookup_saved_credential("HomeWiFi")
            self.assertIsNotNone(reloaded)
            self.assertEqual(reloaded["password"], "my-known-pass")

    def test_android_qr_uses_preloaded_class_cache(self) -> None:
        fake_cls = mock.MagicMock()
        fake_cls.isAvailable.return_value = True
        with mock.patch.object(self.mod.WiFiEngine, "_jnius_ok", return_value=True):
            old_cls = self.mod.WiFiEngine._android_qr_cls
            try:
                self.mod.WiFiEngine._android_qr_cls = fake_cls
                self.assertTrue(self.mod.WiFiEngine._android_qr_ok())
                fake_cls.isAvailable.assert_called_once()
            finally:
                self.mod.WiFiEngine._android_qr_cls = old_cls

    def test_parse_wifi_config_store_encrypted_and_bssid(self) -> None:
        xml = """
        <WifiConfigStoreData>
          <Network>
            <string name="SSID">&quot;EncNet&quot;</string>
            <string name="BSSID">AA:BB:CC:DD:EE:11</string>
            <EncryptedData>abcdef</EncryptedData>
          </Network>
        </WifiConfigStoreData>
        """
        rows = self.engine._parse_wifi_config_store(xml)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "EncNet")
        self.assertEqual(rows[0]["bssid"], "aa:bb:cc:dd:ee:11")
        self.assertEqual(rows[0]["status"], "ENCRYPTED")

    def test_root_guide_is_safe_and_informational(self) -> None:
        with mock.patch.object(self.engine, "has_root", return_value=False):
            lines = self.engine.root_guide()
            joined = "\n".join(lines).lower()
            self.assertIn("never bundles exploits", joined)
            self.assertIn("decode screenshot", joined)

    def test_parse_netsh_profile_list(self) -> None:
        out = (
            'Interface information for interface: Wi-Fi\n'
            '    Profile information for interface "Wi-Fi"\n'
            '    All User Profile     : HomeWiFi\n'
            '    All User Profile     : Cafe Guest 5G\n'
        )
        self.assertEqual(
            self.mod.WiFiEngine._parse_netsh_profile_list(out),
            ["HomeWiFi", "Cafe Guest 5G"],
        )

    def test_parse_netsh_profile_key_and_auth(self) -> None:
        detail = (
            '    Authentication      : WPA2-Personal\n'
            '    Key Content            : s3cret-pass\n'
        )
        self.assertEqual(
            self.mod.WiFiEngine._parse_netsh_profile_key(detail), "s3cret-pass")
        self.assertEqual(
            self.mod.WiFiEngine._parse_netsh_auth(detail), "WPA2-Personal")
        self.assertEqual(self.mod.WiFiEngine._parse_netsh_auth(""), "OPEN")

    def test_map_wifi_configuration(self) -> None:
        class WithKey:
            SSID = '"MyWifi"'
            preSharedKey = "hunter2"

        row = self.mod.WiFiEngine._map_wifi_configuration(WithKey())
        self.assertEqual(row["ssid"], "MyWifi")
        self.assertEqual(row["password"], "hunter2")
        self.assertEqual(row["status"], "SAVED")

        class NoKey:
            SSID = "OpenNet"
            preSharedKey = None

        row2 = self.mod.WiFiEngine._map_wifi_configuration(NoKey())
        self.assertEqual(row2["status"], "SAVED_UNREADABLE")
        self.assertIn("hidden", row2["password"].lower())

    def test_map_wifi_configuration_rejects_empty_ssid(self) -> None:
        class Empty:
            SSID = ""
            preSharedKey = "x"

        self.assertIsNone(self.mod.WiFiEngine._map_wifi_configuration(Empty()))

    def test_windows_profile_xml_open_and_wpa(self) -> None:
        xml_open = self.mod.WiFiEngine._windows_profile_xml("Cafe & Co", None)
        self.assertIn("<name>Cafe &amp; Co</name>", xml_open)
        self.assertIn("<authentication>open</authentication>", xml_open)
        xml_wpa = self.mod.WiFiEngine._windows_profile_xml("Home", "p&ss<1>")
        self.assertIn("<authentication>WPA2PSK</authentication>", xml_wpa)
        self.assertIn("<keyMaterial>p&amp;ss&lt;1&gt;</keyMaterial>", xml_wpa)

    def test_connect_to_network_guards(self) -> None:
        result = self.engine.connect_to_network("   ")
        self.assertFalse(result["ok"])
        # Force an unsupported platform so the guard message is host-independent.
        with mock.patch.object(self.mod, "IS_WINDOWS", False), \
             mock.patch.object(self.mod, "IS_ANDROID", False), \
             mock.patch.object(self.mod, "IS_MACOS", False), \
             mock.patch.object(self.mod, "IS_LINUX", False):
            result2 = self.engine.connect_to_network("TestNet")
        self.assertFalse(result2["ok"])
        self.assertIn("Windows", result2["message"])

    def test_suggest_passwords_brand_and_common(self) -> None:
        # Brand keyword in SSID surfaces brand defaults first.
        sugg = self.mod.WiFiEngine.suggest_passwords("TP-Link Home", "WPA2")
        self.assertEqual(sugg[0], "admin")
        self.assertIn("password", sugg)
        # De-duplicated, non-empty, and common list included.
        self.assertEqual(len(sugg), len(set(sugg)))
        self.assertIn("12345678", sugg)
        # Open networks need no password.
        self.assertEqual(self.mod.WiFiEngine.suggest_passwords("Cafe", "OPEN"), [])

    def test_dictionary_connect_open_short_circuits(self) -> None:
        # On a non-Windows/non-Android test host, connect_to_network returns
        # the "supported on Windows and Android" result; dictionary_connect
        # should still short-circuit OPEN networks to that single attempt.
        # Force an unsupported platform so the message is host-independent.
        with mock.patch.object(self.mod, "IS_WINDOWS", False), \
             mock.patch.object(self.mod, "IS_ANDROID", False), \
             mock.patch.object(self.mod, "IS_MACOS", False), \
             mock.patch.object(self.mod, "IS_LINUX", False):
            result = self.engine.dictionary_connect("OpenNet", "OPEN", max_tries=5)
        self.assertFalse(result["ok"])
        self.assertIn("Windows", result["message"])

    def test_dictionary_connect_tries_candidates(self) -> None:
        calls: list[str] = []

        def fake_connect(ssid, password=None, security=None):
            calls.append(str(password))
            # Fail the first two, succeed on the third.
            ok = len(calls) >= 3
            return {"ok": ok, "ssid": ssid,
                    "message": "ok" if ok else "bad password"}

        with mock.patch.object(self.engine, "connect_to_network",
                               side_effect=fake_connect):
            result = self.engine.dictionary_connect("HomeWiFi", "WPA2",
                                                     max_tries=10)
        self.assertTrue(result["ok"])
        self.assertEqual(result["tried"], 3)
        self.assertEqual(len(calls), 3)
        sugg = self.mod.WiFiEngine.suggest_passwords("HomeWiFi", "WPA2")
        self.assertEqual(result["password"], sugg[2])
        self.assertEqual(calls[2], sugg[2])


if __name__ == "__main__":
    unittest.main()
