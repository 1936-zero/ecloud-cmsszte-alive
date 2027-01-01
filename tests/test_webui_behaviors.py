import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import config
import desktop_list
import desktop_session
import login
from ecloud_client import EcloudError
from keepalive import KeepaliveOutcome
from web import server
from web.keepalive_manager import AccountKeepaliveManager, KeepaliveManager


class WebUiStatusTests(unittest.TestCase):
    def setUp(self):
        server._app_state.update({
            "http": None,
            "cfg": {},
            "username": "",
            "password": "",
            "mobile": "",
            "login_type": "",
            "login_code": None,
        })
        # Local data/webui_access_token or ECLOUD_WEBUI_TOKEN must not block /api/* in unit tests.
        self._access_token_patcher = patch.object(server, "_read_access_token", return_value="")
        self._access_token_patcher.start()
        # #75fixam: rate-limit file/state must not lock username "user" across tests
        try:
            import login_rate_limit as _lrl
            _lrl.reset_for_tests()
        except Exception:
            pass

    def tearDown(self):
        patcher = getattr(self, "_access_token_patcher", None)
        if patcher is not None:
            patcher.stop()

    def test_login_success_uses_login_module_and_saves_token(self):
        app = server.create_app()
        fake_http = Mock()
        server._app_state["cfg"] = {}
        server._app_state["http"] = fake_http

        with patch("web.server.login.login_with_password", return_value={
            "status": login.LoginResult.SUCCESS,
            "access_token": "fresh-token",
        }) as login_with_password, patch("web.server._save_cfg") as save_cfg:
            data = app.test_client().post(
                "/api/login",
                json={"username": "user", "password": "password"},
            ).get_json()

        self.assertEqual(data["status"], "success")
        login_with_password.assert_called_once_with(fake_http, "user", "password")
        fake_http.clear_token.assert_called_once()
        fake_http.set_token.assert_called_once_with("fresh-token")
        self.assertEqual(server._app_state["cfg"]["username"], "user")
        self.assertEqual(server._app_state["cfg"]["password"], "password")
        self.assertEqual(server._app_state["cfg"]["access_token"], "fresh-token")
        # api_login now writes cfg once, atomically under _lock (the previous
        # redundant second _save_cfg outside the lock was removed as part of the
        # cfg-race fix).
        self.assertEqual(save_cfg.call_count, 1)

    def test_dashboard_path_serves_web_ui(self):
        app = server.create_app()

        response = app.test_client().get("/dashboard")

        self.assertEqual(response.status_code, 200)
        self.assertIn("移动云电脑保活", response.get_data(as_text=True))



    def test_status_relogs_in_when_saved_token_is_invalid_and_credentials_exist(self):
        app = server.create_app()
        fake_http = Mock()
        server._app_state["cfg"] = {
            "access_token": "expired-token",
            "username": "user",
            "password": "password",
        }
        server._app_state["http"] = fake_http

        with patch("web.server.login.get_user_info", side_effect=EcloudError({
            "errorCode": "401",
            "errorMessage": "token失效",
        })), patch("web.server.login.login_with_password", return_value={
            "status": login.LoginResult.SUCCESS,
            "access_token": "fresh-token",
        }), patch("web.server._save_cfg"):
            data = app.test_client().get("/api/status").get_json()

        self.assertTrue(data["logged_in"])
        self.assertNotIn("error", data)
        self.assertEqual(server._app_state["cfg"]["access_token"], "fresh-token")
        fake_http.clear_token.assert_called_once()
        fake_http.set_token.assert_called_once_with("fresh-token")

    def test_status_does_not_report_logged_in_when_saved_token_is_invalid_without_credentials(self):
        app = server.create_app()
        server._app_state["cfg"] = {"access_token": "expired-token"}
        server._app_state["http"] = object()

        with patch("web.server.login.get_user_info", side_effect=EcloudError({
            "errorCode": "401",
            "errorMessage": "token失效",
        })):
            data = app.test_client().get("/api/status").get_json()

        self.assertFalse(data["logged_in"])
        self.assertEqual(data["error"], "token失效")

    def test_desktops_endpoint_uses_desktop_list_module(self):
        app = server.create_app()
        fake_http = object()
        server._app_state["cfg"] = {"access_token": "valid-token"}
        server._app_state["http"] = fake_http
        desktop = desktop_list.Desktop(
            instance_id="CCA-test",
            machine_id="MID-test",
            machine_name="desk",
            origin_company_code="vendor",
        )

        with patch("web.server.desktop_list.get_desktop_list", return_value=[desktop]) as get_list, \
             patch("web.server.desktop_list.get_desktop_status", return_value={"CCA-test": "available"}) as get_status:
            data = app.test_client().get("/api/desktops").get_json()

        get_list.assert_called_once_with(fake_http)
        get_status.assert_called_once_with(fake_http, [desktop])
        self.assertEqual(data["desktops"][0]["instance_id"], "CCA-test")
        self.assertEqual(data["desktops"][0]["machine_id"], "MID-test")
        self.assertEqual(data["desktops"][0]["status"], "available")

    def test_logout_stops_keepalives_calls_logout_and_clears_token(self):
        app = server.create_app()
        fake_http = object()
        server._app_state["cfg"] = {"access_token": "valid-token"}
        server._app_state["http"] = fake_http

        with patch.object(server._account_ka, "is_running", return_value=True), \
             patch.object(server._account_ka, "stop", return_value=True) as account_stop, \
             patch("web.server.login.logout") as logout, \
             patch("web.server._save_cfg") as save_cfg:
            data = app.test_client().post("/api/logout").get_json()

        self.assertTrue(data["ok"])
        account_stop.assert_called_once()
        logout.assert_called_once_with(fake_http)
        self.assertNotIn("access_token", server._app_state["cfg"])
        self.assertFalse(server._app_state["cfg"]["account_keepalive_autostart"])
        # account autostart persist + final token clear
        self.assertEqual(save_cfg.call_count, 2)


class KeepaliveManagerTests(unittest.TestCase):
    def test_log_sequence_is_monotonic_even_in_same_millisecond(self):
        manager = KeepaliveManager()

        with patch("web.keepalive_manager.time.time", return_value=1000.0):
            manager._log("INFO", "first")
            manager._log("INFO", "second")

        logs = manager.get_logs(0)
        self.assertEqual(len(logs), 2)
        self.assertLess(logs[0]["seq"], logs[1]["seq"])

    def test_status_reports_health_error_when_thread_is_running_but_last_probe_failed(self):
        manager = KeepaliveManager()
        manager._running = True
        manager._last_error = "[NO_UPTIME] desktopUptime 未返回运行时长"

        status = manager.get_status()

        self.assertEqual(status["health"], "error")
        self.assertTrue(status["running"])

    def test_relogin_retries_keepalive_and_clears_stale_token_error(self):
        # Production Path for non-CMSSZTE HTTP keepalive is _run_http (local import desktop_session).
        manager = KeepaliveManager()
        manager._running = True
        fake_http = Mock()
        relogin = Mock(return_value="fresh-token")
        session = Mock()
        session.keepalive_once.side_effect = [False, True]
        session.last_uptime = "1小时2分3秒"
        session.last_error = "token expired"
        session.last_error_token_expired = True

        with patch("desktop_session.DesktopSession", return_value=session), \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run_http(fake_http, "CCA-test", "", "", 1, relogin)

        self.assertEqual(session.keepalive_once.call_count, 2)
        relogin.assert_called_once()
        fake_http.set_token.assert_called_once_with("fresh-token")
        self.assertEqual(manager._last_error, "")
        self.assertEqual(manager._consecutive_errors, 0)
        self.assertEqual(manager._last_uptime, "1小时2分3秒")

    def test_run_uses_desktop_keepalive_once(self):
        manager = KeepaliveManager()
        manager._running = True
        fake_http = Mock()
        session = Mock()
        session.keepalive_once.return_value = True
        session.last_uptime = "1小时2分3秒"

        with patch("desktop_session.DesktopSession", return_value=session) as session_cls, \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run_http(fake_http, "CCA-test", "MID-test", "ticket-test", 1, relogin_fn=None)

        session_cls.assert_called_once_with(fake_http, "CCA-test", "MID-test", ticket="ticket-test")
        session.keepalive_once.assert_called_once()
        self.assertEqual(manager._last_uptime, "1小时2分3秒")

    def test_desktop_keepalive_failure_relogs_in_and_retries(self):
        manager = KeepaliveManager()
        manager._running = True
        fake_http = Mock()
        relogin = Mock(return_value="fresh-token")
        session = Mock()
        session.keepalive_once.side_effect = [False, True]
        session.last_uptime = "1小时2分3秒"
        session.last_error = "token expired"
        session.last_error_token_expired = True

        with patch("desktop_session.DesktopSession", return_value=session), \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run_http(fake_http, "CCA-test", "", "", 1, relogin)

        relogin.assert_called_once()
        fake_http.set_token.assert_called_once_with("fresh-token")
        self.assertEqual(session.keepalive_once.call_count, 2)
        self.assertEqual(manager._last_error, "")
        self.assertEqual(manager._last_uptime, "1小时2分3秒")

    def test_desktop_keepalive_non_token_failure_does_not_relogin(self):
        manager = KeepaliveManager()
        manager._running = True
        fake_http = Mock()
        relogin = Mock(return_value="fresh-token")
        session = Mock()
        session.keepalive_once.return_value = False
        session.last_error = "[NO_UPTIME] desktopUptime 未返回运行时长"
        session.last_error_token_expired = False

        with patch("desktop_session.DesktopSession", return_value=session), \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run_http(fake_http, "CCA-test", "", "", 1, relogin)

        relogin.assert_not_called()
        fake_http.set_token.assert_not_called()
        session.keepalive_once.assert_called_once()
        self.assertEqual(manager._last_error, "[NO_UPTIME] desktopUptime 未返回运行时长")


class AccountKeepaliveManagerTests(unittest.TestCase):
    def test_run_uses_account_keepalive_once(self):
        manager = AccountKeepaliveManager()
        manager._running = True
        fake_http = Mock()

        with patch("web.keepalive_manager.account_keepalive.keepalive_probe", return_value=KeepaliveOutcome(ok=True)) as keepalive_probe, \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run(fake_http, 1, relogin_fn=None)

        keepalive_probe.assert_called_once_with(fake_http)
        self.assertEqual(manager._last_error, "")
        self.assertEqual(manager._consecutive_errors, 0)
        self.assertIsNotNone(manager._last_success_at)

    def test_account_keepalive_failure_relogs_in_and_retries(self):
        manager = AccountKeepaliveManager()
        manager._running = True
        fake_http = Mock()
        relogin = Mock(return_value="fresh-token")

        with patch("web.keepalive_manager.account_keepalive.keepalive_probe", side_effect=[KeepaliveOutcome(ok=False, error="[401] token失效"), KeepaliveOutcome(ok=True)]) as keepalive_probe, \
             patch("web.keepalive_manager.time.sleep", side_effect=lambda _seconds: manager._stop_event.set()):
            manager._run(fake_http, 1, relogin)

        self.assertEqual(keepalive_probe.call_count, 2)
        relogin.assert_called_once()
        fake_http.set_token.assert_called_once_with("fresh-token")
        self.assertEqual(manager._last_error, "")
        self.assertEqual(manager._consecutive_errors, 0)


class DesktopStartPreflightTests(unittest.TestCase):
    def setUp(self):
        # Local data/webui_access_token must not block /api/* in unit tests.
        self._access_token_patcher = patch.object(server, "_read_access_token", return_value="")
        self._access_token_patcher.start()

    def tearDown(self):
        patcher = getattr(self, "_access_token_patcher", None)
        if patcher is not None:
            patcher.stop()

    def test_desktop_keepalive_once_records_last_uptime(self):
        fake_http = Mock()
        fake_http.post.return_value = "0小时1分2秒"
        session = desktop_session.DesktopSession(fake_http, "CCA-test")

        self.assertTrue(session.keepalive_once())
        self.assertEqual(session.last_uptime, "0小时1分2秒")

    def test_desktop_keepalive_once_records_error_detail(self):
        fake_http = Mock()
        fake_http.post.side_effect = EcloudError({
            "errorCode": "NO_UPTIME",
            "errorMessage": "desktopUptime 未返回运行时长",
        })
        session = desktop_session.DesktopSession(fake_http, "CCA-test")

        self.assertFalse(session.keepalive_once())
        self.assertEqual(session.last_error, "[NO_UPTIME] desktopUptime 未返回运行时长")
        self.assertFalse(session.last_error_token_expired)

    def test_save_cfg_writes_valid_json_without_temp_file_leftovers(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "cloud_pc.json"
            with patch("web.server.CONFIG_FILE", str(cfg_path)):
                server._save_cfg({"account_keepalive_autostart": True, "account_keepalive_interval": 300})

            self.assertEqual(
                json.loads(cfg_path.read_text(encoding="utf-8")),
                {"account_keepalive_autostart": True, "account_keepalive_interval": 300},
            )
            self.assertEqual(list(Path(tmpdir).glob("*.tmp")), [])






    def test_account_keepalive_start_persists_autostart(self):
        app = server.create_app()
        server._app_state["cfg"] = {"access_token": "valid-token"}
        server._app_state["http"] = object()

        with patch.object(server._account_ka, "start", return_value=True) as start, \
             patch("web.server._save_cfg") as save_cfg:
            data = app.test_client().post(
                "/api/account-keepalive/start",
                json={"interval": 60},
            ).get_json()

        self.assertTrue(data["ok"])
        start.assert_called_once()
        self.assertEqual(start.call_args.kwargs["interval"], 60)
        self.assertTrue(server._app_state["cfg"]["account_keepalive_autostart"])
        self.assertEqual(server._app_state["cfg"]["account_keepalive_interval"], 60)
        save_cfg.assert_called_once()

    def test_account_autostart_starts_keepalive_from_config(self):
        server._app_state["cfg"] = {
            "access_token": "valid-token",
            "account_keepalive_autostart": True,
            "account_keepalive_interval": 120,
        }
        fake_http = object()
        server._app_state["http"] = fake_http

        with patch.object(server._account_ka, "is_running", return_value=False), \
             patch.object(server._account_ka, "start", return_value=True) as start:
            self.assertTrue(server._ensure_account_keepalive_autostart("test"))

        start.assert_called_once()
        args, kwargs = start.call_args
        self.assertIs(args[0], fake_http)
        self.assertEqual(kwargs["interval"], 120)


class FrontendRegressionTests(unittest.TestCase):
    def test_action_buttons_restore_on_request_failure(self):
        """#75 UI: critical actions live in app.js with .catch restore (ids c-*)."""
        html = Path("web/templates/index.html").read_text(encoding="utf-8")
        js = Path("web/static/app.js").read_text(encoding="utf-8")
        # Buttons present in composer / cards
        for button_id in ("c-login", "c-start"):
            with self.subTest(button_id=button_id):
                self.assertIn(f'id="{button_id}"', html)
        # Failure path must restore controls via .catch
        self.assertIn(".catch(", js)
        self.assertIn("startFromComposer", js)
        self.assertGreaterEqual(js.count(".catch("), 3)

    def test_log_polling_uses_independent_source_cursors(self):
        """Global log pull uses since= cursor (app.js); not legacy all-logs in HTML."""
        js = Path("web/static/app.js").read_text(encoding="utf-8")

        self.assertIn("globalSince", js)
        self.assertIn("pullGlobalLogs", js)
        self.assertIn("since=", js)
        self.assertIn("/api/global-logs", js)
        # legacy multi-source cursors / all-logs must not remain the live path
        self.assertNotIn("_lastAccountLogSeq", js)
        self.assertNotIn("_lastDesktopLogSeq", js)
        self.assertNotIn("/api/all-logs", js)


class AccountRuntimeStartExceptionTests(unittest.TestCase):
    def test_bg_start_exception_logs_redacted_error_without_nameerror(self):
        """Unexpected exception in _start_keepalive_body must not fail with NameError on _safe_public_err."""
        import time
        from web.account_runtime import AccountRegistry

        with tempfile.TemporaryDirectory() as td:
            reg = AccountRegistry(root=Path(td))
            created = reg.create(label="ex-test", username="u1", password="p1")
            aid = created["account"]["id"]
            acc = reg.get(aid)
            acc._cfg["access_token"] = "tok-123"

            with patch.object(
                acc,
                "_start_keepalive_body",
                side_effect=RuntimeError("boom access_token=SUPERSECRET123"),
            ):
                res = acc.start_keepalive(instance_id="inst-1", interval=60)
                self.assertTrue(res["ok"])
                deadline = time.time() + 3.0
                while getattr(acc, "_ka_starting", False) and time.time() < deadline:
                    time.sleep(0.02)

            self.assertFalse(getattr(acc, "_ka_starting", False))
            logs = acc.get_logs(0)
            err_msgs = [e.get("msg", "") for e in logs if e.get("level") == "ERROR"]
            self.assertTrue(
                any("保活启动异常" in m and "access_token=(redacted)" in m for m in err_msgs),
                f"expected redacted startup exception log, got: {err_msgs}",
            )
            self.assertFalse(
                any("SUPERSECRET123" in m for m in err_msgs),
                f"secret leaked in logs: {err_msgs}",
            )


class Round3FrontendRegressionTests(unittest.TestCase):
    def test_round3_contracts_timeout_sequence_clear_and_ux(self):
        html = Path("web/templates/index.html").read_text(encoding="utf-8")
        js = Path("web/static/app.js").read_text(encoding="utf-8")

        # P1: timeout stays active across r.text() body read and clears in .finally()
        self.assertIn("return r.text().then(", js)
        self.assertIn("if (timer) clearTimeout(timer);", js)

        # P1: monotonic sequence guard prevents stale response overwrite
        self.assertIn("_accountsReqSeq", js)
        self.assertIn("_accountsAppliedSeq", js)
        self.assertIn("if (reqSeq < state._accountsAppliedSeq)", js)

        # P2: global log clear validates ok/HTTP status before wiping DOM or cursor
        clear_idx = js.index('"/api/global-logs/clear"')
        clear_snippet = js[clear_idx : clear_idx + 600]
        self.assertIn("res.ok === false", clear_snippet)
        self.assertIn("res._http >= 400", clear_snippet)
        self.assertLess(
            clear_snippet.index("res.ok === false"),
            clear_snippet.index("state.globalSince = 0"),
        )

        # UX: cards above composer, sync status, filter pills, password toggle, explicit expand
        self.assertLess(html.index('id="timeline"'), html.index('id="composer"'))
        self.assertIn('id="sync-status"', html)
        self.assertIn('id="c-password-show"', html)
        self.assertIn('id="btn-expand-global-log"', html)
        self.assertIn('data-act="open-log"', js)
        self.assertIn("pointer-events: none;", html)
        self.assertIn('html[data-theme="dark"] .btn-stop', html)
        self.assertIn('html[data-theme="dark"] .btn-danger', html)

    def test_router_eof_no_spin_and_oracle_report_pruning(self):
        import os
        import socket
        import tempfile
        import time
        from unittest.mock import patch
        from l3 import path_b_cag_posttls as pb
        from l3 import spice_oracle_keepalive_loop as sol

        # 1. Immediate EOF detection without spin
        s1, s2 = socket.socketpair()
        s2.close()
        t0 = time.monotonic()
        buf, eof = pb._recvall_with_eof(s1, timeout=1.5)
        elapsed = time.monotonic() - t0
        s1.close()
        self.assertEqual(buf, b"")
        self.assertTrue(eof)
        self.assertLess(elapsed, 0.2)

        # 2. Oracle report pruning cleans old full + partial runs while keeping fresh sibling files
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "oracle_out"
            out_dir.mkdir()
            plain = Path(td) / "connectstr.plain"
            plain.write_text("--host 1.2.3.4 --port 8899\n", encoding="utf-8")
            old_base = time.time() - 3600.0
            for idx in range(7):
                rid = f"20260101T00000{idx}"
                # Include crashed partial runs (meta-only) and full runs
                sufs = ("_meta.json", ".jsonl") if idx % 2 == 0 else ("_meta.json", ".jsonl", "_final.json")
                for suf in sufs:
                    fp = out_dir / f"spice_oracle_{rid}{suf}"
                    fp.write_text("{}\n", encoding="utf-8")
                    os.utime(fp, (old_base + idx * 10, old_base + idx * 10))
            # Fresh in-flight sibling worker file (<300s old, no _final.json yet)
            sibling_meta = out_dir / "spice_oracle_20990101T000000_meta.json"
            sibling_meta.write_text("{}\n", encoding="utf-8")

            fake_spice = {
                "ok_heart_keepalive": True,
                "ok_redq_s2c": True,
                "heart_count": 2,
                "s2c_type_hist": {"0x74": 2},
            }
            with patch.dict(os.environ, {"ECLOUD_ORACLE_KEEP_RUNS": "3"}), \
                 patch.object(sol, "run_path_b_keepalive", return_value=fake_spice):
                res = sol.run_spice_oracle_keepalive_loop(
                    http=None,
                    instance_id="",
                    host="36.212.224.105",
                    plain=plain,
                    pre=out_dir,
                    post=out_dir,
                    heart_listen=1.0,
                    interval=1,
                    max_rounds=1,
                    out_dir=out_dir,
                )
            self.assertEqual(res["ok_heart_rounds"], 1)
            self.assertTrue(sibling_meta.is_file(), "in-flight sibling meta file must not be deleted")
            remaining_rids = {
                p.name[len("spice_oracle_") :].split("_")[0].split(".")[0]
                for p in out_dir.glob("spice_oracle_*")
            }
            self.assertLessEqual(len(remaining_rids), 4)
