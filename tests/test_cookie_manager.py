import contextlib
import io
import json
import os
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import cookie_manager as cm


class CookieRecordTests(unittest.TestCase):
    def test_cookie_round_trip_preserves_metadata(self):
        record = cm.CookieRecord(
            name="session_id",
            value="secret",
            domain=".example.com",
            path="/account",
            secure=True,
            expires=1893456000.9,
            httponly=True,
            host_only=False,
            rest={"SameSite": "Lax"},
        )
        cookie = record.to_cookie()
        restored = cm.CookieRecord.from_cookie(cookie)

        self.assertEqual(restored.name, record.name)
        self.assertEqual(restored.value, record.value)
        self.assertEqual(restored.domain, ".example.com")
        self.assertFalse(restored.host_only)
        self.assertTrue(restored.httponly)
        self.assertEqual(restored.expires, 1893456000)
        self.assertEqual(restored.rest["SameSite"], "Lax")

    def test_host_only_domain_is_canonicalized(self):
        record = cm.CookieRecord("a", "b", ".Example.COM", host_only=True)
        self.assertEqual(record.domain, "example.com")
        self.assertTrue(record.to_cookie().domain_specified is False)

    def test_domain_cookie_gets_leading_dot(self):
        record = cm.CookieRecord("a", "b", "example.com", host_only=False)
        self.assertEqual(record.domain, ".example.com")
        self.assertTrue(record.to_cookie().domain_specified)

    def test_invalid_cookie_rejected(self):
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord("bad;name", "x", "example.com")
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord("name", "x\n", "example.com")
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord("name", "x", "https://example.com")
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord("name", "x", "example.com", path="account")
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord("name", "x", "127.0.0.1", host_only=False)

    def test_expiry_above_supported_ceiling_is_rejected(self):
        with self.assertRaises(cm.ValidationError):
            cm.CookieRecord(
                "sid", "x", "example.com", expires=cm.MAX_COOKIE_EXPIRY + 1
            )


class DomainFilterTests(unittest.TestCase):
    def setUp(self):
        self.root = cm.CookieRecord("root", "1", ".example.com", host_only=False)
        self.host = cm.CookieRecord("host", "1", "example.com", host_only=True)
        self.child = cm.CookieRecord("child", "1", "app.example.com", host_only=True)
        self.evil = cm.CookieRecord("evil", "1", "badexample.com", host_only=True)

    def test_scope_mode_is_strict_and_includes_children(self):
        result = cm.filter_by_domain(
            [self.root, self.host, self.child, self.evil], "example.com", "scope"
        )
        self.assertEqual({r.name for r in result}, {"root", "host", "child"})

    def test_host_mode_includes_parent_domain_cookie(self):
        result = cm.filter_by_domain(
            [self.root, self.host, self.child, self.evil], "app.example.com", "host"
        )
        self.assertEqual({r.name for r in result}, {"root", "child"})

    def test_url_can_be_used_as_filter(self):
        self.assertEqual(cm.normalize_filter_domain("https://App.Example.com:443/a"), "app.example.com")
        self.assertEqual(cm.normalize_filter_domain(".Example.com"), "example.com")
        self.assertEqual(cm.normalize_filter_domain("::1"), "::1")


class SerializationTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            cm.CookieRecord(
                "sid",
                "abc123",
                ".example.com",
                secure=True,
                httponly=True,
                host_only=False,
                expires=None,
            ),
            cm.CookieRecord(
                "prefs",
                "dark",
                "app.example.com",
                host_only=True,
                expires=1893456000,
            ),
        ]

    def test_json_envelope_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.json"
            cm.save_json_records(self.records, path, force=True, bare_list=False)
            loaded = cm.load_json_records(path)
            self.assertEqual([r.to_dict() for r in loaded], [r.to_dict() for r in self.records])
            payload = json.loads(path.read_text())
            self.assertEqual(payload["format"], cm.JSON_FORMAT)
            self.assertEqual(payload["format_version"], cm.JSON_FORMAT_VERSION)

    def test_legacy_v1_false_httponly_stays_false(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-false.json"
            path.write_text(
                json.dumps(
                    [
                        {
                            "name": "prefs",
                            "value": "x",
                            "domain": "example.com",
                            "path": "/",
                            "secure": False,
                            "expires": None,
                            "rest": {"HttpOnly": False},
                        }
                    ]
                )
            )
            loaded = cm.load_json_records(path)
            self.assertFalse(loaded[0].httponly)

    def test_legacy_v1_zero_expiry_becomes_session(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.json"
            path.write_text(
                json.dumps(
                    [
                        {
                            "name": "sid",
                            "value": "x",
                            "domain": ".example.com",
                            "path": "/",
                            "secure": False,
                            "expires": 0,
                            "rest": {"HttpOnly": True},
                        }
                    ]
                )
            )
            loaded = cm.load_json_records(path)
            self.assertIsNone(loaded[0].expires)
            self.assertTrue(loaded[0].httponly)

    def test_legacy_bare_list_zero_expiry_without_rest_becomes_session(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-no-rest.json"
            path.write_text(
                json.dumps(
                    [
                        {
                            "name": "sid",
                            "value": "x",
                            "domain": "example.com",
                            "path": "/",
                            "secure": False,
                            "expires": 0,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            loaded = cm.load_json_records(path)
            self.assertEqual(len(loaded), 1)
            self.assertIsNone(loaded[0].expires)

    def test_version_one_envelope_zero_expiry_becomes_session(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-envelope.json"
            path.write_text(
                json.dumps(
                    {
                        "format": cm.JSON_FORMAT,
                        "format_version": 1,
                        "cookies": [
                            {
                                "name": "sid",
                                "value": "x",
                                "domain": "example.com",
                                "path": "/",
                                "secure": False,
                                "expires": 0,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded = cm.load_json_records(path)
            self.assertEqual(len(loaded), 1)
            self.assertIsNone(loaded[0].expires)

    def test_netscape_export_warns_when_nonstandard_metadata_is_dropped(self):
        record = cm.CookieRecord(
            "sid",
            "x",
            "example.com",
            rest={"SameSite": "Lax", "Priority": "High"},
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.txt"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                cm.save_netscape_records([record], path, force=True)
            warning = stderr.getvalue()
            self.assertIn("cannot preserve nonstandard cookie metadata", warning)
            self.assertIn("SameSite", warning)
            self.assertIn("Priority", warning)

    def test_netscape_import_preserves_nameless_convention_and_session_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.txt"
            path.write_text(
                "# Netscape HTTP Cookie File\n"
                "example.com\tFALSE\t/\tFALSE\t0\t\tnameless-value\n",
                encoding="utf-8",
            )
            loaded = cm.load_netscape_records(path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].name, "nameless-value")
            self.assertEqual(loaded[0].value, "")
            self.assertIsNone(loaded[0].expires)

    def test_netscape_import_enforces_record_count_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.txt"
            path.write_text(
                "# Netscape HTTP Cookie File\n"
                "example.com\tFALSE\t/\tFALSE\t0\ta\t1\n"
                "example.com\tFALSE\t/\tFALSE\t0\tb\t2\n",
                encoding="utf-8",
            )
            with mock.patch.object(cm, "MAX_COOKIE_RECORDS", 1):
                with self.assertRaises(cm.ValidationError):
                    cm.load_netscape_records(path)

    def test_netscape_round_trip_preserves_session_and_httponly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.txt"
            cm.save_netscape_records(self.records, path, force=True)
            text = path.read_text()
            self.assertIn("#HttpOnly_.example.com", text)
            loaded = cm.load_netscape_records(path)
            self.assertEqual([r.to_dict() for r in loaded], [r.to_dict() for r in self.records])

    @unittest.skipUnless(os.name == "posix", "POSIX mode assertion")
    def test_export_is_owner_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.json"
            cm.save_json_records(self.records, path, force=True, bare_list=False)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


class BrowserLoaderTests(unittest.TestCase):
    def test_selected_loader_receives_supported_upstream_arguments(self):
        calls = {}

        def brave(cookie_file=None, domain_name="", key_file=None):
            calls.update(
                cookie_file=cookie_file,
                domain_name=domain_name,
                key_file=key_file,
            )
            return [
                cm.CookieRecord(
                    "sid", "x", ".example.com", host_only=False
                ).to_cookie()
            ]

        fake_module = type(
            "FakeBrowserCookie3",
            (),
            {"brave": staticmethod(brave), "BrowserCookieError": RuntimeError},
        )

        with mock.patch.object(cm, "_import_browser_cookie3", return_value=fake_module):
            records, source = cm.load_browser_records(
                browser="brave",
                cookie_file="~/Cookies",
                key_file="~/Local State",
                domain="example.com",
                domain_mode="scope",
            )

        self.assertEqual(len(records), 1)
        self.assertEqual(calls["domain_name"], "example.com")
        self.assertTrue(calls["cookie_file"].endswith("Cookies"))
        self.assertTrue(calls["key_file"].endswith("Local State"))
        self.assertTrue(source.endswith("Cookies"))

    def test_host_mode_loads_broadly_for_parent_domain_cookies(self):
        calls = {}

        def firefox(cookie_file=None, domain_name="", key_file=None):
            calls["domain_name"] = domain_name
            return []

        fake_module = type(
            "FakeBrowserCookie3",
            (),
            {"firefox": staticmethod(firefox), "BrowserCookieError": RuntimeError},
        )

        with mock.patch.object(cm, "_import_browser_cookie3", return_value=fake_module):
            cm.load_browser_records(
                browser="firefox",
                cookie_file=None,
                key_file=None,
                domain="app.example.com",
                domain_mode="host",
            )

        self.assertEqual(calls["domain_name"], "")


class WindowsDecryptionMessageTests(unittest.TestCase):
    class BrowserCookieError(Exception):
        pass

    def load_error(self, platform, error):
        def chrome(cookie_file=None, domain_name="", key_file=None):
            raise error

        fake_module = type(
            "FakeBrowserCookie3",
            (),
            {
                "chrome": staticmethod(chrome),
                "BrowserCookieError": self.BrowserCookieError,
            },
        )
        stderr = io.StringIO()
        with mock.patch.object(cm, "_import_browser_cookie3", return_value=fake_module):
            with mock.patch.object(cm.sys, "platform", platform):
                with contextlib.redirect_stderr(stderr):
                    result = cm.main(["--browser", "chrome", "--list"])
        self.assertEqual(result, 1)
        return stderr.getvalue()

    def test_failed_decryption_on_windows_names_app_bound_encryption(self):
        for error in (
            self.BrowserCookieError("Unable to get key for cookie decryption"),
            RuntimeError("Failed to decrypt the cipher text with DPAPI and no AES key."),
        ):
            with self.subTest(error=error):
                message = self.load_error("win32", error)
                self.assertIn(str(error), message)
                self.assertIn("App-Bound Encryption", message)
                self.assertIn("--load-netscape", message)

    def test_other_failures_do_not_blame_app_bound_encryption(self):
        decryption = self.BrowserCookieError("Unable to get key for cookie decryption")
        unreadable = self.BrowserCookieError("Unable to read database file")
        for platform, error in (("linux", decryption), ("win32", unreadable)):
            with self.subTest(platform=platform):
                message = self.load_error(platform, error)
                self.assertIn(str(error), message)
                self.assertNotIn("App-Bound Encryption", message)


class FirefoxExpiryUnitTests(unittest.TestCase):
    """Read made-up cookies.sqlite files through the real browser-cookie3 loaders.

    Firefox stored the expiry in seconds up to schema 15 and stores it in milliseconds
    from schema 16 (Firefox 142).
    """

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.future = int(time.time()) + 30 * 86400
        self.past = int(time.time()) - 86400

    def make_database(self, path, *, schema_version, scale):
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.execute(
                "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, "
                "host TEXT, path TEXT, expiry INTEGER, isSecure INTEGER, isHttpOnly INTEGER)"
            )
            connection.executemany(
                "INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly) "
                "VALUES (?, 'made-up', '.example.com', '/', ?, 1, 0)",
                [
                    ("live", self.future * scale + (scale - 1)),
                    ("expired", self.past * scale),
                ],
            )
            connection.execute(f"PRAGMA user_version = {schema_version}")
            connection.commit()
        return path

    def export(self, *arguments):
        output = self.directory / "export.json"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = cm.main([*arguments, "--export-json", str(output), "--force"])
        self.assertEqual(result, 0, stderr.getvalue())
        cookies = json.loads(output.read_text(encoding="utf-8"))["cookies"]
        return {cookie["name"]: cookie["expires"] for cookie in cookies}, stderr.getvalue()

    def test_both_units_load_and_expired_cookies_stay_omitted(self):
        for schema_version, scale in ((15, 1), (16, 1000), (17, 1000)):
            database = self.make_database(
                self.directory / f"schema-{schema_version}" / "cookies.sqlite",
                schema_version=schema_version,
                scale=scale,
            )
            # Without --browser, the path any Firefox fork uses, the family is inferred.
            for browser in ([], ["--browser", "firefox"], ["--browser", "librewolf"]):
                with self.subTest(schema_version=schema_version, browser=browser):
                    arguments = [*browser, "--cookie-file", str(database)]
                    cookies, messages = self.export(*arguments)
                    self.assertEqual(cookies, {"live": self.future})
                    self.assertIn("Omitted 1 expired cookie(s)", messages)
                    self.assertNotIn("skipped", messages)

                    cookies, _ = self.export(*arguments, "--include-expired")
                    self.assertEqual(cookies, {"live": self.future, "expired": self.past})

    def test_unit_is_recognized_when_the_schema_version_is_missing(self):
        for scale in (1, 1000):
            with self.subTest(scale=scale):
                database = self.make_database(
                    self.directory / f"scale-{scale}" / "cookies.sqlite",
                    schema_version=0,
                    scale=scale,
                )
                cookies, _ = self.export("--cookie-file", str(database))
                self.assertEqual(cookies, {"live": self.future})

    def test_default_profile_uses_the_schema_of_its_own_database(self):
        home = self.directory / "home"
        if sys.platform == "win32":
            roots = {"firefox": "Mozilla/Firefox", "librewolf": "librewolf"}
        elif sys.platform == "darwin":
            support = "Library/Application Support/"
            roots = {"firefox": support + "Firefox", "librewolf": support + "librewolf"}
        else:
            roots = {"firefox": ".mozilla/firefox", "librewolf": ".librewolf"}
        for browser, root in roots.items():
            self.make_database(
                home / root / "made-up.default" / "cookies.sqlite",
                schema_version=16,
                scale=1000,
            )
            (home / root / "profiles.ini").write_text(
                "[Profile0]\nName=default\nIsRelative=1\nPath=made-up.default\nDefault=1\n",
                encoding="utf-8",
            )
        environment = {
            name: str(home) for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
        }
        for browser in roots:
            with self.subTest(browser=browser), mock.patch.dict(os.environ, environment):
                cookies, _ = self.export("--browser", browser, "--domain", "example.com")
                self.assertEqual(cookies, {"live": self.future})

    def test_database_locked_by_a_running_browser_can_be_recognized(self):
        database = self.make_database(
            self.directory / "cookies.sqlite", schema_version=16, scale=1000
        )
        with contextlib.closing(sqlite3.connect(database)) as running:
            running.execute("PRAGMA locking_mode = EXCLUSIVE")
            running.execute("PRAGMA journal_mode = WAL")
            running.execute("UPDATE moz_cookies SET value = 'made-up-too'")
            running.commit()
            started = time.monotonic()
            self.assertEqual(cm.resolve_browser_name(None, str(database), None), "firefox")
            # SQLite would otherwise wait five seconds for the lock.
            self.assertLess(time.monotonic() - started, 2)


class BehaviorTests(unittest.TestCase):
    def test_deduplicate_last_wins(self):
        one = cm.CookieRecord("sid", "old", "example.com")
        two = cm.CookieRecord("sid", "new", "example.com")
        unique, count = cm.deduplicate([one, two])
        self.assertEqual(count, 1)
        self.assertEqual(unique[0].value, "new")

    def test_expired_filter(self):
        old = cm.CookieRecord("old", "1", "example.com", expires=int(time.time()) - 10)
        live = cm.CookieRecord("live", "1", "example.com", expires=int(time.time()) + 10)
        session = cm.CookieRecord("session", "1", "example.com")
        kept, removed = cm.remove_expired([old, live, session], include_expired=False)
        self.assertEqual(removed, 1)
        self.assertEqual({r.name for r in kept}, {"live", "session"})

    def test_custom_headers_reject_credential_overrides(self):
        with self.assertRaises(cm.ValidationError):
            cm.parse_custom_headers(["Cookie: stolen=true"])
        with self.assertRaises(cm.ValidationError):
            cm.parse_custom_headers(["Authorization: Bearer x"])
        self.assertEqual(cm.parse_custom_headers(["Accept: application/json"]), {"Accept": "application/json"})

    def test_requests_session_preserves_expiry_and_httponly(self):
        record = cm.CookieRecord(
            "sid",
            "secret",
            ".example.com",
            host_only=False,
            expires=1893456000,
            secure=True,
            httponly=True,
        )
        session = cm.create_session([record])
        try:
            cookie = next(iter(session.cookies))
            self.assertEqual(cookie.expires, 1893456000)
            self.assertTrue(cookie.has_nonstandard_attr("HTTPOnly"))
            self.assertTrue(cookie.secure)
            self.assertTrue(cookie.domain_specified)
        finally:
            session.close()

    def test_local_http_replay_sends_matching_cookie(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = self.headers.get("Cookie", "").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            record = cm.CookieRecord("sid", "secret", "127.0.0.1", host_only=True)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                cm.test_url(
                    [record],
                    f"http://127.0.0.1:{server.server_port}/account",
                    timeout=2,
                    allow_redirects=True,
                    body_preview=True,
                    preview_bytes=100,
                    headers={},
                    user_agent=None,
                    verify_tls=True,
                )
            rendered = output.getvalue()
            self.assertIn("Status: 200", rendered)
            self.assertIn("Cookies sent: sid", rendered)
            self.assertIn("sid=secret", rendered)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_default_redaction_discloses_no_credential_characters(self):
        self.assertEqual(cm.redact_value("SESSION-SECRET"), "<14 chars>")
        self.assertEqual(cm.redact_value("SESSION-SECRET", show=True), "SESSION-SECRET")

    def test_cookie_prefix_semantics_warn_without_rejecting_import(self):
        invalid_host = cm.CookieRecord(
            "__Host-session",
            "x",
            ".example.com",
            path="/deep",
            secure=False,
            host_only=False,
        )
        invalid_secure = cm.CookieRecord(
            "__Secure-session", "x", "example.com", secure=False, host_only=True
        )
        warnings = cm.cookie_prefix_warnings([invalid_host, invalid_secure])
        self.assertEqual(len(warnings), 2)
        self.assertIn("invalid __Host- semantics", warnings[0])
        self.assertIn("invalid __Secure- semantics", warnings[1])

    def test_cookie_prefix_warnings_are_case_insensitive(self):
        invalid_host = cm.CookieRecord(
            "__host-lower",
            "x",
            ".example.com",
            path="/deep",
            secure=False,
            host_only=False,
        )
        invalid_secure = cm.CookieRecord(
            "__SECURE-upper", "x", "example.com", secure=False, host_only=True
        )

        warnings = cm.cookie_prefix_warnings([invalid_host, invalid_secure])

        self.assertEqual(len(warnings), 2)
        self.assertTrue(any("__host-lower" in warning for warning in warnings))
        self.assertTrue(any("__SECURE-upper" in warning for warning in warnings))

    def test_boolean_optional_actions(self):
        parser = cm.build_parser()
        args = parser.parse_args(["--no-security-warning", "--no-redirects", "--no-verify-tls"])
        self.assertFalse(args.security_warning)
        self.assertFalse(args.redirects)
        self.assertFalse(args.verify_tls)


class ValueRedactionTests(unittest.TestCase):
    CONTENT = "made-up-session-token"
    MASKED = "<nameless, 21 chars>"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def write_netscape(self, *rows):
        path = self.directory / "cookies.txt"
        path.write_text("# Netscape HTTP Cookie File\n" + "".join(rows), encoding="utf-8")
        return path

    def nameless_file(self):
        return self.write_netscape(f"example.com\tFALSE\t/\tFALSE\t0\t\t{self.CONTENT}\n")

    def run_cli(self, *arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = cm.main(list(arguments))
        return result, stdout.getvalue(), stderr.getvalue()

    def test_repr_hides_the_value(self):
        record = cm.CookieRecord("sid", self.CONTENT, "example.com")
        self.assertNotIn(self.CONTENT, repr(record))
        self.assertNotIn(self.CONTENT, repr([record]))
        self.assertIn("sid", repr(record))
        nameless = cm.load_netscape_records(self.nameless_file())[0]
        self.assertNotIn(self.CONTENT, repr(nameless))

    def test_list_hides_the_content_of_a_nameless_cookie(self):
        path = str(self.nameless_file())
        result, stdout, stderr = self.run_cli("--load-netscape", path, "--list")
        self.assertEqual(result, 0)
        self.assertNotIn(self.CONTENT, stdout + stderr)
        self.assertIn(self.MASKED, stdout)
        _, stdout, _ = self.run_cli("--load-netscape", path, "--list", "--show-values")
        self.assertIn(self.CONTENT, stdout)

    def test_invalid_nameless_cookie_is_not_quoted_in_the_error(self):
        path = self.write_netscape("example.com\tFALSE\t/\tFALSE\t0\t\tmade up token\n")
        result, stdout, stderr = self.run_cli("--load-netscape", str(path), "--list")
        self.assertEqual(result, 1)
        self.assertIn("Invalid cookie at line 2", stderr)
        self.assertNotIn("made up token", stdout + stderr)

    def test_nameless_cookie_stays_nameless_in_both_export_formats(self):
        source = str(self.nameless_file())
        for load, export in (
            ("--load-json", "--export-json"),
            ("--load-netscape", "--export-netscape"),
        ):
            with self.subTest(export=export):
                output = str(self.directory / "export")
                result, stdout, stderr = self.run_cli(
                    "--load-netscape", source, export, output, "--force"
                )
                self.assertEqual(result, 0)
                self.assertNotIn(self.CONTENT, stdout + stderr)
                self.assertIn(self.CONTENT, Path(output).read_text(encoding="utf-8"))
                _, stdout, stderr = self.run_cli(load, output, "--list")
                self.assertNotIn(self.CONTENT, stdout + stderr)
                self.assertIn(self.MASKED, stdout)

    def test_nameless_cookie_is_no_duplicate_of_a_cookie_named_like_its_content(self):
        named = "example.com\tFALSE\t/\tFALSE\t0\tsid\tmade-up\n"
        nameless = "example.com\tFALSE\t/\tFALSE\t0\t\tsid\n"
        for rows in ((named, nameless), (nameless, named)):
            with self.subTest(rows=rows):
                records = cm.load_netscape_records(self.write_netscape(*rows))
                unique, count = cm.deduplicate([*records, *records])
                self.assertEqual(count, 2)
                self.assertEqual(
                    {(record.name, record.value, record.nameless) for record in unique},
                    {("sid", "made-up", False), ("sid", "", True)},
                )

    def test_nameless_cookie_is_replayed_without_printing_it(self):
        record = cm.load_netscape_records(self.nameless_file())[0]
        header = cm._strict_cookie_header([record.to_cookie()], "http://example.com/")
        self.assertEqual(header, self.CONTENT)
        self.assertEqual(cm._cookie_names_from_request(header), [self.MASKED])
        self.assertEqual(cm._cookie_names_from_request(f"a=1; {header}"), ["a", self.MASKED])

    def test_editor_does_not_print_the_content_of_a_nameless_cookie(self):
        answers = {
            "kept": (["edit 0", "", "", "", "", "", "", "", "quit", "y"], ""),
            "named": (["edit 0", "sid", "", "", "", "", "", "", "quit", "y"], ""),
            "new content": (["edit 0", "", "", "", "", "", "", "", "quit", "y"], "other"),
            "deleted": (["delete 0", "quit", "y"], ""),
        }
        expected = {
            "kept": [(self.CONTENT, "", True)],
            "named": [("sid", self.CONTENT, False)],
            "new content": [("other", "", True)],
            "deleted": [],
        }
        for case, (typed, hidden) in answers.items():
            with self.subTest(case=case):
                records = cm.load_netscape_records(self.nameless_file())
                output = io.StringIO()

                def answer(prompt="", replies=iter(typed), screen=output):
                    screen.write(prompt)
                    return next(replies)

                with mock.patch("builtins.input", side_effect=answer):
                    with mock.patch.object(cm.getpass, "getpass", return_value=hidden):
                        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                            cm.interactive_editor(
                                records,
                                show_values=False,
                                force=False,
                                bare_json=False,
                                timeout=2,
                                allow_redirects=True,
                                preview_bytes=100,
                                headers={},
                                user_agent=None,
                                verify_tls=True,
                            )
                self.assertNotIn(self.CONTENT, output.getvalue())
                self.assertEqual(
                    [(record.name, record.value, record.nameless) for record in records],
                    expected[case],
                )


class PublicCliContractTests(unittest.TestCase):
    def test_every_place_names_the_same_version(self):
        root = Path(cm.__file__).resolve().parent
        if not (root / "pyproject.toml").is_file():
            self.skipTest("the module is not imported from a source tree")
        expected = {
            "pyproject.toml": f'version = "{cm.VERSION}"',
            "README.md": f"# Cookie Manager {cm.VERSION}",
            "CHANGELOG.md": f"## {cm.VERSION} (",
        }
        for name, line in expected.items():
            with self.subTest(file=name):
                lines = (root / name).read_text(encoding="utf-8").splitlines()
                self.assertTrue(any(item.startswith(line) for item in lines))
        self.assertIn(f"Cookie Manager {cm.VERSION}\n", cm.__doc__)

    def test_no_arguments_prints_help_without_selecting_a_browser(self):
        stdout = io.StringIO()
        with mock.patch.object(
            cm, "_import_browser_cookie3", side_effect=AssertionError("browser import should not occur")
        ):
            with contextlib.redirect_stdout(stdout):
                result = cm.main([])
        self.assertEqual(result, 0)
        self.assertIn("usage:", stdout.getvalue().lower())
        self.assertIn("--browser", stdout.getvalue())

    def test_action_without_source_is_usage_error(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = cm.main(["--list"])
        self.assertEqual(result, 2)
        self.assertIn("No cookie source selected", stderr.getvalue())

    def test_browser_selection_has_no_implicit_default(self):
        with self.assertRaises(cm.UsageError):
            cm.resolve_browser_name(None, None, None)

    def test_firefox_database_can_be_inferred_but_chromium_requires_browser(self):
        with tempfile.TemporaryDirectory() as directory:
            firefox_db = Path(directory) / "firefox.sqlite"
            chromium_db = Path(directory) / "chromium.sqlite"
            with contextlib.closing(sqlite3.connect(firefox_db)) as connection:
                connection.execute("CREATE TABLE moz_cookies (id INTEGER)")
                connection.commit()
            with contextlib.closing(sqlite3.connect(chromium_db)) as connection:
                connection.execute("CREATE TABLE cookies (id INTEGER)")
                connection.commit()

            self.assertEqual(cm.resolve_browser_name(None, str(firefox_db), None), "firefox")
            with self.assertRaises(cm.UsageError):
                cm.resolve_browser_name(None, str(chromium_db), None)

    def test_bare_json_list_requires_json_export(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = cm.main(["--browser", "firefox", "--bare-json-list"])
        self.assertEqual(result, 2)
        self.assertIn("--bare-json-list requires --export-json", stderr.getvalue())

    def test_list_keeps_status_on_stderr_and_table_on_stdout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.json"
            path.write_text(
                json.dumps(
                    [
                        {
                            "name": "sid",
                            "value": "secret",
                            "domain": "example.com",
                            "expires": None,
                        }
                    ]
                ),
                encoding="utf-8",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = cm.main(["--load-json", str(path), "--list"])
        self.assertEqual(result, 0)
        self.assertIn("sid", stdout.getvalue())
        self.assertIn("<6 chars>", stdout.getvalue())
        self.assertNotIn("secret", stdout.getvalue() + stderr.getvalue())
        self.assertNotIn("Loaded 1 cookie", stdout.getvalue())
        self.assertIn("Loaded 1 cookie", stderr.getvalue())

    def test_nested_editor_eof_is_cleanly_cancelled(self):
        records = [cm.CookieRecord("sid", "x", "example.com")]
        stderr = io.StringIO()
        with mock.patch("builtins.input", side_effect=["add", EOFError(), EOFError()]):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                result = cm.interactive_editor(
                    records,
                    show_values=False,
                    force=False,
                    bare_json=False,
                    timeout=2,
                    allow_redirects=True,
                    preview_bytes=100,
                    headers={},
                    user_agent=None,
                    verify_tls=True,
                )
        self.assertEqual(result, records)
        self.assertIn("cancelled current editor command", stderr.getvalue())

    def test_main_keyboard_interrupt_exits_130_without_traceback(self):
        stderr = io.StringIO()
        with mock.patch.object(cm, "run", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stderr(stderr):
                result = cm.main(["--browser", "firefox", "--list"])
        self.assertEqual(result, 130)
        self.assertIn("Interrupted.", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_timeout_rejects_nan_and_nonpositive_values_at_parse_time(self):
        parser = cm.build_parser()
        for value in ("nan", "inf", "0", "-1"):
            with self.subTest(value=value):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        parser.parse_args(["--timeout", value])


class ImportSafetyTests(unittest.TestCase):
    def test_json_import_enforces_file_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.json"
            path.write_text("[]" + (" " * 32), encoding="utf-8")
            with mock.patch.object(cm, "MAX_IMPORT_BYTES", 8):
                with self.assertRaises(cm.ValidationError):
                    cm.load_json_records(path)

    def test_json_import_enforces_record_count_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cookies.json"
            payload = [
                {"name": "a", "value": "1", "domain": "example.com"},
                {"name": "b", "value": "2", "domain": "example.com"},
            ]
            path.write_text(json.dumps(payload), encoding="utf-8")
            with mock.patch.object(cm, "MAX_COOKIE_RECORDS", 1):
                with self.assertRaises(cm.ValidationError):
                    cm.load_json_records(path)

    def test_deep_json_is_reported_as_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "deep.json"
            path.write_text("[" * 10000 + "]" * 10000, encoding="utf-8")
            with self.assertRaises(cm.CookieManagerError) as caught:
                cm.load_json_records(path)
            self.assertIn("nesting is too deep", str(caught.exception))

    @unittest.skipUnless(os.name == "posix", "symlink behavior is POSIX-specific")
    def test_dangling_symlink_requires_overwrite_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            output = parent / "cookies.json"
            output.symlink_to(parent / "missing-target")
            with mock.patch.object(cm.sys.stdin, "isatty", return_value=False):
                with self.assertRaises(cm.CookieManagerError):
                    cm.atomic_write_text(output, "new-export\n", force=False)
            self.assertTrue(output.is_symlink())

    def test_existing_file_non_tty_requires_force(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "cookies.json"
            target.write_text("old", encoding="utf-8")
            with mock.patch.object(cm.sys.stdin, "isatty", return_value=False):
                with self.assertRaises(cm.CookieManagerError):
                    cm.atomic_write_text(target, "new\n", force=False)
            self.assertEqual(target.read_text(encoding="utf-8"), "old")

    def test_atomic_write_cleans_up_temp_file_on_replace_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            target = parent / "cookies.json"
            with mock.patch.object(cm.os, "replace", side_effect=OSError("simulated replace failure")):
                with self.assertRaises(OSError):
                    cm.atomic_write_text(target, "secret\n", force=True)
            self.assertFalse(target.exists())
            self.assertEqual(list(parent.glob(".cookies.json.*.tmp")), [])

    @unittest.skipUnless(os.name == "posix", "symlink behavior is POSIX-specific")
    def test_atomic_write_replaces_final_symlink_without_overwriting_target(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            victim = parent / "victim.txt"
            output = parent / "cookies.json"
            victim.write_text("do-not-touch", encoding="utf-8")
            output.symlink_to(victim)

            cm.atomic_write_text(output, "new-export\n", force=True)

            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-touch")
            self.assertFalse(output.is_symlink())
            self.assertEqual(output.read_text(encoding="utf-8"), "new-export\n")


class RequestsCookiePolicyTests(unittest.TestCase):
    def test_secure_cookie_is_not_sent_over_plain_http(self):
        record = cm.CookieRecord(
            "sid", "secret", ".example.com", secure=True, host_only=False
        )
        cookies = [record.to_cookie()]

        http_header = cm._strict_cookie_header(cookies, "http://example.com/")
        https_header = cm._strict_cookie_header(cookies, "https://example.com/")

        self.assertIsNone(http_header)
        self.assertIn("sid=secret", https_header or "")

    def test_cookie_path_policy_is_preserved(self):
        record = cm.CookieRecord(
            "account", "yes", "example.com", path="/account", host_only=True
        )
        cookies = [record.to_cookie()]

        matching = cm._strict_cookie_header(
            cookies, "https://example.com/account/settings"
        )
        nonmatching = cm._strict_cookie_header(
            cookies, "https://example.com/public"
        )

        self.assertIn("account=yes", matching or "")
        self.assertIsNone(nonmatching)

    def test_send_time_policy_blocks_host_only_cookie_on_subdomain(self):
        host_only = cm.CookieRecord("host", "secret", "apex.test", host_only=True)
        domain = cm.CookieRecord("domain", "shared", ".apex.test", host_only=False)
        header = cm._strict_cookie_header(
            [host_only.to_cookie(), domain.to_cookie()],
            "http://sub.apex.test/",
        )
        self.assertNotIn("host=secret", header or "")
        self.assertIn("domain=shared", header or "")

    def test_redirect_rechecks_host_only_scope_before_each_send(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header(
                        "Location",
                        f"http://sub.apex.test:{self.server.server_port}/final",
                    )
                    self.end_headers()
                    return

                body = self.headers.get("Cookie", "").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        original_getaddrinfo = socket.getaddrinfo

        def local_dns(host, *args, **kwargs):
            if host in {"apex.test", "sub.apex.test"}:
                host = "127.0.0.1"
            return original_getaddrinfo(host, *args, **kwargs)

        session = cm.create_session(
            [
                cm.CookieRecord("host", "secret", "apex.test", host_only=True),
                cm.CookieRecord("domain", "shared", ".apex.test", host_only=False),
            ]
        )
        session.trust_env = False
        try:
            with mock.patch("socket.getaddrinfo", side_effect=local_dns):
                direct = session.get(
                    f"http://sub.apex.test:{server.server_port}/direct", timeout=2
                )
                response = session.get(
                    f"http://apex.test:{server.server_port}/redirect",
                    timeout=2,
                    allow_redirects=True,
                )
            self.assertEqual(direct.text, "domain=shared")
            self.assertNotIn("host=secret", direct.request.headers.get("Cookie", ""))
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.history), 1)
            self.assertIn("host=secret", response.history[0].request.headers.get("Cookie", ""))
            final_cookie = response.request.headers.get("Cookie", "")
            self.assertNotIn("host=secret", final_cookie)
            self.assertIn("domain=shared", final_cookie)
            self.assertEqual(response.text, "domain=shared")
        finally:
            session.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
