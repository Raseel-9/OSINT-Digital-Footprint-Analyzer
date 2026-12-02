"""Offline tests for the VirusTotal reputation module, using mocked API responses.

    python -m unittest test_virustotal
"""

import io
import json
import os
import socket
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest import mock

import report as report_export
import scanner
import virustotal as vt

KEY = "test-key-0123456789abcdef"
SHA = "a" * 64


def response(payload):
    resp = mock.MagicMock()
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    resp.__enter__.return_value.read.return_value = body
    return resp


def http_error(status, code="", message=""):
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    return urllib.error.HTTPError("https://www.virustotal.com/api/v3/x", status, "err", {}, io.BytesIO(body))


def engine(name, category, result):
    return {"engine_name": name, "category": category, "result": result, "method": "blacklist"}


def url_report(stats, results=None, sha=SHA, date=1761000000):
    return {"data": {"id": sha, "type": "url", "attributes": {
        "last_analysis_stats": stats, "last_analysis_results": results or {},
        "last_analysis_date": date, "reputation": -5}}}


class Base(unittest.TestCase):
    def setUp(self):
        vt.clear_cache()
        patcher = mock.patch("virustotal.urllib.request.urlopen")
        self.urlopen = patcher.start()
        self.addCleanup(patcher.stop)

    def requests(self):
        return [c.args[0] for c in self.urlopen.call_args_list]


class InputTests(unittest.TestCase):
    def test_classification_preserves_paths_and_queries(self):
        self.assertEqual(vt.classify_target("example.com", "example.com"), ("domain", "example.com"))
        self.assertEqual(vt.classify_target("www.example.com", "example.com"), ("domain", "example.com"))
        self.assertEqual(vt.classify_target(" https://Ex.com/a/b?x=1&y=2#f ", "ex.com"),
                         ("url", "https://Ex.com/a/b?x=1&y=2#f"))
        self.assertEqual(vt.classify_target("ex.com/login?next=/admin", "ex.com"),
                         ("url", "http://ex.com/login?next=/admin"))
        self.assertEqual(vt.classify_target("ex.com:8080", "ex.com"), ("url", "http://ex.com:8080"))

    def test_url_identifier_is_unpadded_urlsafe_base64(self):
        url = "http://ex.com/?a=1&b=~~~"
        ident = vt.url_id(url)
        self.assertNotIn("=", ident)
        self.assertNotIn("+", ident)
        self.assertNotIn("/", ident)
        self.assertEqual(vt.base64.urlsafe_b64decode(ident + "=" * (-len(ident) % 4)).decode(), url)

    def test_clean_strips_control_characters(self):
        self.assertEqual(vt.clean("bad\x1b[31mname\x00"), "bad [31mname")
        self.assertTrue(vt.clean("x" * 500, 50).endswith("…"))


class VerdictTests(unittest.TestCase):
    def v(self, stats, engines=()):
        return vt.compute_verdict(stats, list(engines))

    def test_malicious_wins_over_suspicious(self):
        self.assertEqual(self.v({"malicious": 1, "suspicious": 4, "harmless": 60})[0], vt.VERDICT_MALICIOUS)

    def test_suspicious_without_malicious(self):
        self.assertEqual(self.v({"malicious": 0, "suspicious": 2, "undetected": 20})[0], vt.VERDICT_SUSPICIOUS)

    def test_no_detections_requires_engines_reporting(self):
        verdict, mal, sus, total = self.v({"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20,
                                           "timeout": 3})
        self.assertEqual((verdict, mal, sus, total), (vt.VERDICT_CLEAN, 0, 0, 90))

    def test_empty_or_invalid_stats_are_unknown_not_clean(self):
        for stats in ({}, None, "garbage", {"malicious": 0, "suspicious": 0, "timeout": 5},
                      {"malicious": "x", "harmless": None}):
            self.assertEqual(self.v(stats)[0], vt.VERDICT_UNKNOWN, stats)

    def test_engine_results_override_inconsistent_stats(self):
        engines = [{"engine": "A", "category": "malicious", "result": "phishing"}]
        self.assertEqual(self.v({"malicious": 0, "harmless": 10}, engines)[0], vt.VERDICT_MALICIOUS)


class LookupTests(Base):
    def test_url_report_malicious(self):
        self.urlopen.return_value = response(url_report(
            {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 10, "timeout": 1},
            {"Zeta": engine("Zeta", "harmless", "clean"), "Alpha": engine("Alpha", "malicious", "phishing"),
             "Beta": engine("Beta", "suspicious", "suspicious"), "Gamma": engine("Gamma", "malicious", "malware")}))
        url = "https://ex.com/login.php?session=1&next=%2Fhome"
        data = vt.lookup(url, "ex.com", api_key=KEY)

        req = self.requests()[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(req.full_url, f"{vt.API_BASE}/urls/{vt.url_id(url)}")
        self.assertEqual(req.get_header("X-apikey"), KEY)
        self.assertEqual((data["status"], data["verdict"]), ("found", vt.VERDICT_MALICIOUS))
        self.assertEqual((data["malicious"], data["suspicious"], data["engines_reporting"]), (2, 1, 73))
        self.assertEqual(data["report_type"], "URL reputation")
        self.assertEqual(data["target"], url)
        self.assertEqual(data["report_link"], f"https://www.virustotal.com/gui/url/{SHA}")
        self.assertEqual(data["last_analysis"], "2025-10-20 22:40 UTC")
        self.assertEqual([e["engine"] for e in data["engines"]], ["Alpha", "Gamma", "Beta", "Zeta"])

    def test_domain_report_no_detections(self):
        self.urlopen.return_value = response({"data": {"id": "ex.com", "type": "domain", "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 65, "undetected": 25},
            "last_analysis_results": {}, "last_analysis_date": 1761000000}}})
        data = vt.lookup("ex.com", "ex.com", api_key=KEY)
        self.assertEqual(self.requests()[0].full_url, f"{vt.API_BASE}/domains/ex.com")
        self.assertEqual((data["verdict"], data["report_type"]), (vt.VERDICT_CLEAN, "Domain reputation"))
        self.assertEqual(data["report_link"], "https://www.virustotal.com/gui/domain/ex.com")

    def test_report_without_completed_analysis_is_unknown(self):
        self.urlopen.return_value = response(url_report({"malicious": 0, "suspicious": 0, "harmless": 0}))
        data = vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
        self.assertEqual(data["verdict"], vt.VERDICT_UNKNOWN)

    def test_not_found_shows_no_existing_report(self):
        self.urlopen.side_effect = http_error(404, "NotFoundError", "URL not found")
        data = vt.lookup("https://ex.com/x", "ex.com", api_key=KEY)
        self.assertEqual((data["status"], data["verdict"], data["message"]),
                         ("no_report", vt.VERDICT_UNKNOWN, "No existing report"))
        self.assertTrue(data["report_link"].startswith("https://www.virustotal.com/gui/search/"))

    def test_errors_are_never_reported_as_clean(self):
        cases = [
            (http_error(401, "WrongCredentialsError", f"Wrong API key {KEY}"), "auth"),
            (http_error(403, "ForbiddenError"), "forbidden"),
            (http_error(429, "QuotaExceededError"), "rate_limit"),
            (http_error(429, "TooManyRequestsError"), "rate_limit"),
            (http_error(503, "TransientError"), "server"),
            (http_error(400, "InvalidArgumentError", "bad"), "bad_request"),
            (TimeoutError("timed out"), "timeout"),
            (urllib.error.URLError(socket.timeout("timed out")), "timeout"),
            (urllib.error.URLError(ConnectionRefusedError("refused")), "network"),
            (urllib.error.URLError(socket.gaierror("getaddrinfo failed")), "network"),
        ]
        for exc, kind in cases:
            with self.subTest(kind=kind, exc=exc):
                vt.clear_cache()
                self.urlopen.side_effect = exc
                data = vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
                self.assertEqual(data["status"], "error")
                self.assertEqual(data["error_kind"], kind)
                self.assertEqual(data["verdict"], vt.VERDICT_UNKNOWN)
                self.assertTrue(data["message"])
                self.assertNotIn(KEY, json.dumps(data))
                finding = scanner.reputation_findings(data)[0]
                self.assertIn("not a clean result", finding.recommendation)

    def test_unreadable_and_malformed_responses(self):
        for body in (b"<html>oops</html>", b"[]", json.dumps({"data": {"id": SHA}}).encode()):
            vt.clear_cache()
            self.urlopen.side_effect = None
            self.urlopen.return_value = response(body)
            data = vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
            self.assertEqual((data["status"], data["verdict"]), ("error", vt.VERDICT_UNKNOWN), body)

    def test_missing_api_key(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(vt, "ENV_FILE", os.path.join(tempfile.gettempdir(), "no-such-file.env")):
            data = vt.lookup("https://ex.com/", "ex.com")
        self.assertEqual((data["status"], data["verdict"]), ("not_configured", vt.VERDICT_UNKNOWN))
        self.assertIn(vt.ENV_VAR, data["message"])
        self.urlopen.assert_not_called()

    def test_key_loading_from_env_and_dotenv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".env")
            with open(path, "w") as fh:
                fh.write("# comment\nOTHER=1\nVIRUSTOTAL_API_KEY = 'from-file'\n")
            with mock.patch.object(vt, "ENV_FILE", path):
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(vt.get_api_key(), "from-file")
                with mock.patch.dict(os.environ, {vt.ENV_VAR: "from-env"}):
                    self.assertEqual(vt.get_api_key(), "from-env")

    def test_cache_reuses_results_but_not_errors(self):
        self.urlopen.return_value = response(url_report({"malicious": 0, "harmless": 5}))
        first = vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
        second = vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
        self.assertEqual(self.urlopen.call_count, 1)
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertEqual(second["verdict"], first["verdict"])

        self.urlopen.reset_mock()
        self.urlopen.side_effect = http_error(429, "QuotaExceededError")
        vt.lookup("https://other.com/", "other.com", api_key=KEY)
        vt.lookup("https://other.com/", "other.com", api_key=KEY)
        self.assertEqual(self.urlopen.call_count, 2)

    def test_cache_expires(self):
        self.urlopen.return_value = response(url_report({"harmless": 5}))
        clock = [0.0]
        with mock.patch("virustotal.time.monotonic", side_effect=lambda: clock[0]):
            vt.lookup("https://ex.com/", "ex.com", api_key=KEY)
            clock[0] = vt.CACHE_TTL - 1
            self.assertTrue(vt.lookup("https://ex.com/", "ex.com", api_key=KEY)["cached"])
            clock[0] = vt.CACHE_TTL + 1
            self.assertFalse(vt.lookup("https://ex.com/", "ex.com", api_key=KEY)["cached"])
        self.assertEqual(self.urlopen.call_count, 2)

    def test_lookup_only_contacts_virustotal_and_never_submits(self):
        self.urlopen.side_effect = http_error(404, "NotFoundError")
        vt.lookup("https://ex.com/path", "ex.com", api_key=KEY)
        vt.lookup("ex.com", "ex.com", api_key=KEY)
        for req in self.requests():
            self.assertTrue(req.full_url.startswith(vt.API_BASE + "/"))
            self.assertEqual(req.get_method(), "GET")


class SubmitTests(Base):
    def test_submit_and_poll_until_completed(self):
        analysis_id = f"u-{SHA}-1761000000"
        self.urlopen.side_effect = [
            response({"data": {"type": "analysis", "id": analysis_id}}),
            response({"data": {"attributes": {"status": "queued"}}}),
            response({"data": {"attributes": {"status": "completed", "date": 1761000000,
                                              "stats": {"malicious": 0, "suspicious": 1, "harmless": 50},
                                              "results": {"E": engine("E", "suspicious", "suspicious")}}},
                      "meta": {"url_info": {"id": SHA, "url": "https://ex.com/a?b=1"}}}),
        ]
        sleeps = []
        data = vt.submit_url("https://ex.com/a?b=1", api_key=KEY, sleep=sleeps.append)

        post = self.requests()[0]
        self.assertEqual((post.get_method(), post.full_url), ("POST", f"{vt.API_BASE}/urls"))
        self.assertEqual(post.get_header("Content-type"), "application/x-www-form-urlencoded")
        self.assertEqual(urllib.parse.parse_qs(post.data.decode()), {"url": ["https://ex.com/a?b=1"]})
        self.assertEqual(self.requests()[1].full_url, f"{vt.API_BASE}/analyses/{analysis_id}")
        self.assertEqual((data["status"], data["verdict"]), ("found", vt.VERDICT_SUSPICIOUS))
        self.assertEqual(data["report_link"], f"https://www.virustotal.com/gui/url/{SHA}")
        self.assertEqual(len(sleeps), 2)

        # The fresh result replaces any cached lookup.
        self.urlopen.reset_mock()
        self.assertTrue(vt.lookup("https://ex.com/a?b=1", "ex.com", api_key=KEY)["cached"])
        self.urlopen.assert_not_called()

    def test_submit_still_running_is_unknown(self):
        self.urlopen.side_effect = [response({"data": {"id": f"u-{SHA}-1"}})] + \
                                   [response({"data": {"attributes": {"status": "in-progress"}}})] * 3
        data = vt.submit_url("https://ex.com/", api_key=KEY, sleep=lambda s: None)
        self.assertEqual((data["status"], data["verdict"]), ("queued", vt.VERDICT_UNKNOWN))
        self.assertEqual(self.urlopen.call_count, 4)  # stays within the 4 requests/minute public limit

    def test_submit_errors(self):
        self.urlopen.side_effect = http_error(429, "QuotaExceededError")
        data = vt.submit_url("https://ex.com/", api_key=KEY, sleep=lambda s: None)
        self.assertEqual((data["status"], data["error_kind"], data["verdict"]),
                         ("error", "rate_limit", vt.VERDICT_UNKNOWN))


class IntegrationTests(Base):
    def test_reputation_does_not_affect_security_grade(self):
        self.urlopen.return_value = response(url_report({"malicious": 9, "harmless": 1},
                                                        {"A": engine("A", "malicious", "malware")}))
        with mock.patch.dict(os.environ, {vt.ENV_VAR: KEY}), \
                mock.patch.object(scanner, "resolve_ip", return_value="203.0.113.5"):
            rep = scanner.run_scan("ex.com", {"reputation"}, raw_input="https://ex.com/p?q=1")
        self.assertEqual(rep.input, "https://ex.com/p?q=1")
        self.assertEqual(rep.modules["reputation"]["target"], "https://ex.com/p?q=1")
        self.assertEqual(len(rep.findings), 1)
        self.assertFalse(rep.findings[0].scored)
        self.assertEqual(rep.findings[0].severity, "high")
        self.assertEqual((rep.score, rep.grade), (100, "A"))
        self.assertEqual(rep.counts()["high"], 0)

    def test_exports_escape_untrusted_values_and_omit_key(self):
        evil = "<script>alert(1)</script>"
        self.urlopen.return_value = response(url_report(
            {"malicious": 1}, {"x": engine(evil, "malicious", '"><img src=x onerror=alert(1)>')}))
        with mock.patch.dict(os.environ, {vt.ENV_VAR: KEY}), \
                mock.patch.object(scanner, "resolve_ip", return_value=None):
            rep = scanner.run_scan("ex.com", {"reputation"}, raw_input="https://ex.com/?q=<b>")
        rep.modules["reputation"]["report_link"] = "javascript:alert(1)"

        with tempfile.TemporaryDirectory() as tmp:
            html_path, json_path = os.path.join(tmp, "r.html"), os.path.join(tmp, "r.json")
            report_export.save_html(rep, html_path)
            report_export.save_json(rep, json_path)
            with open(html_path, encoding="utf-8") as fh:
                html = fh.read()
            with open(json_path, encoding="utf-8") as fh:
                raw_json = fh.read()

        self.assertNotIn(evil, html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("javascript:alert", html)
        self.assertNotIn("?q=<b>", html)
        self.assertNotIn(KEY, html)
        self.assertNotIn(KEY, raw_json)
        self.assertEqual(json.loads(raw_json)["modules"]["reputation"]["verdict"], vt.VERDICT_MALICIOUS)


class DemoEstimateTests(Base):
    def scan(self, raw, domain, **env):
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(vt, "ENV_FILE", os.path.join(tempfile.gettempdir(), "no-such-file.env")), \
                mock.patch.object(scanner, "resolve_ip", return_value=None):
            return scanner.run_scan(domain, {"reputation"}, raw_input=raw)

    def test_missing_key_shows_labelled_estimate_not_virustotal_verdict(self):
        rep = self.scan("https://new-login-verify.xyz/account/login", "new-login-verify.xyz")
        data = rep.modules["reputation"]
        self.assertEqual((data["status"], data["verdict"]), ("not_configured", vt.VERDICT_UNKNOWN))
        est = data["estimate"]
        self.assertEqual(est["label"], "Estimated (Demo)")
        self.assertIn("not VirusTotal", est["source"])
        # unresolved (+15) + abused .xyz TLD (+15) + credential keywords in URL (+10) = 40 risk
        self.assertEqual((est["risk_level"], est["score"]), ("Elevated risk", 60))
        self.urlopen.assert_not_called()
        finding = rep.findings[0]
        self.assertFalse(finding.scored)
        self.assertIn("Estimated (Demo)", finding.title)
        self.assertNotIn("VIRUSTOTAL_API_KEY", finding.title + finding.detail)
        self.assertEqual((rep.score, rep.grade), (100, "A"))   # estimate never touches the grade

    def test_estimate_is_deterministic_and_uses_scan_signals(self):
        modules = {"target": {"ip": "93.184.216.34"}, "whois": {"domain_age_years": 30.0},
                   "ssl": {"valid_until": "2027-01-01"}}
        a = scanner.estimate_reputation(modules, "example.com", "example.com")
        b = scanner.estimate_reputation(modules, "example.com", "example.com")
        self.assertEqual(a, b)
        self.assertEqual((a["risk_level"], a["score"]), ("Low risk", 100))

    def test_real_result_is_shown_without_estimate(self):
        self.urlopen.return_value = response(url_report({"malicious": 0, "harmless": 50}))
        rep = self.scan("https://ex.com/", "ex.com", VIRUSTOTAL_API_KEY=KEY)
        data = rep.modules["reputation"]
        self.assertEqual(data["verdict"], vt.VERDICT_CLEAN)
        self.assertNotIn("estimate", data)
        self.assertEqual(vt.friendly_status(data), "Live result from VirusTotal")

    def test_errors_and_no_report_fall_back_to_estimate(self):
        for side_effect in (http_error(429, "QuotaExceededError"), TimeoutError(), http_error(404, "NotFoundError")):
            vt.clear_cache()
            self.urlopen.side_effect = side_effect
            data = self.scan("https://ex.com/", "ex.com", VIRUSTOTAL_API_KEY=KEY).modules["reputation"]
            self.assertEqual(data["verdict"], vt.VERDICT_UNKNOWN)
            self.assertIn("estimate", data)

    def test_unexpected_module_exception_still_gives_clean_status(self):
        with mock.patch.object(vt, "lookup", side_effect=RuntimeError("boom")):
            data = self.scan("ex.com", "ex.com").modules["reputation"]
        self.assertEqual((data["status"], data["verdict"]), ("error", vt.VERDICT_UNKNOWN))
        self.assertIn("estimate", data)
        self.assertEqual(vt.friendly_status(data), "Live VirusTotal data is unavailable right now")

    def test_friendly_status_never_shows_raw_configuration_text(self):
        data = {"status": "not_configured", "lookup_type": "domain"}
        self.assertNotIn("VIRUSTOTAL_API_KEY", vt.friendly_status(data))
        self.assertNotIn("failed", vt.friendly_status(data).lower())

    def test_html_export_labels_estimate(self):
        rep = self.scan("ex.xyz", "ex.xyz")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.html")
            report_export.save_html(rep, path)
            with open(path, encoding="utf-8") as fh:
                html = fh.read()
        self.assertIn("Estimated reputation", html)
        self.assertIn("DEMO", html)
        self.assertIn("simulated, not VirusTotal data", html)
        self.assertNotIn("Lookup failed", html)


if __name__ == "__main__":
    unittest.main()
