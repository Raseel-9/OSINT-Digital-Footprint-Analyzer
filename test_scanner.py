"""Offline tests for the scan engine: python -m unittest test_scanner"""

import unittest
from datetime import datetime, timedelta, timezone

import scanner
from scanner import Finding, ScanReport


class NormalizeTargetTests(unittest.TestCase):
    def test_strips_url_parts(self):
        self.assertEqual(scanner.normalize_target("https://www.Example.com:8080/a/b?q=1#x"), "example.com")
        self.assertEqual(scanner.normalize_target("  sub.example.co.uk/  "), "sub.example.co.uk")
        self.assertEqual(scanner.normalize_target("user:pw@example.org"), "example.org")

    def test_only_leading_www_is_removed(self):
        # The original code used str.replace, which corrupted names like "awww.net".
        self.assertEqual(scanner.normalize_target("awww.net"), "awww.net")

    def test_rejects_invalid(self):
        for bad in ("", "not a domain", "localhost", "-bad.com", "exa_mple.com"):
            self.assertIsNone(scanner.normalize_target(bad), bad)


class DateHandlingTests(unittest.TestCase):
    def test_naive_and_aware_dates_are_comparable(self):
        # Regression: subtracting a tz-aware WHOIS date from datetime.now() raised TypeError.
        aware = datetime(2030, 1, 1, tzinfo=timezone(timedelta(hours=3)))
        naive = datetime(2030, 1, 1)
        for value in (aware, naive, [naive, aware], "2030-01-01T00:00:00"):
            result = scanner._as_utc(value)
            self.assertIsNotNone(result)
            self.assertIsInstance((result - datetime.now(timezone.utc)).days, int)

    def test_garbage_dates(self):
        self.assertIsNone(scanner._as_utc(None))
        self.assertIsNone(scanner._as_utc("not a date"))
        self.assertIsNone(scanner._as_utc([]))


class ScoringTests(unittest.TestCase):
    def test_score_and_grade(self):
        rep = ScanReport("example.com", "now")
        self.assertEqual((rep.score, rep.grade), (100, "A"))
        rep.findings = [Finding("high", "x", "t"), Finding("medium", "x", "t"), Finding("low", "x", "t")]
        self.assertEqual(rep.score, 100 - 15 - 8 - 3)
        self.assertEqual(rep.grade, "C")  # 74 sits just under the B threshold of 75
        rep.findings = [Finding("high", "x", "t")] * 10
        self.assertEqual((rep.score, rep.grade), (0, "F"))

    def test_run_scan_stops_and_survives_module_errors(self):
        original = scanner.MODULES
        calls = []

        def boom(_):
            calls.append("boom")
            raise RuntimeError("module crashed")

        scanner.MODULES = [("a", "A", "domain", boom), ("b", "B", "domain", boom)]
        try:
            rep = scanner.run_scan("example.invalid", {"a", "b"}, should_stop=lambda: len(calls) >= 1)
        finally:
            scanner.MODULES = original
        self.assertEqual(calls, ["boom"])
        self.assertIn("module crashed", rep.modules["a"]["error"])
        self.assertNotIn("b", rep.modules)


if __name__ == "__main__":
    unittest.main()
