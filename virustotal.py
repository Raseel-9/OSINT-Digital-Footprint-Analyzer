"""VirusTotal API v3 client for the URL Reputation module.

Only talks to virustotal.com — it never visits or fetches the target itself.
Endpoints used (https://docs.virustotal.com/reference):
  GET  /api/v3/urls/{id}         id = unpadded URL-safe base64 of the URL
  GET  /api/v3/domains/{domain}
  POST /api/v3/urls              form field "url"  -> analysis id
  GET  /api/v3/analyses/{id}

The API key is read from the VIRUSTOTAL_API_KEY environment variable or a
local .env file, and is never stored in results, logs or exported reports.
"""

import base64
import copy
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

try:
    import certifi
except ImportError:
    certifi = None

API_BASE = "https://www.virustotal.com/api/v3"
GUI_BASE = "https://www.virustotal.com/gui"
ENV_VAR = "VIRUSTOTAL_API_KEY"
ENV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
TIMEOUT = 15
CACHE_TTL = 15 * 60

VERDICT_MALICIOUS = "Malicious"
VERDICT_SUSPICIOUS = "Suspicious"
VERDICT_CLEAN = "No detections"
VERDICT_UNKNOWN = "Unknown"

DISCLAIMER = ("Results are third-party vendor detections aggregated by VirusTotal. "
              "'No detections' does not guarantee the target is safe.")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_cache = {}
_cache_lock = threading.Lock()


class VirusTotalError(Exception):
    """A failed request. `kind` is one of: not_found, auth, forbidden, rate_limit,
    timeout, network, server, bad_response, bad_request."""

    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


# ---------------------------------------------------------------- config
def get_api_key():
    key = os.environ.get(ENV_VAR, "").strip()
    if key:
        return key
    try:
        with open(ENV_FILE, encoding="utf-8") as fh:
            for line in fh:
                name, sep, value = line.strip().partition("=")
                if sep and name.strip() == ENV_VAR:
                    return value.strip().strip("'\"") or None
    except OSError:
        pass
    return None


# ---------------------------------------------------------------- input
def classify_target(raw, domain):
    """Decide which VirusTotal report fits the user's input.

    Anything with a scheme, path, query, fragment or port is a URL and is kept
    verbatim (VirusTotal canonicalises it server-side); a bare host name is a domain.
    Returns ("url", url) or ("domain", domain).
    """
    raw = (raw or "").strip()
    if re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        return "url", raw
    host_part = raw.split("@")[-1]
    if any(c in raw for c in "/?#") or ":" in host_part:
        return "url", "http://" + raw
    return "domain", domain


def url_id(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def clean(value, limit=300):
    """Make untrusted API strings safe to display: no control characters, bounded length."""
    if value is None:
        return None
    text = _CONTROL_RE.sub(" ", str(value)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _to_int(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _fmt_ts(ts):
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


# ---------------------------------------------------------------- HTTP
def _tls_context():
    return ssl.create_default_context(cafile=certifi.where() if certifi else None)


def _request(method, path, api_key, form=None, timeout=TIMEOUT):
    body = urllib.parse.urlencode(form).encode() if form else None
    headers = {"x-apikey": api_key, "accept": "application/json",
               "User-Agent": "FootprintIQ-Analyzer/2.0"}
    if body:
        headers["content-type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(API_BASE + path, data=body, method=method, headers=headers)

    def redact(text):
        return clean(str(text).replace(api_key, "[redacted]"), 200)

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_tls_context()) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as err:
        code = message = ""
        try:
            payload = json.loads(err.read() or b"{}").get("error", {})
            code, message = payload.get("code", ""), redact(payload.get("message", ""))
        except (ValueError, AttributeError, OSError):
            pass
        status = err.code
        if status == 404 or code == "NotFoundError":
            raise VirusTotalError("not_found", "No existing report") from None
        if status == 401:
            raise VirusTotalError("auth", f"VirusTotal rejected the API key ({code or 'HTTP 401'}). "
                                          f"Check the {ENV_VAR} setting.") from None
        if status == 403:
            raise VirusTotalError("forbidden", f"This API key is not allowed to perform the request "
                                               f"({code or 'HTTP 403'}).") from None
        if status == 429:
            raise VirusTotalError("rate_limit", "VirusTotal rate limit or quota exceeded "
                                                "(public API: 4 requests/minute, 500/day). "
                                                "Wait a minute and try again.") from None
        if status >= 500:
            raise VirusTotalError("server", f"VirusTotal is temporarily unavailable (HTTP {status}). "
                                            "Try again later.") from None
        raise VirusTotalError("bad_request", f"VirusTotal refused the request (HTTP {status} {code}"
                                             f"{': ' + message if message else ''}).") from None
    except (TimeoutError, socket.timeout):
        raise VirusTotalError("timeout", f"VirusTotal did not respond within {timeout} seconds.") from None
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            raise VirusTotalError("timeout", f"VirusTotal did not respond within {timeout} seconds.") from None
        raise VirusTotalError("network", f"Could not reach VirusTotal ({redact(err.reason)}). "
                                         "Check your internet connection.") from None
    except OSError as err:
        raise VirusTotalError("network", f"Network error while contacting VirusTotal ({redact(err)}).") from None

    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return data
    except ValueError:
        raise VirusTotalError("bad_response", "VirusTotal returned an unreadable response.") from None


# ---------------------------------------------------------------- verdict
def compute_verdict(stats, engines=()):
    """Malicious if any engine says malicious; Suspicious if any suspicious but none
    malicious; No detections only for a valid report where engines reported and
    none flagged it; otherwise Unknown."""
    if not isinstance(stats, dict):
        stats = {}
    malicious = max(_to_int(stats.get("malicious")), sum(e["category"] == "malicious" for e in engines))
    suspicious = max(_to_int(stats.get("suspicious")), sum(e["category"] == "suspicious" for e in engines))
    reporting = (malicious + suspicious + _to_int(stats.get("harmless")) + _to_int(stats.get("undetected")))
    reporting = max(reporting, sum(e["category"] in ("malicious", "suspicious", "harmless", "undetected")
                                   for e in engines))
    if malicious:
        verdict = VERDICT_MALICIOUS
    elif suspicious:
        verdict = VERDICT_SUSPICIOUS
    elif reporting:
        verdict = VERDICT_CLEAN
    else:
        verdict = VERDICT_UNKNOWN
    return verdict, malicious, suspicious, reporting


def _engines(results):
    order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    rows = []
    if isinstance(results, dict):
        for name, r in results.items():
            if not isinstance(r, dict):
                continue
            rows.append({
                "engine": clean(r.get("engine_name") or name, 80),
                "category": clean(r.get("category") or "unknown", 30).lower(),
                "result": clean(r.get("result"), 120) or "—",
            })
    rows.sort(key=lambda e: (order.get(e["category"], 4), e["engine"].lower()))
    return rows


def _base(kind, target):
    return {
        "lookup_type": kind,
        "report_type": "URL reputation" if kind == "url" else "Domain reputation",
        "target": clean(target, 2000),
        "status": None,
        "verdict": VERDICT_UNKNOWN,
        "malicious": None,
        "suspicious": None,
        "engines_reporting": None,
        "last_analysis": None,
        "report_link": None,
        "message": None,
        "cached": False,
        "engines": [],
        "source": "VirusTotal API v3",
        "disclaimer": DISCLAIMER,
    }


def _search_link(target):
    return f"{GUI_BASE}/search/{urllib.parse.quote(target, safe='')}"


def _fill(result, stats, results, analysed_ts, reputation=None):
    engines = _engines(results)
    verdict, mal, sus, reporting = compute_verdict(stats, engines)
    result.update({
        "status": "found",
        "verdict": verdict,
        "malicious": mal,
        "suspicious": sus,
        "engines_reporting": reporting,
        "last_analysis": _fmt_ts(analysed_ts),
        "engines": engines,
    })
    if isinstance(reputation, int) and not isinstance(reputation, bool):
        result["community_score"] = reputation
    if verdict == VERDICT_UNKNOWN:
        result["message"] = "Report exists but contains no completed engine analysis."
    return result


# ---------------------------------------------------------------- cache
def _cache_get(key):
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < CACHE_TTL:
            result = copy.deepcopy(hit[1])
            result["cached"] = True
            return result
        _cache.pop(key, None)
    return None


def _cache_put(key, result):
    # Only definitive answers are cached; errors are always retried.
    if result["status"] in ("found", "no_report"):
        with _cache_lock:
            _cache[key] = (time.monotonic(), copy.deepcopy(result))


def clear_cache():
    with _cache_lock:
        _cache.clear()


def friendly_status(data):
    """One plain-language line describing where the reputation data came from."""
    subject = "URL" if data.get("lookup_type") == "url" else "domain"
    status, kind = data.get("status"), data.get("error_kind")
    if status == "found":
        if data.get("verdict") == VERDICT_UNKNOWN:
            return "VirusTotal report has no completed analysis yet"
        return "Live result from VirusTotal" + (" (cached)" if data.get("cached") else "")
    if status == "no_report":
        return f"VirusTotal has no existing report for this {subject}"
    if status == "queued":
        return "Submitted to VirusTotal — analysis still in progress"
    if status == "not_configured":
        return "Live VirusTotal lookup is not configured for this installation"
    return {
        "auth": "VirusTotal did not accept the configured API key",
        "forbidden": "VirusTotal did not allow this request",
        "rate_limit": "VirusTotal rate limit reached — try again in a minute",
        "timeout": "VirusTotal did not respond in time",
        "network": "VirusTotal could not be reached (network unavailable)",
        "server": "VirusTotal is temporarily unavailable",
    }.get(kind, "Live VirusTotal data is unavailable right now")


# ---------------------------------------------------------------- public API
def lookup(raw, domain, api_key=None, use_cache=True):
    """Fetch the existing VirusTotal report for a URL or domain. Never submits anything."""
    kind, target = classify_target(raw, domain)
    result = _base(kind, target)
    api_key = api_key or get_api_key()
    if not api_key:
        result.update(status="not_configured",
                      message=f"VirusTotal API key not configured. Set the {ENV_VAR} environment "
                              f"variable or add it to the .env file.")
        return result

    cache_key = (kind, target)
    if use_cache:
        hit = _cache_get(cache_key)
        if hit:
            return hit

    path = f"/urls/{url_id(target)}" if kind == "url" else f"/domains/{urllib.parse.quote(target, safe='')}"
    try:
        payload = _request("GET", path, api_key)
    except VirusTotalError as err:
        if err.kind == "not_found":
            result.update(status="no_report", message="No existing report",
                          report_link=_search_link(target) if kind == "url"
                          else f"{GUI_BASE}/domain/{urllib.parse.quote(target, safe='')}")
            _cache_put(cache_key, result)
        else:
            result.update(status="error", message=str(err), error_kind=err.kind)
        return result

    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else None
    if attrs is None:
        result.update(status="error", error_kind="bad_response",
                      message="VirusTotal returned a report without analysis data.")
        return result

    if kind == "url":
        vt_id = str(data.get("id", ""))
        result["report_link"] = f"{GUI_BASE}/url/{vt_id}" if _SHA256_RE.match(vt_id) else _search_link(target)
    else:
        result["report_link"] = f"{GUI_BASE}/domain/{urllib.parse.quote(target, safe='')}"

    _fill(result, attrs.get("last_analysis_stats"), attrs.get("last_analysis_results"),
          attrs.get("last_analysis_date"), attrs.get("reputation"))
    _cache_put(cache_key, result)
    return result


def submit_url(url, api_key=None, poll_interval=20, max_polls=3, sleep=time.sleep):
    """Send a URL to VirusTotal for a fresh analysis and wait briefly for the result.

    Only called after the user explicitly confirms. Polling stays within the
    public API's 4 requests/minute (1 POST + up to 3 polls, 20s apart).
    """
    result = _base("url", url)
    api_key = api_key or get_api_key()
    if not api_key:
        result.update(status="not_configured", message=f"VirusTotal API key not configured ({ENV_VAR}).")
        return result

    try:
        payload = _request("POST", "/urls", api_key, form={"url": url})
        analysis_id = str((payload.get("data") or {}).get("id") or "")
        if not analysis_id:
            raise VirusTotalError("bad_response", "VirusTotal did not return an analysis id.")
        match = re.match(r"^u-([0-9a-f]{64})-", analysis_id)
        result["report_link"] = f"{GUI_BASE}/url/{match.group(1)}" if match else _search_link(url)

        for _ in range(max_polls):
            sleep(poll_interval)
            analysis = _request("GET", f"/analyses/{urllib.parse.quote(analysis_id, safe='')}", api_key)
            attrs = (analysis.get("data") or {}).get("attributes") or {}
            url_info = (analysis.get("meta") or {}).get("url_info") or {}
            if _SHA256_RE.match(str(url_info.get("id", ""))):
                result["report_link"] = f"{GUI_BASE}/url/{url_info['id']}"
            if attrs.get("status") == "completed":
                _fill(result, attrs.get("stats"), attrs.get("results"), attrs.get("date"))
                result["message"] = "Fresh analysis completed after submission."
                with _cache_lock:
                    _cache.pop(("url", url), None)
                _cache_put(("url", url), result)
                return result
    except VirusTotalError as err:
        result.update(status="error", message=str(err), error_kind=err.kind)
        return result

    with _cache_lock:
        _cache.pop(("url", url), None)
    result.update(status="queued",
                  message="Submitted to VirusTotal — analysis is still in progress. "
                          "Run the assessment again in a minute to fetch the report.")
    return result
