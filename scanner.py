"""Scan engine for the OSINT Digital Footprint Analyzer.

Every check returns a plain dict of collected data plus a list of Finding
objects, so the GUI, the report exporters and tests can all consume the
same structured results.
"""

import re
import socket
import ssl
import http.client
import ipaddress
import secrets
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

import whois

import virustotal

try:
    import certifi
except ImportError:
    certifi = None

try:
    import dns.resolver
    HAS_DNS = True
except ImportError:
    HAS_DNS = False


def _tls_context():
    # The Windows certificate store is often missing intermediate CAs, which makes
    # valid sites look broken; certifi's Mozilla bundle matches browser behaviour.
    return ssl.create_default_context(cafile=certifi.where() if certifi else None)


USER_AGENT = "Mozilla/5.0 (OSINT-Footprint-Analyzer/2.0)"

SEVERITY_WEIGHT = {"high": 15, "medium": 8, "low": 3, "info": 0}

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP Submission",
    993: "IMAPS",
    1433: "MS SQL Server",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
    27017: "MongoDB",
}

# Ports whose public exposure is a meaningful risk on its own.
RISKY_PORTS = {
    21: ("medium", "FTP transmits credentials in cleartext.", "Replace FTP with SFTP/FTPS or restrict it to a VPN."),
    23: ("high", "Telnet is unencrypted and widely brute-forced.", "Disable Telnet and use SSH instead."),
    445: ("high", "SMB exposed to the internet is a common ransomware entry point.", "Block port 445 at the perimeter firewall."),
    1433: ("high", "Database server is reachable from the internet.", "Restrict database access to internal networks only."),
    3306: ("high", "Database server is reachable from the internet.", "Restrict database access to internal networks only."),
    3389: ("high", "Remote Desktop is a top target for brute-force attacks.", "Put RDP behind a VPN or gateway with MFA."),
    5432: ("high", "Database server is reachable from the internet.", "Restrict database access to internal networks only."),
    5900: ("high", "VNC is often weakly authenticated.", "Disable public VNC access or tunnel it through a VPN."),
    6379: ("high", "Redis often runs without authentication.", "Bind Redis to localhost and enable authentication."),
    27017: ("high", "MongoDB exposure has led to many public data leaks.", "Restrict MongoDB to internal networks and enable auth."),
}

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "Enforces HTTPS and prevents protocol downgrade attacks."),
    "content-security-policy": ("medium", "Mitigates cross-site scripting (XSS) and injection attacks."),
    "x-frame-options": ("low", "Prevents clickjacking via iframes."),
    "x-content-type-options": ("low", "Stops browsers from MIME-sniffing responses."),
    "referrer-policy": ("low", "Limits URL data leaked to third-party sites."),
    "permissions-policy": ("info", "Restricts access to browser features like camera and location."),
}

SUBDOMAIN_WORDLIST = [
    "www", "mail", "webmail", "smtp", "ftp", "vpn", "remote", "portal", "admin",
    "api", "dev", "test", "staging", "beta", "blog", "shop", "m", "app", "cdn",
    "ns1", "ns2", "intranet", "git", "jira", "docs", "support", "login", "sso",
]

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")


@dataclass
class Finding:
    severity: str          # high | medium | low | info
    category: str
    title: str
    detail: str = ""
    recommendation: str = ""
    scored: bool = True    # False = shown to the user but excluded from the security grade


@dataclass
class ScanReport:
    target: str
    started: str
    modules: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    duration: float = 0.0
    input: str = ""        # what the user typed, kept verbatim (URL path/query preserved)

    @property
    def score(self):
        penalty = sum(SEVERITY_WEIGHT[f.severity] for f in self.findings if f.scored)
        return max(0, 100 - penalty)

    @property
    def grade(self):
        s = self.score
        for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
            if s >= limit:
                return letter
        return "F"

    def counts(self):
        c = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            if f.scored:
                c[f.severity] += 1
        return c

    def to_dict(self):
        return {
            "target": self.target,
            "input": self.input or self.target,
            "started": self.started,
            "duration_seconds": round(self.duration, 2),
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.counts(),
            "modules": self.modules,
            "findings": [asdict(f) for f in self.findings],
        }


def normalize_target(raw):
    """Turn user input such as 'https://www.Example.com:8080/path' into 'example.com'.

    Returns None if the result is not a valid domain name.
    """
    t = raw.strip().lower()
    t = re.sub(r"^[a-z]+://", "", t)          # scheme
    t = t.split("/")[0].split("?")[0].split("#")[0]
    t = t.split("@")[-1]                       # user:pass@
    t = t.split(":")[0]                        # port
    t = t.rstrip(".")
    if t.startswith("www."):
        t = t[4:]
    return t if DOMAIN_RE.match(t) else None


def _first(value):
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _as_utc(value):
    """WHOIS dates come back naive, tz-aware, or as strings; normalise to aware UTC."""
    value = _first(value)
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _fmt_date(dt):
    return dt.strftime("%Y-%m-%d") if dt else "Unknown"


def check_whois(domain):
    data, findings = {}, []
    try:
        w = whois.whois(domain)
    except Exception as exc:
        data["error"] = f"WHOIS lookup failed: {exc.__class__.__name__}"
        findings.append(Finding("info", "Registration", "WHOIS data unavailable",
                                "The registry did not return data, or the TLD does not support WHOIS."))
        return data, findings

    if not w or not (w.get("domain_name") or w.get("registrar")):
        data["error"] = "No WHOIS record returned"
        return data, findings

    now = datetime.now(timezone.utc)
    created = _as_utc(w.get("creation_date"))
    expires = _as_utc(w.get("expiration_date"))
    emails = w.get("emails") or []
    if isinstance(emails, str):
        emails = [emails]
    emails = sorted({e.lower() for e in emails})
    name_servers = w.get("name_servers") or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]

    data.update({
        "registrar": w.get("registrar") or "Unknown",
        "organization": _first(w.get("org")) or "Redacted / Not listed",
        "country": _first(w.get("country")) or "Unknown",
        "created": _fmt_date(created),
        "expires": _fmt_date(expires),
        "domain_age_years": round((now - created).days / 365.25, 1) if created else None,
        "days_until_expiry": (expires - now).days if expires else None,
        "name_servers": sorted({ns.lower() for ns in name_servers}),
        "emails": emails,
    })

    days_left = data["days_until_expiry"]
    if days_left is not None:
        if days_left < 0:
            findings.append(Finding("high", "Registration", "Domain registration has expired",
                                    f"Expired {abs(days_left)} days ago.",
                                    "Renew the domain immediately to prevent hijacking."))
        elif days_left < 60:
            findings.append(Finding("medium", "Registration", f"Domain expires in {days_left} days",
                                    "An expired domain can be registered by an attacker.",
                                    "Renew the domain and enable auto-renewal."))

    if data["domain_age_years"] is not None and data["domain_age_years"] < 0.5:
        findings.append(Finding("low", "Registration", "Recently registered domain",
                                f"Registered on {data['created']}. New domains are often flagged by spam filters.",
                                "Verify ownership; new look-alike domains are often used for phishing."))

    # Abuse contacts published by registrars are expected; only flag others.
    exposed = [e for e in emails if not re.search(r"abuse|whoisrequest|privacy|proxy|redacted", e)]
    if exposed:
        findings.append(Finding("low", "Registration", "Contact emails exposed in WHOIS",
                                ", ".join(exposed),
                                "Enable WHOIS privacy protection to reduce phishing exposure."))
    return data, findings


def check_dns(domain):
    data, findings = {}, []
    if not HAS_DNS:
        data["error"] = "dnspython is not installed (pip install dnspython)"
        return data, findings

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0

    def query(rtype):
        try:
            return [r.to_text().strip('"') for r in resolver.resolve(domain, rtype)]
        except Exception:
            return []

    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        data[rtype] = query(rtype)

    txt = [t.replace('" "', "") for t in data["TXT"]]
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    try:
        dmarc_records = [r.to_text().strip('"').replace('" "', "")
                         for r in resolver.resolve(f"_dmarc.{domain}", "TXT")]
    except Exception:
        dmarc_records = []
    dmarc = next((r for r in dmarc_records if r.lower().startswith("v=dmarc1")), None)

    data["SPF"] = spf or "Not configured"
    data["DMARC"] = dmarc or "Not configured"

    if not spf:
        findings.append(Finding("medium", "Email Security", "No SPF record",
                                "Anyone can send email that appears to come from this domain.",
                                "Publish an SPF TXT record listing your authorised mail servers."))
    elif spf.rstrip().endswith("+all"):
        findings.append(Finding("high", "Email Security", "SPF record allows any sender (+all)",
                                spf, "Change '+all' to '-all' or '~all'."))

    if not dmarc:
        findings.append(Finding("medium", "Email Security", "No DMARC policy",
                                "Spoofed emails will not be rejected by receiving servers.",
                                "Publish a DMARC record, starting with p=none and moving to p=reject."))
    elif re.search(r"p\s*=\s*none", dmarc, re.I):
        findings.append(Finding("low", "Email Security", "DMARC policy is monitor-only (p=none)",
                                dmarc, "Move to p=quarantine or p=reject once reports look clean."))

    if not data["MX"]:
        findings.append(Finding("info", "DNS", "No MX records",
                                "The domain does not appear to receive email."))
    return data, findings


def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except OSError:
        return None


def _probe(ip, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return port, s.connect_ex((ip, port)) == 0


def check_ports(ip, ports=None, timeout=1.0):
    ports = ports or COMMON_PORTS
    data, findings = {"ip": ip, "scanned": len(ports), "open": []}, []
    if not ip:
        data["error"] = "Could not resolve the domain to an IP address"
        return data, findings

    with ThreadPoolExecutor(max_workers=32) as pool:
        results = pool.map(lambda p: _probe(ip, p, timeout), ports)
    for port, is_open in sorted(results):
        if is_open:
            data["open"].append({"port": port, "service": COMMON_PORTS.get(port, "Unknown")})
            if port in RISKY_PORTS:
                sev, why, fix = RISKY_PORTS[port]
                findings.append(Finding(sev, "Network", f"Port {port} ({COMMON_PORTS[port]}) is publicly exposed",
                                        why, fix))
    return data, findings


def check_ssl(domain, timeout=5.0):
    data, findings = {}, []
    ctx = _tls_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                data["protocol"] = tls.version()
                data["cipher"] = tls.cipher()[0]
    except ssl.SSLCertVerificationError as exc:
        data["error"] = f"Certificate verification failed: {exc.verify_message}"
        findings.append(Finding("high", "TLS/SSL", "Invalid SSL certificate",
                                exc.verify_message or str(exc),
                                "Install a valid certificate from a trusted CA (e.g. Let's Encrypt)."))
        return data, findings
    except (OSError, ssl.SSLError) as exc:
        data["error"] = f"No HTTPS service reachable ({exc.__class__.__name__})"
        findings.append(Finding("medium", "TLS/SSL", "HTTPS is not available",
                                "Port 443 did not complete a TLS handshake.",
                                "Serve the site over HTTPS with a valid certificate."))
        return data, findings

    def name_field(rdns, key):
        for rdn in rdns:
            for k, v in rdn:
                if k == key:
                    return v
        return "Unknown"

    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (expires - datetime.now(timezone.utc)).days
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    data.update({
        "subject": name_field(cert.get("subject", ()), "commonName"),
        "issuer": name_field(cert.get("issuer", ()), "organizationName"),
        "valid_until": expires.strftime("%Y-%m-%d"),
        "days_until_expiry": days_left,
        "alt_names": len(sans),
    })

    if days_left < 0:
        findings.append(Finding("high", "TLS/SSL", "SSL certificate has expired",
                                f"Expired on {data['valid_until']}.", "Renew the certificate immediately."))
    elif days_left < 21:
        findings.append(Finding("medium", "TLS/SSL", f"SSL certificate expires in {days_left} days",
                                "", "Renew soon and automate renewal."))
    if data["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding("high", "TLS/SSL", f"Outdated protocol negotiated ({data['protocol']})",
                                "", "Disable TLS 1.0/1.1 and require TLS 1.2+."))
    return data, findings


def _open(url, timeout):
    """GET a URL following redirects; returns (final_url, status, headers) even for 4xx/5xx."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_tls_context()) as resp:
            return resp.geturl(), resp.status, {k.lower(): v for k, v in resp.getheaders()}
    except urllib.error.HTTPError as err:
        return err.geturl(), err.code, {k.lower(): v for k, v in err.headers.items()}


def check_http(domain, timeout=6.0):
    data, findings = {}, []

    # Does a visitor typing the plain http:// address end up on HTTPS?
    try:
        final_url, _, _ = _open(f"http://{domain}/", timeout)
        data["http_redirects_to_https"] = final_url.startswith("https://")
    except (OSError, ValueError, http.client.HTTPException):
        data["http_redirects_to_https"] = None

    headers = None
    for host in (domain, f"www.{domain}"):
        try:
            data["final_url"], data["status"], headers = _open(f"https://{host}/", timeout)
            break
        except (OSError, ValueError, http.client.HTTPException):
            continue

    if headers is None:
        data["error"] = "Could not fetch the website over HTTPS"
        return data, findings

    data["server"] = headers.get("server", "Not disclosed")
    data["powered_by"] = headers.get("x-powered-by", "Not disclosed")
    present, missing = [], []
    for name, (sev, why) in SECURITY_HEADERS.items():
        (present if name in headers else missing).append(name)
        if name not in headers and sev != "info":
            findings.append(Finding(sev, "Web Security", f"Missing header: {name}", why,
                                    f"Configure the web server to send '{name}'."))
    data["headers_present"] = present
    data["headers_missing"] = missing

    if data["http_redirects_to_https"] is False:
        findings.append(Finding("medium", "Web Security", "HTTP does not redirect to HTTPS",
                                "Visitors on plain HTTP are not upgraded to an encrypted connection.",
                                "Add a permanent (301) redirect from HTTP to HTTPS."))
    if re.search(r"\d", data["server"]) or data["powered_by"] != "Not disclosed":
        findings.append(Finding("low", "Web Security", "Server software version disclosed",
                                f"Server: {data['server']} | X-Powered-By: {data['powered_by']}",
                                "Hide version banners to slow down targeted exploitation."))
    return data, findings


def check_subdomains(domain, wordlist=None):
    wordlist = wordlist or SUBDOMAIN_WORDLIST
    data, findings = {"tested": len(wordlist), "found": []}, []

    def probe(sub):
        host = f"{sub}.{domain}"
        try:
            return host, socket.gethostbyname(host)
        except OSError:
            return host, None

    # A wildcard record makes every name resolve; ignore hits pointing at the wildcard IP.
    _, wildcard_ip = probe(f"nx-{secrets.token_hex(6)}")
    data["wildcard_dns"] = bool(wildcard_ip)

    with ThreadPoolExecutor(max_workers=16) as pool:
        for host, ip in pool.map(probe, wordlist):
            if ip and ip != wildcard_ip:
                routable = ipaddress.ip_address(ip).is_global
                data["found"].append({"host": host, "ip": ip if routable else f"{ip} (non-routable)"})

    sensitive = [s["host"] for s in data["found"]
                 if "non-routable" not in s["ip"] and s["host"].split(".")[0] in ("admin", "dev", "test", "staging", "git", "jira", "intranet", "remote", "vpn")]
    if sensitive:
        findings.append(Finding("low", "Attack Surface", "Sensitive-looking subdomains are publicly resolvable",
                                ", ".join(sensitive),
                                "Confirm these services are intended to be public and are protected by authentication."))
    return data, findings


ESTIMATE_LABEL = "Estimated (Demo)"
ESTIMATE_NOTE = ("Simulated demo estimate calculated from this scan's own signals. "
                 "It is not a VirusTotal result and is not included in the security grade.")
ABUSED_TLDS = {"xyz", "top", "click", "zip", "mov", "tk", "ml", "ga", "cf", "gq", "work", "rest",
               "cam", "icu", "buzz", "lol", "monster", "quest", "cyou", "sbs", "cfd"}
PHISHING_WORDS = ("login", "signin", "verify", "account", "secure", "update", "wallet", "bank", "password")


def needs_estimate(data):
    """True when VirusTotal produced no real verdict (no key, error, no report, pending)."""
    return data.get("verdict") not in (virustotal.VERDICT_MALICIOUS, virustotal.VERDICT_SUSPICIOUS,
                                       virustotal.VERDICT_CLEAN)


def estimate_reputation(modules, raw_input, domain):
    """Deterministic heuristic risk estimate for demos when live VirusTotal data is unavailable.

    Uses only data this scan already collected plus the shape of the input; it never
    contacts any service. Returns score (0-100, higher = better reputation), a risk level
    and the signals that contributed, so the estimate is explainable.
    """
    signals = []      # (points, description); positive = more risk

    whois_data = modules.get("whois") or {}
    age = whois_data.get("domain_age_years")
    if isinstance(age, (int, float)):
        if age < 0.25:
            signals.append((30, f"Domain registered very recently ({whois_data.get('created')})"))
        elif age < 1:
            signals.append((15, f"Domain is less than a year old ({age} years)"))
        elif age >= 5:
            signals.append((-10, f"Long-established domain ({age} years old)"))

    if (modules.get("target") or {}).get("ip") in (None, "Unresolved"):
        signals.append((15, "Domain does not resolve to an IP address"))

    ssl_data = modules.get("ssl")
    if ssl_data is not None:
        if "error" in ssl_data:
            signals.append((15, "No valid HTTPS certificate"))
        else:
            signals.append((-5, "Valid HTTPS certificate"))

    tld = domain.rsplit(".", 1)[-1]
    if tld in ABUSED_TLDS:
        signals.append((15, f"Top-level domain '.{tld}' is frequently abused"))
    label = domain.split(".")[0]
    if len(label) > 25:
        signals.append((5, "Unusually long domain name"))
    if label.count("-") >= 3:
        signals.append((10, "Many hyphens in domain name"))
    if "xn--" in domain:
        signals.append((15, "Internationalised (punycode) domain — possible look-alike"))

    kind, target = virustotal.classify_target(raw_input, domain)
    if kind == "url":
        lowered = target.lower()
        rest = lowered.split("://", 1)[-1]
        host = rest.split("/")[0].split("?")[0].split("@")[-1].split(":")[0]
        if "@" in rest.split("/")[0]:
            signals.append((20, "URL hides its real host behind an '@'"))
        if re.fullmatch(r"[\d.]+", host):
            signals.append((20, "URL uses a raw IP address instead of a name"))
        if len(target) > 100:
            signals.append((10, "Very long URL"))
        if any(w in rest for w in PHISHING_WORDS):
            signals.append((10, "URL contains credential-related keywords"))
        if lowered.startswith("http://"):
            signals.append((5, "URL uses unencrypted HTTP"))

    risk = max(0, min(100, sum(p for p, _ in signals)))
    level = "High risk" if risk >= 60 else "Elevated risk" if risk >= 30 else "Low risk"
    return {
        "label": ESTIMATE_LABEL,
        "source": "Heuristic simulation (demo) — not VirusTotal data",
        "score": 100 - risk,
        "risk_level": level,
        "signals": [f"{'+' if p > 0 else ''}{p}  {text}" for p, text in signals] or ["No risk signals found"],
        "note": ESTIMATE_NOTE,
    }


def reputation_findings(data):
    """Findings for a VirusTotal result. They are reported but never affect the grade."""
    category = "Reputation (VirusTotal)"
    subject = "URL" if data.get("lookup_type") == "url" else "domain"
    verdict, status = data.get("verdict"), data.get("status")
    estimate = data.get("estimate")
    if estimate and needs_estimate(data):
        severity = {"High risk": "medium", "Elevated risk": "low"}.get(estimate["risk_level"], "info")
        return [Finding(severity, "Reputation (Estimated · Demo)",
                        f"{ESTIMATE_LABEL}: {estimate['risk_level']} — score {estimate['score']}/100",
                        f"{virustotal.friendly_status(data)}. Signals: "
                        f"{'; '.join(s.split('  ', 1)[-1] for s in estimate['signals'])}. {ESTIMATE_NOTE}",
                        "Configure a VirusTotal API key to replace this estimate with real vendor detections."
                        if status == "not_configured" else
                        "Re-run the assessment later to fetch live VirusTotal data.", scored=False)]
    flagged = [e["engine"] for e in data.get("engines", []) if e["category"] in ("malicious", "suspicious")]
    names = ", ".join(flagged[:6]) + (f" and {len(flagged) - 6} more" if len(flagged) > 6 else "")

    if verdict == virustotal.VERDICT_MALICIOUS:
        f = Finding("high", category,
                    f"{data['malicious']} security vendor(s) flag this {subject} as malicious",
                    f"Flagged by: {names}. {virustotal.DISCLAIMER}",
                    "Investigate for compromise, phishing or malware hosting; once resolved, request "
                    "re-analysis and delisting from the flagging vendors.", scored=False)
    elif verdict == virustotal.VERDICT_SUSPICIOUS:
        f = Finding("medium", category,
                    f"{data['suspicious']} security vendor(s) flag this {subject} as suspicious",
                    f"Flagged by: {names}. {virustotal.DISCLAIMER}",
                    "Review the flagged content and vendor reasoning; request re-analysis if it is a false positive.",
                    scored=False)
    elif verdict == virustotal.VERDICT_CLEAN:
        f = Finding("info", category, f"No vendor detections for this {subject}",
                    f"{data['engines_reporting']} engines reported no malicious or suspicious detections "
                    f"(last analysed {data['last_analysis'] or 'at an unknown time'}). "
                    "This is not a guarantee of safety.", scored=False)
    elif status == "no_report":
        f = Finding("info", category, f"No existing VirusTotal report for this {subject}",
                    "Reputation is unknown — the absence of a report is not a clean result.",
                    "Use 'Submit URL to VirusTotal' to request an analysis (URL inputs only)."
                    if subject == "URL" else "", scored=False)
    else:
        f = Finding("info", category, "Reputation lookup did not complete — result unknown",
                    data.get("message") or "", "This is not a clean result. Fix the issue above and re-run.",
                    scored=False)
    return [f]


def check_reputation(raw_input, domain):
    data = virustotal.lookup(raw_input, domain)
    return data, reputation_findings(data)


# Ordered list of (key, display name, argument the function needs, function).
# "input" modules receive the user's raw input plus the normalised domain.
MODULES = [
    ("whois", "WHOIS Registration", "domain", check_whois),
    ("dns", "DNS & Email Security", "domain", check_dns),
    ("ports", "Port Scan", "ip", check_ports),
    ("ssl", "SSL/TLS Certificate", "domain", check_ssl),
    ("http", "Web Security Headers", "domain", check_http),
    ("subdomains", "Subdomain Discovery", "domain", check_subdomains),
    ("reputation", "URL Reputation (VirusTotal)", "input", check_reputation),
]


def run_scan(domain, enabled, progress=None, should_stop=lambda: False, raw_input=None):
    """Run the enabled modules in order.

    progress(key, name, step, total, data, findings) is called before
    (data is None) and after each module completes.
    """
    start = datetime.now()
    report = ScanReport(target=domain, started=start.strftime("%Y-%m-%d %H:%M:%S"),
                        input=(raw_input or domain).strip())
    ip = resolve_ip(domain)
    report.modules["target"] = {"domain": domain, "ip": ip or "Unresolved"}

    selected = [m for m in MODULES if m[0] in enabled]
    for step, (key, name, arg, func) in enumerate(selected):
        if should_stop():
            break
        if progress:
            progress(key, name, step, len(selected), None, None)
        try:
            if arg == "input":
                data, findings = func(report.input, domain)
            else:
                data, findings = func(ip if arg == "ip" else domain)
        except Exception as exc:  # a broken module must never kill the whole scan
            data, findings = {"error": f"{exc.__class__.__name__}: {exc}"}, []
            if key == "reputation":
                kind, target = virustotal.classify_target(report.input, domain)
                data = virustotal._base(kind, target)
                data.update(status="error", message=f"Unexpected error ({exc.__class__.__name__})")
        if key == "reputation" and needs_estimate(data):
            # No live verdict: attach a clearly labelled demo estimate instead of a bare error.
            data["estimate"] = estimate_reputation(report.modules, report.input, domain)
            findings = reputation_findings(data)
        report.modules[key] = data
        report.findings.extend(findings)
        if progress:
            progress(key, name, step + 1, len(selected), data, findings)

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    report.findings.sort(key=lambda f: order[f.severity])
    report.duration = (datetime.now() - start).total_seconds()
    return report
