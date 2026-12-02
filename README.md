# OSINT Digital Footprint Analyzer

A desktop tool that maps an organisation's public internet footprint and turns it into a
graded security assessment with plain-language recommendations.

## Features

| Module | What it checks |
|---|---|
| **WHOIS Registration** | Registrar, creation/expiry dates, domain age, exposed contact emails, expiry alerts |
| **DNS & Email Security** | A / AAAA / MX / NS / TXT records, SPF and DMARC policies (email spoofing protection) |
| **Port Scan** | 21 common service ports scanned in parallel, with risky exposures flagged (RDP, SMB, databases…) |
| **SSL/TLS Certificate** | Certificate validity, issuer, expiry countdown, negotiated TLS version |
| **Web Security Headers** | HSTS, CSP, X-Frame-Options and others; HTTP→HTTPS redirect; server version disclosure |
| **Subdomain Discovery** | Resolves common subdomains (admin, dev, vpn…) with wildcard-DNS filtering |
| **URL Reputation (VirusTotal)** | Existing VirusTotal report for the exact URL (path and query kept) or for the domain: verdict, vendor detection counts, per-engine results. Reported separately and **not** part of the security grade |

- **Security score (0–100) and letter grade (A–F)**, calculated from the severity of the findings
- **Findings & Recommendations** view, sorted from high to low severity
- **Technical Details** view that fills in live as each module finishes
- **Export** a polished HTML report (print to PDF from the browser) or raw JSON
- **Recent scans** history, a **Stop** button, and **Light/Dark** themes
- Scans run in the background, so the window never freezes

## Setup

```bash
pip install -r requirements.txt
python mainpro.py
```

On Windows, use `py` if `python` is not on your PATH.

## VirusTotal URL Reputation

1. Get a free API key at <https://www.virustotal.com/gui/my-apikey>.
2. Provide it in **one** of these ways (the environment variable wins if both are set):
   - Environment variable (PowerShell, persists for new terminals):
     `setx VIRUSTOTAL_API_KEY "your-key"`
   - Or copy `.env.example` to `.env` and fill in `VIRUSTOTAL_API_KEY=your-key`
     (`.env` is git-ignored, so never commit it).
3. Restart the app. The **URL Reputation (VirusTotal)** checkbox is on by default only when a key is found.

How it behaves:
- **A bare domain** such as `example.com` uses the VirusTotal **domain** report. **A full URL**, meaning anything with a scheme,
  path, query or port such as `https://example.com/login?next=/`, uses the **URL** report for that exact URL.
- The module only **reads existing reports**. If none exists, it shows "No existing report".
  It never visits the target and never submits anything on its own.
- **Submit URL to VirusTotal…** (on the reputation card) asks for confirmation and then sends the URL for a
  fresh scan. Only do this for URLs that don't contain tokens or personal data, because submissions are shared with
  VirusTotal's community.
- The verdict is **Malicious** if any engine says malicious, **Suspicious** if any say suspicious but none say malicious,
  **No detections** only for a valid report where no engine flagged it, and **Unknown** otherwise, including all errors.
  These are vendor detections, so "No detections" does not guarantee safety.
- Lookups are cached for 15 minutes. The public API allows 4 requests/minute and 500/day.

## Project layout

```
mainpro.py       GUI (CustomTkinter)
scanner.py       Scan engine: every check returns structured data + findings
virustotal.py    VirusTotal API v3 client (lookup, verdict, cache, opt-in submission)
report.py        HTML / JSON report export
test_*.py        Offline unit tests  ->  python -m unittest test_scanner test_virustotal
```

## Scoring

Each finding deducts points from 100: **High −15, Medium −8, Low −3, Info 0**.
Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, otherwise F.

## Legal notice

Port scanning and active probing may be restricted by law or by terms of service.
Only assess domains you own or have explicit written permission to test.
