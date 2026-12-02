# OSINT-Digital-Footprint-Analyzer
An open-source asset mapping and passive reconnaissance tool built with Python (`customtkinter`) to map public assets, analyze exposed attack vectors, and generate actionable security recommendations

## Scan Modules
- **WHOIS Registration:** Retrieves domain registration and lifecycle details
- **DNS & Email Security:** Inspects DNS and email security posture
- **Port Scan:** Detects open ports and exposed services on target hosts
- **SSL/TLS Certificate:** Checks certificate validity and expiration timelines
- **Web Security Headers:**  Audits HTTP security headers and transport protection
- **Subdomain Discovery:** Discovers related subdomains for broader asset visibility
- **URL Reputation (VirusTotal):** Optional reputation lookup integrated with VirusTotal

## Interface & Reporting
- **Theme Switcher:** Supports both `Dark` and `Light` modes
- **Assessment Overview:** Displays security grade/score, IP address, open ports, issue counts, and SSL expiration status
- **Findings & Technical Details:** Highlights severity-tagged findings with remediation recommendations and technical details
- **Export & History:** Exports reports in `HTML` or `JSON` formats and tracks recent scans

## Setup & Usage
1. Clone the repository and install dependencies:
`pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and add your `VIRUSTOTAL_API_KEY`
3. Run the application:
`python mainpro.py`
## Disclaimer
Use this tool only on authorized targets and in compliance with applicable laws and policies
