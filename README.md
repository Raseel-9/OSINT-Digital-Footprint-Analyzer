# OSINT-Digital-Footprint-Analyzer
A clean, light-themed open-source asset mapping and passive reconnaissance tool built with Python and `customtkinter`. It helps security analysts collect domain registration details, check exposed organizational emails, and scan common network ports from a single dashboard

## Key Capabilities
- **Domain Registration Metrics:** Extracts registrar details, creation dates, and expiration timelines
- **Exposure & Risk Insights:** Highlights publicly exposed organizational emails relevant to phishing risk assessment
- **Network Port Audit:** Checks active perimeter services such as HTTP (Port 80) and HTTPS (Port 443) on target hosts

## User Interface
- **Light-Mode Dashboard:** Designed for clarity and quick scanning
- **Live Status Bar:** Tracks workflow states (`SYSTEM READY`, `RUNNING ACTIVE RECONNAISSANCE`, `ASSESSMENT COMPLETE`)
- **Safe Error Handling:** Handles empty inputs and missing domain signatures cleanly
## Setup & Usage
1. Clone the repository and install dependencies:
'''bash
pip install -r requirements.txt
2. Copy `.env.example` to `.env` and add your `VIRUSTOTAL_API_KEY`
3. Run the application:
python mainpro.py
## Disclaimer
Use this tool only on authorized targets and in compliance with applicable laws and policies
