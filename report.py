"""Export a ScanReport as a standalone HTML page or JSON file."""

import json
from html import escape

import virustotal
from scanner import MODULES, needs_estimate

SEV_COLORS = {"high": "#DC2626", "medium": "#D97706", "low": "#2563EB", "info": "#64748B"}
GRADE_COLORS = {"A": "#16A34A", "B": "#65A30D", "C": "#D97706", "D": "#EA580C", "F": "#DC2626"}


def save_json(report, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report.to_dict(), fh, indent=2, default=str)


def _value_html(value):
    if isinstance(value, list):
        if not value:
            return '<span class="muted">None</span>'
        if isinstance(value[0], dict):
            return "<br>".join(escape(" — ".join(str(v) for v in item.values())) for item in value)
        return "<br>".join(escape(str(v)) for v in value)
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if value is None:
        return '<span class="muted">Unknown</span>'
    return escape(str(value))


def _label(key):
    return key.replace("_", " ").title() if not key.isupper() else key


VERDICT_COLORS = {"Malicious": "#DC2626", "Suspicious": "#D97706", "No detections": "#16A34A"}
ENGINE_COLORS = {"malicious": "#DC2626", "suspicious": "#D97706"}


def _reputation_html(name, data):
    """VirusTotal section. Every API-sourced value is escaped; the link is only
    rendered if it points at virustotal.com."""
    verdict = data.get("verdict") or "Unknown"
    status = data.get("status")
    link = data.get("report_link") or ""
    link_html = (f'<a href="{escape(link, quote=True)}" target="_blank" rel="noopener noreferrer">'
                 f'Open VirusTotal report</a>' if link.startswith("https://www.virustotal.com/") else "—")
    if status == "found" and verdict != "Unknown":
        summary = (f"{data['malicious']} malicious · {data['suspicious']} suspicious · "
                   f"{data['engines_reporting']} engines reporting")
    elif status == "no_report":
        summary = "No existing report"
    else:
        summary = virustotal.friendly_status(data)

    rows = "".join(
        f"<tr><th>{escape(label)}</th><td>{value}</td></tr>" for label, value in (
            ("Report type", escape(data.get("report_type") or "")),
            ("Target", escape(data.get("target") or "")),
            ("VirusTotal verdict",
             f'<strong style="color:{VERDICT_COLORS.get(verdict, "#64748B")}">{escape(verdict)}</strong>'),
            ("VirusTotal status", escape(summary)),
            ("Last analysis", escape(data.get("last_analysis") or "—")),
            ("VirusTotal report", link_html),
        ))
    estimate = data.get("estimate")
    if estimate and needs_estimate(data):
        rows += (
            f"<tr><th>Estimated reputation<br><span class='pill' style='background:#64748B'>DEMO</span></th>"
            f"<td><strong>{escape(estimate['risk_level'])}</strong> — estimated score "
            f"{escape(str(estimate['score']))}/100 <span class='muted'>(simulated, not VirusTotal data)</span>"
            f"<div class='muted'>{'<br>'.join(escape(s) for s in estimate['signals'])}</div>"
            f"<div class='muted'><em>{escape(estimate['note'])}</em></div></td></tr>")
    engines = data.get("engines") or []
    engine_rows = "".join(
        f"<tr><td>{escape(e['engine'])}</td>"
        f"<td style=\"color:{ENGINE_COLORS.get(e['category'], 'inherit')}\">"
        f"{escape(e['category'])}</td><td>{escape(e['result'])}</td></tr>"
        for e in engines)
    engine_table = (f"<h3 style='margin-top:18px'>Per-engine results ({len(engines)})</h3>"
                    f"<table><tr><th>Engine</th><th>Category</th><th>Result</th></tr>{engine_rows}</table>"
                    if engines else "")
    return (f"<section><h3>{escape(name)}</h3><table class='kv'>{rows}</table>"
            f"<p class='muted'>{escape(data.get('disclaimer') or '')} Reputation results are not included "
            f"in the security grade.</p>{engine_table}</section>")


def save_html(report, path):
    counts = report.counts()
    grade_color = GRADE_COLORS[report.grade]

    findings_rows = "".join(
        f"""<tr>
          <td><span class="pill" style="background:{SEV_COLORS[f.severity]}">{f.severity.upper()}</span></td>
          <td>{escape(f.category)}{'' if f.scored else '<div class="muted">Not in grade</div>'}</td>
          <td><strong>{escape(f.title)}</strong><div class="muted">{escape(f.detail)}</div></td>
          <td>{escape(f.recommendation)}</td>
        </tr>"""
        for f in report.findings
    ) or '<tr><td colspan="4" class="muted">No issues detected.</td></tr>'

    sections = []
    for key, name, _, _ in MODULES:
        data = report.modules.get(key)
        if data is None:
            continue
        if key == "reputation":
            sections.append(_reputation_html(name, data))
            continue
        rows = "".join(
            f"<tr><th>{escape(_label(k))}</th><td>{_value_html(v)}</td></tr>" for k, v in data.items()
        )
        sections.append(f"<section><h3>{escape(name)}</h3><table class='kv'>{rows}</table></section>")

    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Footprint Report — {escape(report.target)}</title>
<style>
  body {{ font-family: "Segoe UI", system-ui, sans-serif; background:#F1F5F9; color:#0F172A; margin:0; }}
  .wrap {{ max-width: 1000px; margin: 0 auto; padding: 32px 20px; }}
  header {{ background:#0F172A; color:#fff; border-radius:14px; padding:28px; display:flex; justify-content:space-between; align-items:center; gap:20px; flex-wrap:wrap; }}
  header h1 {{ margin:0 0 6px; font-size:24px; }}
  header p {{ margin:0; color:#94A3B8; }}
  .grade {{ width:96px; height:96px; border-radius:50%; background:{grade_color}; display:flex; flex-direction:column; align-items:center; justify-content:center; font-weight:700; }}
  .grade span:first-child {{ font-size:38px; line-height:1; }}
  .grade span:last-child {{ font-size:12px; opacity:.9; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:18px 0; }}
  .card {{ background:#fff; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px; }}
  .card b {{ display:block; font-size:22px; }}
  .card small {{ color:#64748B; text-transform:uppercase; font-size:11px; letter-spacing:.05em; }}
  section {{ background:#fff; border:1px solid #E2E8F0; border-radius:12px; padding:18px 20px; margin-bottom:16px; }}
  h2, h3 {{ margin:0 0 12px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  td, th {{ text-align:left; padding:9px 8px; border-top:1px solid #F1F5F9; vertical-align:top; }}
  .kv th {{ width:200px; color:#475569; font-weight:600; }}
  .pill {{ color:#fff; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; }}
  .muted {{ color:#64748B; font-size:13px; }}
  footer {{ text-align:center; color:#94A3B8; font-size:12px; margin-top:24px; }}
  @media print {{ body {{ background:#fff; }} section, .card {{ break-inside: avoid; }} }}
</style></head><body><div class="wrap">
<header>
  <div><h1>Digital Footprint Assessment</h1>
  <p>Target: <strong style="color:#fff">{escape(report.input or report.target)}</strong> &nbsp;·&nbsp; {escape(report.started)} &nbsp;·&nbsp; {report.duration:.1f}s</p></div>
  <div class="grade"><span>{report.grade}</span><span>{report.score}/100</span></div>
</header>
<div class="cards">
  <div class="card"><small>IP Address</small><b>{escape(str(report.modules.get('target', {}).get('ip', '—')))}</b></div>
  <div class="card"><small>High</small><b style="color:{SEV_COLORS['high']}">{counts['high']}</b></div>
  <div class="card"><small>Medium</small><b style="color:{SEV_COLORS['medium']}">{counts['medium']}</b></div>
  <div class="card"><small>Low</small><b style="color:{SEV_COLORS['low']}">{counts['low']}</b></div>
</div>
<section><h2>Findings &amp; Recommendations</h2>
<table><tr><th>Severity</th><th>Category</th><th>Issue</th><th>Recommendation</th></tr>{findings_rows}</table></section>
{''.join(sections)}
<footer>Generated by OSINT Digital Footprint Analyzer · Passive reconnaissance for authorised assessment only</footer>
</div></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
