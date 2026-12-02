import queue
import threading
import webbrowser
from datetime import datetime
from tkinter import filedialog, messagebox

import customtkinter as ctk

import report as report_export
import scanner
import virustotal

ctk.set_appearance_mode("Light")
ctk.set_default_color_theme("blue")

# (light, dark) colour pairs so every widget follows the theme switch
BG = ("#F1F5F9", "#0B1120")
SURFACE = ("#FFFFFF", "#111827")
SIDEBAR = ("#0F172A", "#020617")
BORDER = ("#E2E8F0", "#1F2937")
TEXT = ("#0F172A", "#F1F5F9")
MUTED = ("#64748B", "#94A3B8")
ACCENT = "#2563EB"
ACCENT_HOVER = "#1D4ED8"

SEVERITY = {
    "high": ("#DC2626", "HIGH"),
    "medium": ("#D97706", "MEDIUM"),
    "low": ("#2563EB", "LOW"),
    "info": ("#64748B", "INFO"),
}
GRADE_COLORS = {"A": "#16A34A", "B": "#65A30D", "C": "#D97706", "D": "#EA580C", "F": "#DC2626"}
VERDICT_COLORS = {
    virustotal.VERDICT_MALICIOUS: "#DC2626",
    virustotal.VERDICT_SUSPICIOUS: "#D97706",
    virustotal.VERDICT_CLEAN: "#16A34A",
    virustotal.VERDICT_UNKNOWN: "#64748B",
}
ESTIMATE_COLORS = {"High risk": "#DC2626", "Elevated risk": "#D97706", "Low risk": "#16A34A"}
VT_NOTE = ("Vendor detections only — “No detections” does not guarantee safety. "
           "Not included in the security grade.")
FONT = "Segoe UI"


class KpiCard(ctk.CTkFrame):
    def __init__(self, master, caption):
        super().__init__(master, fg_color=SURFACE, corner_radius=12, border_width=1, border_color=BORDER)
        ctk.CTkLabel(self, text=caption.upper(), text_color=MUTED,
                     font=ctk.CTkFont(FONT, 11, "bold")).pack(anchor="w", padx=16, pady=(12, 0))
        self.value = ctk.CTkLabel(self, text="—", text_color=TEXT, font=ctk.CTkFont(FONT, 24, "bold"))
        self.value.pack(anchor="w", padx=16)
        self.sub = ctk.CTkLabel(self, text=" ", text_color=MUTED, font=ctk.CTkFont(FONT, 11))
        self.sub.pack(anchor="w", padx=16, pady=(0, 10))

    def set(self, value, sub=" ", color=None):
        self.value.configure(text=value, text_color=color or TEXT)
        self.sub.configure(text=sub)


class ModernOSINTApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("OSINT Digital Footprint Analyzer")
        self.geometry("1280x800")
        self.minsize(960, 640)
        # Start maximised so nothing is cut off on high-DPI / scaled displays.
        self.after(0, lambda: self.state("zoomed"))
        self.configure(fg_color=BG)

        self.events = queue.Queue()
        self.stop_flag = threading.Event()
        self.worker = None
        self.current_report = None
        self.history = []
        self.live_counts = {}

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self._build_main()
        self.after(100, self._poll_events)

    # ------------------------------------------------------------------ layout
    def _build_sidebar(self):
        side = ctk.CTkFrame(self, fg_color=SIDEBAR, corner_radius=0, width=250)
        side.grid(row=0, column=0, sticky="nsw")
        side.grid_propagate(False)
        side.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(side, text="◉  FootprintIQ", text_color="#FFFFFF",
                     font=ctk.CTkFont(FONT, 22, "bold")).grid(row=0, column=0, sticky="w", padx=22, pady=(26, 0))
        ctk.CTkLabel(side, text="OSINT Reconnaissance Suite", text_color="#94A3B8",
                     font=ctk.CTkFont(FONT, 12)).grid(row=1, column=0, sticky="w", padx=22, pady=(0, 20))

        self._side_heading(side, "Scan Modules", 2)
        self.module_vars = {}
        row = 3
        has_vt_key = virustotal.get_api_key() is not None
        for key, name, _, _ in scanner.MODULES:
            var = ctk.BooleanVar(value=has_vt_key if key == "reputation" else True)
            ctk.CTkCheckBox(side, text=name, variable=var, text_color="#E2E8F0",
                            font=ctk.CTkFont(FONT, 13), checkbox_width=18, checkbox_height=18,
                            border_color="#475569", fg_color=ACCENT, hover_color=ACCENT_HOVER
                            ).grid(row=row, column=0, sticky="w", padx=24, pady=4)
            self.module_vars[key] = var
            row += 1

        self._side_heading(side, "Export Report", row)
        self.export_html_btn = self._side_button(side, "Export HTML Report", self.export_html, row + 1)
        self.export_json_btn = self._side_button(side, "Export JSON Data", self.export_json, row + 2)

        self._side_heading(side, "Recent Scans", row + 3)
        self.history_frame = ctk.CTkFrame(side, fg_color="transparent")
        self.history_frame.grid(row=row + 4, column=0, sticky="new", padx=16)
        self.history_empty = ctk.CTkLabel(self.history_frame, text="No scans yet", text_color="#64748B",
                                          font=ctk.CTkFont(FONT, 12))
        self.history_empty.pack(anchor="w", padx=8)
        side.grid_rowconfigure(row + 4, weight=1)

        self._side_heading(side, "Appearance", row + 5)
        theme = ctk.CTkSegmentedButton(side, values=["Light", "Dark"], command=self._set_theme,
                                       font=ctk.CTkFont(FONT, 12), selected_color=ACCENT,
                                       selected_hover_color=ACCENT_HOVER)
        theme.set("Light")
        theme.grid(row=row + 6, column=0, sticky="ew", padx=22, pady=(0, 12))

        ctk.CTkLabel(side, text="⚠ Scan only domains you own or are\nauthorised to assess.",
                     text_color="#64748B", justify="left", font=ctk.CTkFont(FONT, 11)
                     ).grid(row=row + 7, column=0, sticky="w", padx=22, pady=(0, 18))
        self._set_export_state("disabled")

    def _side_heading(self, parent, text, row):
        ctk.CTkLabel(parent, text=text.upper(), text_color="#64748B",
                     font=ctk.CTkFont(FONT, 11, "bold")).grid(row=row, column=0, sticky="w", padx=22, pady=(16, 6))

    def _side_button(self, parent, text, command, row):
        btn = ctk.CTkButton(parent, text=text, command=command, height=34, anchor="w",
                            fg_color="#1E293B", hover_color="#334155", text_color="#E2E8F0",
                            text_color_disabled="#475569", font=ctk.CTkFont(FONT, 13))
        btn.grid(row=row, column=0, sticky="ew", padx=22, pady=3)
        return btn

    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=28, pady=22)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(5, weight=1)

        header = ctk.CTkFrame(main, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew")
        ctk.CTkLabel(header, text="Digital Footprint Analyzer", text_color=TEXT,
                     font=ctk.CTkFont(FONT, 26, "bold")).pack(anchor="w")
        ctk.CTkLabel(header, text="Map public assets, analyse exposed attack vectors and get actionable "
                                  "recommendations to reduce organisational risk.",
                     text_color=MUTED, font=ctk.CTkFont(FONT, 13)).pack(anchor="w")

        search = ctk.CTkFrame(main, fg_color=SURFACE, corner_radius=12, border_width=1, border_color=BORDER)
        search.grid(row=1, column=0, sticky="ew", pady=(18, 10))
        search.grid_columnconfigure(0, weight=1)
        self.domain_entry = ctk.CTkEntry(search, placeholder_text="Enter a target domain, e.g. example.com",
                                         height=44, font=ctk.CTkFont(FONT, 15), border_width=1,
                                         fg_color=BG, border_color=BORDER, text_color=TEXT)
        self.domain_entry.grid(row=0, column=0, sticky="ew", padx=(16, 10), pady=14)
        self.domain_entry.bind("<Return>", lambda _e: self.start_scan())
        self.scan_button = ctk.CTkButton(search, text="Launch Assessment", height=44, width=190,
                                         font=ctk.CTkFont(FONT, 14, "bold"), fg_color=ACCENT,
                                         hover_color=ACCENT_HOVER, command=self.toggle_scan)
        self.scan_button.grid(row=0, column=1, padx=(0, 16), pady=14)

        status = ctk.CTkFrame(main, fg_color="transparent")
        status.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        status.grid_columnconfigure(1, weight=1)
        self.status_dot = ctk.CTkLabel(status, text="●", text_color="#16A34A", font=ctk.CTkFont(FONT, 14))
        self.status_dot.grid(row=0, column=0, padx=(2, 6))
        self.status_label = ctk.CTkLabel(status, text="Ready — enter a domain and press Enter",
                                         text_color=MUTED, font=ctk.CTkFont(FONT, 12, "bold"), anchor="w")
        self.status_label.grid(row=0, column=1, sticky="w")
        self.progress = ctk.CTkProgressBar(status, height=8, progress_color=ACCENT)
        self.progress.grid(row=0, column=2, sticky="e", padx=(10, 2))
        self.progress.set(0)

        cards = ctk.CTkFrame(main, fg_color="transparent")
        cards.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        self.cards = {}
        for i, (key, caption) in enumerate([("grade", "Security Grade"), ("ip", "IP Address"),
                                            ("ports", "Open Ports"), ("issues", "Issues Found"),
                                            ("ssl", "SSL Certificate")]):
            cards.grid_columnconfigure(i, weight=1, uniform="cards")
            card = KpiCard(cards, caption)
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 6, 0 if i == 4 else 6))
            self.cards[key] = card

        self.tabs = ctk.CTkTabview(main, fg_color=SURFACE, corner_radius=12, border_width=1,
                                   border_color=BORDER, segmented_button_selected_color=ACCENT,
                                   segmented_button_selected_hover_color=ACCENT_HOVER,
                                   text_color="#FFFFFF", anchor="w")
        self._build_reputation_card(main)

        self.tabs.grid(row=5, column=0, sticky="nsew")
        self.findings_tab = self.tabs.add("Findings & Recommendations")
        details_tab = self.tabs.add("Technical Details")

        self.findings_list = ctk.CTkScrollableFrame(self.findings_tab, fg_color=SURFACE)
        self.findings_list.pack(fill="both", expand=True)

        self.output_area = ctk.CTkTextbox(details_tab, font=ctk.CTkFont("Consolas", 13), fg_color="transparent",
                                          text_color=TEXT, wrap="word")
        self.output_area.pack(fill="both", expand=True)
        for tag, color in (("heading", ACCENT), ("key", "#64748B"), ("good", "#16A34A"),
                           ("bad", "#DC2626"), ("warn", "#D97706")):
            self.output_area.tag_config(tag, foreground=color)

        self._show_placeholder("Run an assessment to see security findings here.")
        self._log("System initialised. Enter a domain to start data collection.\n", "key")
        self.output_area.configure(state="disabled")

    def _build_reputation_card(self, main):
        card = ctk.CTkFrame(main, fg_color=SURFACE, corner_radius=12, border_width=1, border_color=BORDER)
        card.grid(row=4, column=0, sticky="ew", pady=(0, 12))
        card.grid_columnconfigure(1, weight=1)
        self.rep_card = card
        self.rep_link = None
        self.vt_worker = None

        left = ctk.CTkFrame(card, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsw", padx=(16, 24), pady=10)
        self.rep_caption = ctk.CTkLabel(left, text="REPUTATION · VIRUSTOTAL", text_color=MUTED,
                                        font=ctk.CTkFont(FONT, 11, "bold"))
        self.rep_caption.pack(anchor="w")
        self.rep_verdict = ctk.CTkLabel(left, text="—", text_color=TEXT, font=ctk.CTkFont(FONT, 22, "bold"))
        self.rep_verdict.pack(anchor="w")

        mid = ctk.CTkFrame(card, fg_color="transparent")
        mid.grid(row=0, column=1, sticky="nsew", pady=10)
        self.rep_counts = ctk.CTkLabel(mid, text=" ", text_color=TEXT, anchor="w", justify="left",
                                       font=ctk.CTkFont(FONT, 13, "bold"))
        self.rep_counts.pack(anchor="w")
        self.rep_meta = ctk.CTkLabel(mid, text=" ", text_color=MUTED, anchor="w", justify="left",
                                     font=ctk.CTkFont(FONT, 12))
        self.rep_meta.pack(anchor="w")
        self.rep_note = rep_note = ctk.CTkLabel(mid, text=VT_NOTE, justify="left", text_color=MUTED, anchor="w",
                                                font=ctk.CTkFont(FONT, 11, slant="italic"))
        rep_note.pack(anchor="w")

        # Wrap long messages (e.g. lookup errors) to the column width instead of clipping them.
        # CTkLabel scales wraplength itself, so convert the pixel width back to unscaled units.
        def wrap_to_width(event):
            width = max(200, int(mid._reverse_widget_scaling(event.width)) - 8)
            for label in (self.rep_counts, self.rep_meta, rep_note):
                label.configure(wraplength=width)
        mid.bind("<Configure>", wrap_to_width)

        right = ctk.CTkFrame(card, fg_color="transparent")
        right.grid(row=0, column=2, sticky="e", padx=16, pady=10)
        self.rep_link_btn = ctk.CTkButton(right, text="Open VirusTotal report ↗", height=32, width=200,
                                          fg_color=ACCENT, hover_color=ACCENT_HOVER,
                                          font=ctk.CTkFont(FONT, 12, "bold"), command=self._open_rep_link)
        self.rep_link_btn.pack(pady=(0, 6))
        self.rep_submit_btn = ctk.CTkButton(right, text="Submit URL to VirusTotal…", height=32, width=200,
                                            fg_color="transparent", border_width=1, border_color=BORDER,
                                            text_color=TEXT, hover_color=BG, font=ctk.CTkFont(FONT, 12),
                                            command=self.submit_to_virustotal)
        self.rep_submit_btn.pack()
        card.grid_remove()

    def _render_reputation(self, data, pending=False):
        self.rep_card.grid()
        if pending:
            self.rep_caption.configure(text="REPUTATION · VIRUSTOTAL")
            self.rep_verdict.configure(text="Checking…", text_color=MUTED)
            self.rep_counts.configure(text="Looking up existing VirusTotal report")
            self.rep_meta.configure(text=" ")
            self.rep_note.configure(text=VT_NOTE)
            self.rep_link = None
            self._update_rep_buttons()
            return

        verdict, status = data.get("verdict", virustotal.VERDICT_UNKNOWN), data.get("status")
        target = data.get("target") or ""
        target_line = (f"{'URL' if data.get('lookup_type') == 'url' else 'Domain'}: "
                       f"{target if len(target) <= 90 else target[:89] + '…'}")
        estimate = data.get("estimate")
        if estimate and scanner.needs_estimate(data):
            # No live VirusTotal verdict: show the labelled demo estimate, never as a VirusTotal result.
            self.rep_caption.configure(text=f"{data.get('report_type', 'Reputation').upper()} · ESTIMATED (DEMO)")
            self.rep_verdict.configure(text=estimate["risk_level"],
                                       text_color=ESTIMATE_COLORS.get(estimate["risk_level"], MUTED))
            self.rep_counts.configure(text=f"Estimated score {estimate['score']}/100  ·  "
                                           "simulated demo result, not VirusTotal data", text_color=TEXT)
            self.rep_meta.configure(text=f"{virustotal.friendly_status(data)}\n{target_line}")
            self.rep_note.configure(text=scanner.ESTIMATE_NOTE)
        else:
            self.rep_caption.configure(text=f"{data.get('report_type', 'Reputation').upper()} · VIRUSTOTAL")
            self.rep_verdict.configure(text=verdict, text_color=VERDICT_COLORS.get(verdict, MUTED))
            if status == "found" and verdict != virustotal.VERDICT_UNKNOWN:
                counts = (f"{data['malicious']} malicious  ·  {data['suspicious']} suspicious  ·  "
                          f"{data['engines_reporting']} engines reporting")
            else:
                counts = virustotal.friendly_status(data)
            meta = f"Source: VirusTotal  ·  Last analysis: {data.get('last_analysis') or '—'}"
            if data.get("cached"):
                meta += "  (cached)"
            self.rep_counts.configure(text=counts, text_color=TEXT)
            self.rep_meta.configure(text=f"{meta}\n{target_line}")
            self.rep_note.configure(text=VT_NOTE)
        link = data.get("report_link") or ""
        self.rep_link = link if link.startswith(virustotal.GUI_BASE + "/") else None
        self._update_rep_buttons()

    def _update_rep_buttons(self):
        self.rep_link_btn.configure(state="normal" if self.rep_link else "disabled")
        data = (self.current_report.modules.get("reputation") if self.current_report else None) or {}
        busy = (self.vt_worker and self.vt_worker.is_alive()) or (self.worker and self.worker.is_alive())
        can_submit = data.get("lookup_type") == "url" and data.get("status") in ("found", "no_report", "queued")
        self.rep_submit_btn.configure(state="normal" if can_submit and not busy else "disabled",
                                      text="Submitting…" if self.vt_worker and self.vt_worker.is_alive()
                                      else "Submit URL to VirusTotal…")

    def _open_rep_link(self):
        if self.rep_link:
            webbrowser.open(self.rep_link)

    def submit_to_virustotal(self):
        rep = self.current_report
        data = (rep.modules.get("reputation") if rep else None) or {}
        if data.get("lookup_type") != "url":
            return
        url = data["target"]
        ok = messagebox.askyesno(
            "Submit URL to VirusTotal?",
            f"This will send the following URL to VirusTotal for a new scan:\n\n{url}\n\n"
            "The full URL — including its path and query string — will be shared with VirusTotal, "
            "its community and its security partners, and may become publicly visible.\n\n"
            "Do not submit URLs containing passwords, session tokens or personal data.\n\n"
            "Continue?", icon="warning")
        if not ok:
            return
        self.vt_worker = threading.Thread(target=self._run_vt_submit, args=(rep, url), daemon=True)
        self.vt_worker.start()
        self._update_rep_buttons()
        self._set_status("Submitted to VirusTotal — waiting for analysis (up to about a minute)…", "#D97706")

    def _run_vt_submit(self, rep, url):
        self.events.put(("vt_submitted", (rep, virustotal.submit_url(url))))

    def _on_vt_submitted(self, rep, data):
        self.vt_worker = None
        if scanner.needs_estimate(data):
            data["estimate"] = scanner.estimate_reputation(rep.modules, rep.input or rep.target, rep.target)
        rep.modules["reputation"] = data
        rep.findings = [f for f in rep.findings if not f.category.startswith("Reputation (")]
        rep.findings.extend(scanner.reputation_findings(data))
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        rep.findings.sort(key=lambda f: order[f.severity])
        if rep is self.current_report:
            self._render_reputation(data)
            self._render_findings(rep.findings)
            self._render_module("reputation", "URL Reputation (VirusTotal) — after submission", data)
        failed = data["status"] in ("error", "not_configured")
        self._set_status(f"VirusTotal submission did not complete — {virustotal.friendly_status(data)}" if failed
                         else f"VirusTotal: {data['verdict']} — {virustotal.friendly_status(data)}",
                         "#D97706" if failed else ACCENT)
        self._update_rep_buttons()

    # ------------------------------------------------------------- scan flow
    def toggle_scan(self):
        if self.worker and self.worker.is_alive():
            self.stop_flag.set()
            self._set_status("Stopping after the current module…", "#D97706")
            self.scan_button.configure(state="disabled")
        else:
            self.start_scan()

    def start_scan(self):
        if self.worker and self.worker.is_alive():
            return
        raw = self.domain_entry.get()
        target = scanner.normalize_target(raw)
        if not target:
            self._set_status("Invalid target — enter a domain like example.com", "#DC2626")
            self.domain_entry.configure(border_color="#DC2626")
            return
        enabled = {k for k, v in self.module_vars.items() if v.get()}
        if not enabled:
            self._set_status("Select at least one scan module in the sidebar", "#DC2626")
            return

        self.domain_entry.configure(border_color=BORDER)
        raw = raw.strip()
        # Full URLs stay exactly as typed (path and query are needed for URL reputation).
        if virustotal.classify_target(raw, target)[0] == "domain":
            self.domain_entry.delete(0, "end")
            self.domain_entry.insert(0, target)
        self.stop_flag.clear()
        self.live_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        self._reset_results()
        self._set_export_state("disabled")
        self.scan_button.configure(text="Stop Scan", fg_color="#DC2626", hover_color="#B91C1C")
        self._set_status(f"Starting assessment of {target}…", "#D97706")

        self._clear_log()
        self._log("TARGET    ", "key"); self._log(f"{target}\n")
        if raw.lower() != target:
            self._log("INPUT     ", "key"); self._log(f"{raw}\n")
        self._log("STARTED   ", "key"); self._log(f"{datetime.now():%Y-%m-%d %H:%M:%S}\n")
        self._log("MODULES   ", "key"); self._log(f"{len(enabled)} selected\n")

        self.worker = threading.Thread(target=self._run_worker, args=(target, enabled, raw), daemon=True)
        self.worker.start()
        self._update_rep_buttons()

    def _run_worker(self, target, enabled, raw):
        # Runs off the UI thread; Tk widgets are only touched from _poll_events.
        try:
            result = scanner.run_scan(target, enabled,
                                      progress=lambda *a: self.events.put(("progress", a)),
                                      should_stop=self.stop_flag.is_set, raw_input=raw)
            self.events.put(("done", result))
        except Exception as exc:
            self.events.put(("error", exc))

    def _poll_events(self):
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "progress":
                    self._on_progress(*payload)
                elif kind == "done":
                    self._on_done(payload)
                elif kind == "vt_submitted":
                    self._on_vt_submitted(*payload)
                else:
                    self._on_error(payload)
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _on_progress(self, key, name, step, total, data, findings):
        if data is None:
            self._set_status(f"[{step + 1}/{total}] Running {name}…", "#D97706")
            self.progress.set(step / total + 0.5 / total)
            if key == "reputation":
                self._render_reputation(None, pending=True)
            return
        self.progress.set(step / total)
        self._render_module(key, name, data)
        for f in findings:
            if f.scored:
                self.live_counts[f.severity] += 1
        if key == "reputation":
            self._render_reputation(data)
        self._update_cards_partial(key, data)

    def _on_done(self, result):
        stopped = self.stop_flag.is_set()
        self.current_report = result
        self.history.insert(0, result)
        self._refresh_history()
        self._show_report_summary(result)
        self.progress.set(1)
        self._log("\n" + "─" * 70 + "\n", "key")
        self._log(f"Assessment {'stopped' if stopped else 'completed'} in {result.duration:.1f}s — "
                  f"score {result.score}/100 (grade {result.grade})\n", "good" if not stopped else "warn")
        status = "Assessment stopped" if stopped else "Assessment complete"
        self._set_status(f"{status} — {result.target} scored {result.grade} ({result.score}/100) "
                         f"in {result.duration:.1f}s", "#D97706" if stopped else "#16A34A")
        self._finish_scan_ui()

    def _on_error(self, exc):
        self._set_status(f"Scan failed: {exc}", "#DC2626")
        self._log(f"\nERROR: {exc}\n", "bad")
        self._finish_scan_ui()

    def _finish_scan_ui(self):
        self.scan_button.configure(text="Launch Assessment", fg_color=ACCENT, hover_color=ACCENT_HOVER,
                                   state="normal")
        if self.current_report:
            self._set_export_state("normal")
        self._update_rep_buttons()

    # ------------------------------------------------------------- rendering
    def _reset_results(self):
        for card in self.cards.values():
            card.set("—")
        self.rep_card.grid_remove()
        self.progress.set(0)
        self._show_placeholder("Scanning… findings will appear when the assessment finishes.")

    def _update_cards_partial(self, key, data):
        if key == "ports":
            self.cards["ip"].set(data.get("ip") or "Unresolved", "IPv4 address")
            if "error" not in data:
                open_ports = [str(p["port"]) for p in data["open"]]
                self.cards["ports"].set(str(len(open_ports)),
                                        ", ".join(open_ports) if open_ports else f"of {data['scanned']} scanned")
        elif key == "ssl":
            if "error" in data:
                self.cards["ssl"].set("Invalid", "HTTPS not verified", "#DC2626")
            else:
                days = data["days_until_expiry"]
                color = "#DC2626" if days < 0 else "#D97706" if days < 30 else "#16A34A"
                self.cards["ssl"].set(f"{days} days", f"expires {data['valid_until']}", color)
        c = self.live_counts
        self.cards["issues"].set(str(c["high"] + c["medium"] + c["low"]),
                                 f"{c['high']} high · {c['medium']} med · {c['low']} low")

    def _show_report_summary(self, rep):
        self.cards["grade"].set(rep.grade, f"Score {rep.score}/100", GRADE_COLORS[rep.grade])
        self.cards["ip"].set(rep.modules["target"]["ip"], "IPv4 address")
        if "ports" in rep.modules:
            self._update_cards_partial("ports", rep.modules["ports"])
        else:
            self.cards["ports"].set("—", "module not run")
        if "ssl" in rep.modules:
            self._update_cards_partial("ssl", rep.modules["ssl"])
        else:
            self.cards["ssl"].set("—", "module not run")
        c = rep.counts()
        self.cards["issues"].set(str(c["high"] + c["medium"] + c["low"]),
                                 f"{c['high']} high · {c['medium']} med · {c['low']} low")
        if "reputation" in rep.modules:
            self._render_reputation(rep.modules["reputation"])
        else:
            self.rep_card.grid_remove()
        self._render_findings(rep.findings)

    def _clear_findings(self):
        for child in self.findings_list.winfo_children():
            child.destroy()

    def _show_placeholder(self, text):
        self._clear_findings()
        ctk.CTkLabel(self.findings_list, text=text, text_color=MUTED,
                     font=ctk.CTkFont(FONT, 14)).pack(pady=60)

    def _render_findings(self, findings):
        self._clear_findings()
        if not findings:
            self._show_placeholder("✓  No security issues detected by the selected modules.")
            return
        for f in findings:
            color, label = SEVERITY[f.severity]
            row = ctk.CTkFrame(self.findings_list, fg_color=BG, corner_radius=10)
            row.pack(fill="x", padx=4, pady=5)
            row.grid_columnconfigure(2, weight=1)
            ctk.CTkFrame(row, fg_color=color, width=5, height=1, corner_radius=3).grid(
                row=0, column=0, rowspan=3, sticky="ns", padx=(0, 12), pady=6)
            ctk.CTkLabel(row, text=f" {label} ", fg_color=color, text_color="#FFFFFF", corner_radius=6,
                         font=ctk.CTkFont(FONT, 10, "bold"), height=20).grid(
                row=0, column=1, sticky="w", pady=(10, 0))
            ctk.CTkLabel(row, text=f"{f.title}", text_color=TEXT, anchor="w", justify="left",
                         font=ctk.CTkFont(FONT, 14, "bold")).grid(row=0, column=2, sticky="w", padx=10, pady=(10, 0))
            category = f.category if f.scored else f"{f.category} · not in grade"
            ctk.CTkLabel(row, text=category, text_color=MUTED, font=ctk.CTkFont(FONT, 11)).grid(
                row=0, column=3, sticky="e", padx=14, pady=(10, 0))
            if f.detail:
                ctk.CTkLabel(row, text=f.detail, text_color=MUTED, anchor="w", justify="left", wraplength=780,
                             font=ctk.CTkFont(FONT, 12)).grid(row=1, column=1, columnspan=3, sticky="w", pady=(2, 0))
            if f.recommendation:
                ctk.CTkLabel(row, text=f"→  {f.recommendation}", text_color=("#1D4ED8", "#93C5FD"), anchor="w",
                             justify="left", wraplength=780, font=ctk.CTkFont(FONT, 12, "bold")).grid(
                    row=2, column=1, columnspan=3, sticky="w", pady=(2, 10))
            else:
                ctk.CTkFrame(row, width=1, height=8, fg_color="transparent").grid(row=2, column=1)

    def _render_reputation_details(self, name, data):
        self._log(f"\n▌ {name.upper()} — {data.get('report_type', '').upper()}\n", "heading")
        verdict = data.get("verdict")
        tag = {"Malicious": "bad", "Suspicious": "warn", "No detections": "good"}.get(verdict, "key")
        rows = [("Target", data.get("target")), ("VirusTotal verdict", verdict),
                ("VirusTotal status", virustotal.friendly_status(data)),
                ("Malicious", data.get("malicious")), ("Suspicious", data.get("suspicious")),
                ("Engines reporting", data.get("engines_reporting")),
                ("Last analysis", data.get("last_analysis")), ("Report", data.get("report_link")),
                ("Detail", data.get("message"))]
        for label, value in rows:
            if value is None:
                continue
            self._log(f"  {label:<24}", "key")
            self._log(f"{value}\n", tag if label == "VirusTotal verdict" else None)
        estimate = data.get("estimate")
        if estimate and scanner.needs_estimate(data):
            self._log("\n  ESTIMATED REPUTATION (DEMO) — SIMULATED, NOT VIRUSTOTAL DATA\n", "warn")
            self._log(f"  {'Estimated score':<24}", "key"); self._log(f"{estimate['score']}/100\n")
            self._log(f"  {'Risk level':<24}", "key"); self._log(f"{estimate['risk_level']}\n")
            self._log(f"  {'Signals':<24}", "key"); self._log(estimate["signals"][0] + "\n")
            for signal in estimate["signals"][1:]:
                self._log(" " * 26 + signal + "\n")
            self._log(f"  {estimate['note']}\n", "key")
        if data.get("cached"):
            self._log("  (served from cache — repeated lookups within 15 minutes are not re-requested)\n", "key")
        self._log(f"  {virustotal.DISCLAIMER}\n", "key")
        engines = data.get("engines") or []
        if engines:
            self._log(f"\n  {'ENGINE':<28}{'CATEGORY':<14}RESULT\n", "key")
            for e in engines:
                etag = {"malicious": "bad", "suspicious": "warn"}.get(e["category"])
                self._log(f"  {e['engine'][:27]:<28}")
                self._log(f"{e['category']:<14}", etag)
                self._log(f"{e['result']}\n", etag)

    def _render_module(self, key, name, data):
        if key == "reputation":
            self._render_reputation_details(name, data)
            return
        self._log(f"\n▌ {name.upper()}\n", "heading")
        if "error" in data:
            self._log("  ✗ ", "bad"); self._log(f"{data['error']}\n")
        for k, v in data.items():
            if k == "error":
                continue
            label = k if k.isupper() else k.replace("_", " ").title()
            self._log(f"  {label:<24}", "key")
            if isinstance(v, list):
                if not v:
                    self._log("none\n", "key")
                    continue
                items = [" — ".join(str(x) for x in i.values()) if isinstance(i, dict) else str(i) for i in v]
                self._log(items[0] + "\n")
                for item in items[1:]:
                    self._log(" " * 26 + item + "\n")
            elif isinstance(v, bool):
                tag = ("good" if v else "bad") if k == "http_redirects_to_https" else None
                self._log("Yes\n" if v else "No\n", tag)
            elif v is None:
                self._log("Unknown\n", "key")
            else:
                tag = None
                if k in ("SPF", "DMARC"):
                    tag = "bad" if v == "Not configured" else "good"
                self._log(f"{v}\n", tag)

    def _render_full_details(self, rep):
        self._clear_log()
        self._log("TARGET    ", "key"); self._log(f"{rep.target}\n")
        self._log("STARTED   ", "key"); self._log(f"{rep.started}\n")
        for key, name, _, _ in scanner.MODULES:
            if key in rep.modules:
                self._render_module(key, name, rep.modules[key])

    # ------------------------------------------------------------ helpers
    def _set_theme(self, mode):
        ctk.set_appearance_mode(mode)
        # Rebuild the finding cards so their rounded corners pick up the new background.
        if self.current_report and not (self.worker and self.worker.is_alive()):
            self._render_findings(self.current_report.findings)

    def _set_status(self, text, color):
        self.status_label.configure(text=text)
        self.status_dot.configure(text_color=color)

    def _log(self, message, tag=None):
        self.output_area.configure(state="normal")
        self.output_area.insert("end", message, tag)
        self.output_area.configure(state="disabled")
        self.output_area.see("end")

    def _clear_log(self):
        self.output_area.configure(state="normal")
        self.output_area.delete("0.0", "end")
        self.output_area.configure(state="disabled")

    def _set_export_state(self, state):
        self.export_html_btn.configure(state=state)
        self.export_json_btn.configure(state=state)

    def _refresh_history(self):
        for child in self.history_frame.winfo_children():
            child.destroy()
        for rep in self.history[:6]:
            ctk.CTkButton(self.history_frame, text=f"{rep.grade}   {rep.target}", anchor="w", height=30,
                          fg_color="transparent", hover_color="#1E293B", text_color="#CBD5E1",
                          font=ctk.CTkFont(FONT, 12), command=lambda r=rep: self._open_history(r)
                          ).pack(fill="x", pady=1)

    def _open_history(self, rep):
        if self.worker and self.worker.is_alive():
            return
        self.current_report = rep
        self.domain_entry.delete(0, "end")
        self.domain_entry.insert(0, rep.input or rep.target)
        self._show_report_summary(rep)
        self._render_full_details(rep)
        self.progress.set(1)
        self._set_export_state("normal")
        self._set_status(f"Showing saved results for {rep.target} from {rep.started}", ACCENT)

    def _export(self, ext, writer):
        rep = self.current_report
        if not rep:
            return None
        default = f"footprint_{rep.target.replace('.', '_')}_{datetime.now():%Y%m%d_%H%M}.{ext}"
        path = filedialog.asksaveasfilename(defaultextension=f".{ext}", initialfile=default,
                                            filetypes=[(f"{ext.upper()} file", f"*.{ext}")])
        if not path:
            return None
        try:
            writer(rep, path)
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))
            return None
        self._set_status(f"Report saved to {path}", "#16A34A")
        return path

    def export_html(self):
        path = self._export("html", report_export.save_html)
        if path:
            webbrowser.open(path)

    def export_json(self):
        self._export("json", report_export.save_json)


if __name__ == "__main__":
    app = ModernOSINTApp()
    app.mainloop()
