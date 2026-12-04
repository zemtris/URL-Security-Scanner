from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import re
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from urllib.parse import urlparse
from PIL import Image, ImageDraw
import pystray
from config import VIRUSTOTAL_API_KEY
from history_manager import HistoryManager
from local_analyzer import LocalURLAnalyzer
from virustotal_service import VirusTotalScanner
class URLSecurityScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("URL Security Scanner")
        self.root.geometry("850x650")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")
        self.history_manager = HistoryManager()
        self.clipboard_watch_enabled = tk.BooleanVar(value=False)
        self.last_clipboard_text = ""
        self.is_scanning = False
        self.tray_icon = None
        self.setup_ui()
        self.poll_clipboard()
    def setup_ui(self):
        title_label = tk.Label(
            self.root,
            text="URL SECURITY & THREAT INTELLIGENCE ANALYZER",
            font=("Segoe UI", 14, "bold"),
            bg="#1e1e2e",
            fg="#89b4fa",
        )
        title_label.pack(pady=(15, 10))
        input_frame = tk.Frame(self.root, bg="#1e1e2e")
        input_frame.pack(fill="x", padx=25, pady=5)
        tk.Label(
            input_frame,
            text="Target URL:",
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e",
            fg="#cdd6f4",
        ).grid(row=0, column=0, sticky="w", pady=5)
        self.url_entry = tk.Entry(
            input_frame,
            font=("Segoe UI", 11),
            width=73,
            bg="#313244",
            fg="#ffffff",
            insertbackground="white",
            relief="flat",
        )
        self.url_entry.grid(row=0, column=1, padx=(10, 0), pady=5, ipady=4, sticky="w")
        self.url_entry.bind("<Return>", lambda event: self.start_scan_thread())
        if VIRUSTOTAL_API_KEY.strip():
            status_text = "* VirusTotal Engine: Active (Loaded from Windows Credential Manager)"
            status_color = "#a6e3a1"
        else:
            status_text = "* VirusTotal Engine: Inactive (No API Key found in Windows Credential Manager)"
            status_color = "#f9e2af"
        status_label = tk.Label(
            input_frame,
            text=status_text,
            font=("Segoe UI", 8, "italic"),
            bg="#1e1e2e",
            fg=status_color,
        )
        status_label.grid(row=1, column=1, sticky="w", padx=(10, 0))
        watch_check = tk.Checkbutton(
            input_frame,
            text="Auto-Scan Copied URLs (Clipboard Watcher)",
            variable=self.clipboard_watch_enabled,
            command=self.on_toggle_clipboard_watch,
            font=("Segoe UI", 9, "bold"),
            bg="#1e1e2e",
            fg="#89dceb",
            selectcolor="#313244",
            activebackground="#1e1e2e",
            activeforeground="#89dceb",
            cursor="hand2",
        )
        watch_check.grid(row=2, column=1, sticky="w", padx=(6, 0), pady=(4, 0))
        btn_frame = tk.Frame(self.root, bg="#1e1e2e")
        btn_frame.pack(pady=12)
        self.scan_btn = tk.Button(
            btn_frame,
            text="SCAN URL",
            font=("Segoe UI", 9, "bold"),
            bg="#a6e3a1",
            fg="#11111b",
            activebackground="#94e2d5",
            relief="flat",
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.start_scan_thread,
        )
        self.scan_btn.pack(side="left", padx=5)
        self.batch_btn = tk.Button(
            btn_frame,
            text="BATCH SCAN (.TXT)",
            font=("Segoe UI", 9, "bold"),
            bg="#fab387",
            fg="#11111b",
            activebackground="#f9e2af",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.start_batch_scan,
        )
        self.batch_btn.pack(side="left", padx=5)
        self.export_btn = tk.Button(
            btn_frame,
            text="EXPORT REPORT",
            font=("Segoe UI", 9, "bold"),
            bg="#89b4fa",
            fg="#11111b",
            activebackground="#74c7ec",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.export_report,
        )
        self.export_btn.pack(side="left", padx=5)
        self.history_btn = tk.Button(
            btn_frame,
            text="HISTORY",
            font=("Segoe UI", 9, "bold"),
            bg="#cba6f7",
            fg="#11111b",
            activebackground="#b4befe",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.open_history_window,
        )
        self.history_btn.pack(side="left", padx=5)
        self.tray_btn = tk.Button(
            btn_frame,
            text="MINIMIZE TO TRAY",
            font=("Segoe UI", 9, "bold"),
            bg="#94e2d5",
            fg="#11111b",
            activebackground="#89dceb",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.hide_to_tray,
        )
        self.tray_btn.pack(side="left", padx=5)
        self.clear_btn = tk.Button(
            btn_frame,
            text="CLEAR",
            font=("Segoe UI", 9, "bold"),
            bg="#f38ba8",
            fg="#11111b",
            activebackground="#eba0ac",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.clear_output,
        )
        self.clear_btn.pack(side="left", padx=5)
        result_label = tk.Label(
            self.root,
            text="Detailed Analysis Report:",
            font=("Segoe UI", 10, "bold"),
            bg="#1e1e2e",
            fg="#cdd6f4",
        )
        result_label.pack(anchor="w", padx=25)
        self.output_box = scrolledtext.ScrolledText(
            self.root,
            font=("Consolas", 10),
            bg="#11111b",
            fg="#cdd6f4",
            relief="flat",
            wrap=tk.WORD,
            height=23,
        )
        self.output_box.pack(fill="both", expand=True, padx=25, pady=(5, 20))
        self.output_box.tag_config("HEADER", foreground="#89b4fa", font=("Consolas", 10, "bold"))
        self.output_box.tag_config("SAFE", foreground="#a6e3a1", font=("Consolas", 10, "bold"))
        self.output_box.tag_config("WARN", foreground="#f9e2af", font=("Consolas", 10, "bold"))
        self.output_box.tag_config("DANGER", foreground="#f38ba8", font=("Consolas", 10, "bold"))
        self.output_box.tag_config("INFO", foreground="#cdd6f4")
    def create_tray_icon_image(self):
        image = Image.new("RGB", (64, 64), color="#1e1e2e")
        draw = ImageDraw.Draw(image)
        draw.polygon([(32, 6), (56, 16), (56, 36), (32, 58), (8, 36), (8, 16)], fill="#89b4fa", outline="#a6e3a1")
        draw.line([(22, 32), (30, 40), (44, 24)], fill="#11111b", width=5)
        return image
    def hide_to_tray(self):
        self.root.withdraw()
        if self.tray_icon is None:
            menu = pystray.Menu(
                pystray.MenuItem("Open URL Security Scanner", self.restore_from_tray, default=True),
                pystray.MenuItem("Exit", self.quit_from_tray),
            )
            self.tray_icon = pystray.Icon("URLSecurityScanner", self.create_tray_icon_image(), "URL Security Scanner", menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()
    def restore_from_tray(self, icon=None, item=None):
        self.root.after(0, self._restore_window)
    def _restore_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
    def quit_from_tray(self, icon=None, item=None):
        if self.tray_icon:
            self.tray_icon.stop()
        self.root.after(0, self.root.destroy)
    def on_toggle_clipboard_watch(self):
        if self.clipboard_watch_enabled.get():
            try:
                self.last_clipboard_text = self.root.clipboard_get().strip()
            except Exception:
                self.last_clipboard_text = ""
    def poll_clipboard(self):
        if self.clipboard_watch_enabled.get() and not self.is_scanning:
            try:
                current_text = self.root.clipboard_get().strip()
                if current_text and current_text != self.last_clipboard_text:
                    self.last_clipboard_text = current_text
                    url_pattern = re.compile(r"^(https?://|www\.)[^\s]+$", re.IGNORECASE)
                    if url_pattern.match(current_text):
                        self.url_entry.delete(0, tk.END)
                        self.url_entry.insert(0, current_text)
                        self._restore_window()
                        self.start_scan_thread()
            except Exception:
                pass
        self.root.after(1200, self.poll_clipboard)
    def log(self, message, tag="INFO"):
        self.output_box.insert(tk.END, message + "\n", tag)
        self.output_box.see(tk.END)
    def clear_output(self):
        self.output_box.delete(1.0, tk.END)
    def export_report(self):
        content = self.output_box.get(1.0, tk.END).strip()
        if not content:
            messagebox.showinfo("Empty Report", "There is no analysis report to export.")
            return
        default_name = f"scan_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            title="Save Security Analysis Report",
        )
        if filepath:
            try:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(content)
                messagebox.showinfo("Export Successful", f"Report saved to:\n{filepath}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Could not save report:\n{e}")
    def open_history_window(self):
        records = self.history_manager.load_history()
        win = tk.Toplevel(self.root)
        win.title("Scan History")
        win.geometry("760x480")
        win.configure(bg="#1e1e2e")
        top_frame = tk.Frame(win, bg="#1e1e2e")
        top_frame.pack(fill="x", padx=15, pady=10)
        tk.Label(
            top_frame,
            text=f"Saved Scan Records ({len(records)} entries)",
            font=("Segoe UI", 11, "bold"),
            bg="#1e1e2e",
            fg="#89b4fa",
        ).pack(side="left")
        def clear_all_history():
            if messagebox.askyesno("Confirm", "Delete all scan history records?", parent=win):
                self.history_manager.clear_history()
                win.destroy()
        tk.Button(
            top_frame,
            text="Clear History",
            font=("Segoe UI", 9, "bold"),
            bg="#f38ba8",
            fg="#11111b",
            relief="flat",
            padx=10,
            cursor="hand2",
            command=clear_all_history,
        ).pack(side="right")
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#11111b",
            foreground="#cdd6f4",
            fieldbackground="#11111b",
            rowheight=26,
            font=("Segoe UI", 9),
        )
        style.configure("Treeview.Heading", background="#313244", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        columns = ("time", "url", "score", "verdict")
        tree = ttk.Treeview(win, columns=columns, show="headings", height=14)
        tree.heading("time", text="Timestamp")
        tree.heading("url", text="Target URL")
        tree.heading("score", text="Risk Score")
        tree.heading("verdict", text="Verdict")
        tree.column("time", width=135, anchor="center")
        tree.column("url", width=340, anchor="w")
        tree.column("score", width=80, anchor="center")
        tree.column("verdict", width=165, anchor="center")
        tree.pack(fill="both", expand=True, padx=15, pady=(0, 10))
        for idx, item in enumerate(records):
            tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(item["timestamp"], item["original_url"], item["risk_score"], item["verdict"]),
            )
        def on_double_click(event):
            selected = tree.selection()
            if selected:
                idx = int(selected[0])
                entry = records[idx]
                self.url_entry.delete(0, tk.END)
                self.url_entry.insert(0, entry["original_url"])
                self.clear_output()
                self.log(entry["report"], "INFO")
                win.destroy()
        tree.bind("<Double-1>", on_double_click)
        tk.Label(
            win,
            text="* Double-click any row to load its full report back into the main window.",
            font=("Segoe UI", 8, "italic"),
            bg="#1e1e2e",
            fg="#a6adc8",
        ).pack(anchor="w", padx=15, pady=(0, 10))
    def set_buttons_state(self, state):
        self.scan_btn.config(state=state)
        self.batch_btn.config(state=state)
    def start_batch_scan(self):
        if self.is_scanning:
            return
        filepath = filedialog.askopenfilename(
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            title="Select TXT File Containing URLs (One per line)",
        )
        if not filepath:
            return
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                raw_lines = [line.strip() for line in f if line.strip()]
        except Exception as e:
            messagebox.showerror("File Error", f"Unable to read file:\n{e}")
            return
        urls = []
        for line in raw_lines:
            if not line.startswith(("http://", "https://")):
                line = "http://" + line
            urls.append(line)
        if not urls:
            messagebox.showinfo("Empty File", "No valid URLs found in the selected file.")
            return
        self.is_scanning = True
        self.clear_output()
        self.set_buttons_state("disabled")
        self.batch_btn.config(text="BATCH SCANNING...")
        threading.Thread(target=self.run_batch_analysis, args=(urls,), daemon=True).start()
    def _evaluate_single_url_silent(self, url):
        logs = []
        def buffer_log(msg, tag="INFO"):
            logs.append((msg, tag))
        analyzer = LocalURLAnalyzer(buffer_log)
        score = 0
        final_url = analyzer.check_redirects(url)
        if final_url != url:
            score += 1
        domain = urlparse(final_url).hostname
        if not domain:
            return url, final_url, 99, "INVALID URL"
        score += analyzer.analyze_heuristics(final_url, domain)
        score += analyzer.check_typosquatting(domain)
        score += analyzer.check_ssl_certificate(urlparse(final_url).scheme, domain)
        score += analyzer.check_domain_age(domain)
        score += analyzer.inspect_safe_dom(final_url, domain)
        if score == 0:
            verdict = "SAFE"
        elif score <= 3:
            verdict = "CAUTION"
        else:
            verdict = "DANGEROUS"
        return url, final_url, score, verdict
    def run_batch_analysis(self, urls):
        self.log(f"[*] STARTING BATCH SCAN FOR {len(urls)} URL(S)", "HEADER")
        self.log("=" * 80, "INFO")
        safe_count = 0
        warn_count = 0
        danger_count = 0
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(self._evaluate_single_url_silent, u): u for u in urls}
            for idx, future in enumerate(as_completed(futures), 1):
                orig_url, final_url, score, verdict = future.result()
                if verdict == "SAFE":
                    tag = "SAFE"
                    safe_count += 1
                elif verdict == "CAUTION":
                    tag = "WARN"
                    warn_count += 1
                else:
                    tag = "DANGER"
                    danger_count += 1
                self.log(f"[{idx}/{len(urls)}] [{verdict}] (Score: {score}) -> {orig_url}", tag)
                if final_url != orig_url:
                    self.log(f"        Redirected to: {final_url}", "INFO")
        self.log("\n" + "=" * 80, "INFO")
        self.log("[BATCH SUMMARY]", "HEADER")
        self.log(f"  -> Safe     : {safe_count}", "SAFE")
        self.log(f"  -> Caution  : {warn_count}", "WARN")
        self.log(f"  -> Dangerous: {danger_count}", "DANGER")
        self.set_buttons_state("normal")
        self.batch_btn.config(text="BATCH SCAN (.TXT)")
        self.is_scanning = False
    def start_scan_thread(self):
        if self.is_scanning:
            return
        raw_url = self.url_entry.get().strip()
        if not raw_url:
            messagebox.showwarning("Missing Input", "Please enter a URL to scan!")
            return
        if not raw_url.startswith(("http://", "https://")):
            raw_url = "http://" + raw_url
        self.is_scanning = True
        self.clear_output()
        self.set_buttons_state("disabled")
        self.scan_btn.config(text="SCANNING...")
        thread = threading.Thread(target=self.run_full_analysis, args=(raw_url,), daemon=True)
        thread.start()
    def run_full_analysis(self, url):
        risk_score = 0
        local_analyzer = LocalURLAnalyzer(self.log)
        self.log(f"[*] STARTING DEEP ANALYSIS: {url}", "HEADER")
        self.log("=" * 80, "INFO")
        self.log("\n[1] REDIRECT & SHORT URL TRACER", "HEADER")
        final_url = local_analyzer.check_redirects(url)
        if final_url != url:
            self.log(f"  -> Redirect detected! Final destination: {final_url}", "WARN")
            risk_score += 1
        else:
            self.log("  -> No hidden redirects detected (original URL preserved).", "SAFE")
        parsed = urlparse(final_url)
        domain = parsed.hostname
        if not domain:
            self.log("  -> [ERROR] Could not extract a valid domain name from the URL.", "DANGER")
            self.set_buttons_state("normal")
            self.scan_btn.config(text="SCAN URL")
            self.is_scanning = False
            return
        self.log("\n[2] URL STRUCTURE & PHISHING HEURISTICS", "HEADER")
        risk_score += local_analyzer.analyze_heuristics(final_url, domain)
        self.log("\n[3] BRAND TYPOSQUATTING & SPOOFING CHECK", "HEADER")
        risk_score += local_analyzer.check_typosquatting(domain)
        self.log("\n[4] SERVER IP, ASN & GEOLOCATION INTELLIGENCE", "HEADER")
        risk_score += local_analyzer.check_ip_infrastructure(domain)
        self.log("\n[5] SSL/TLS CERTIFICATE INSPECTION", "HEADER")
        risk_score += local_analyzer.check_ssl_certificate(parsed.scheme, domain)
        self.log("\n[6] DOMAIN AGE CHECK (WHOIS)", "HEADER")
        risk_score += local_analyzer.check_domain_age(domain)
        self.log("\n[7] STATIC HTML DOM & CREDENTIAL FORM INSPECTION", "HEADER")
        risk_score += local_analyzer.inspect_safe_dom(final_url, domain)
        self.log("\n[8] VIRUSTOTAL THREAT INTELLIGENCE", "HEADER")
        api_key = VIRUSTOTAL_API_KEY.strip()
        if api_key:
            vt_scanner = VirusTotalScanner(api_key, self.log)
            risk_score += vt_scanner.scan_url(final_url)
        else:
            self.log("  -> Skipped (No VirusTotal API Key configured).", "WARN")
        self.log("\n" + "=" * 80, "INFO")
        self.log("[FINAL VERDICT]", "HEADER")
        if risk_score == 0:
            verdict_short = "SAFE"
            self.log("  => HIGH SAFETY LEVEL: No suspicious indicators detected.", "SAFE")
        elif risk_score <= 3:
            verdict_short = "CAUTION"
            self.log(f"  => PROCEED WITH CAUTION (Risk Score: {risk_score}): Minor anomalies detected.", "WARN")
        else:
            verdict_short = "DANGEROUS"
            self.log(f"  => HIGH RISK / DANGEROUS (Risk Score: {risk_score}): Do NOT enter credentials or download files!", "DANGER")
        full_report = self.output_box.get(1.0, tk.END).strip()
        self.history_manager.add_record(url, final_url, risk_score, verdict_short, full_report)
        self.set_buttons_state("normal")
        self.scan_btn.config(text="SCAN URL")
        self.is_scanning = False