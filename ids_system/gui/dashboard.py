from __future__ import annotations

import queue
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from detector.alert_manager import Alert, AlertManager
from detector.intrusion_detector import IntrusionDetector
from detector.log_monitor import LogMonitor, append_sample_event


class Dashboard(tk.Tk):
    """Professional SOC-style dashboard for real-time log-based IDS alerts."""

    BG = "#0f172a"
    PANEL = "#111c33"
    PANEL_ALT = "#172554"
    TEXT = "#e5e7eb"
    MUTED = "#94a3b8"
    ACCENT = "#22c55e"
    DANGER = "#ef4444"
    WARNING = "#f59e0b"

    def __init__(self, log_path: str | Path, alerts_dir: str | Path) -> None:
        super().__init__()
        self.title("Log-Based Intrusion Detection System")
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=self.BG)

        self.log_path = Path(log_path)
        self.alert_manager = AlertManager(alerts_dir)
        self.detector = IntrusionDetector()
        self.event_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self.monitor = LogMonitor(
            self.log_path,
            line_callback=self._handle_log_line,
            status_callback=self._handle_status,
        )

        self.search_var = tk.StringVar()
        self.severity_var = tk.StringVar(value="All")
        self.status_var = tk.StringVar(value="Idle")
        self.threshold_var = tk.IntVar(value=self.detector.failed_threshold)
        self.rapid_var = tk.IntVar(value=self.detector.rapid_threshold)

        self._configure_styles()
        self._build_layout()
        self._refresh_alerts()
        self._process_queue()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background="#0b1220", foreground=self.TEXT, fieldbackground="#0b1220", rowheight=28)
        style.configure("Treeview.Heading", background=self.PANEL_ALT, foreground=self.TEXT, font=("Segoe UI", 10, "bold"))
        style.configure("TCombobox", fieldbackground="#0b1220", background=self.PANEL_ALT, foreground=self.TEXT)

    def _build_layout(self) -> None:
        header = tk.Frame(self, bg=self.BG, padx=18, pady=14)
        header.pack(fill="x")

        tk.Label(
            header,
            text="Log-Based Intrusion Detection System",
            fg=self.TEXT,
            bg=self.BG,
            font=("Segoe UI", 20, "bold"),
        ).pack(side="left")

        self.status_badge = tk.Label(
            header,
            textvariable=self.status_var,
            fg="#052e16",
            bg=self.ACCENT,
            padx=12,
            pady=5,
            font=("Segoe UI", 10, "bold"),
        )
        self.status_badge.pack(side="right")

        controls = tk.Frame(self, bg=self.PANEL, padx=14, pady=12)
        controls.pack(fill="x", padx=18)

        tk.Button(controls, text="Start Monitoring", command=self.start_monitoring, bg="#16a34a", fg="white", relief="flat", padx=12, pady=7).pack(side="left", padx=(0, 8))
        tk.Button(controls, text="Stop", command=self.stop_monitoring, bg="#dc2626", fg="white", relief="flat", padx=12, pady=7).pack(side="left", padx=(0, 8))
        tk.Button(controls, text="Add Failed Test Event", command=lambda: self._add_sample("failed"), bg="#334155", fg="white", relief="flat", padx=12, pady=7).pack(side="left", padx=(0, 8))
        tk.Button(controls, text="Add Success Test Event", command=lambda: self._add_sample("success"), bg="#334155", fg="white", relief="flat", padx=12, pady=7).pack(side="left", padx=(0, 16))

        tk.Label(controls, text="Failed threshold", bg=self.PANEL, fg=self.MUTED).pack(side="left")
        tk.Spinbox(controls, from_=2, to=20, width=4, textvariable=self.threshold_var, command=self._update_rules).pack(side="left", padx=(6, 14))
        tk.Label(controls, text="Rapid threshold", bg=self.PANEL, fg=self.MUTED).pack(side="left")
        tk.Spinbox(controls, from_=3, to=50, width=4, textvariable=self.rapid_var, command=self._update_rules).pack(side="left", padx=(6, 0))

        stat_bar = tk.Frame(self, bg=self.BG, padx=18, pady=14)
        stat_bar.pack(fill="x")
        self.total_value = self._stat_card(stat_bar, "Total Alerts", "0", "#38bdf8")
        self.failed_value = self._stat_card(stat_bar, "Failed Attempt Alerts", "0", self.WARNING)
        self.ip_value = self._stat_card(stat_bar, "Suspicious IP Count", "0", self.DANGER)

        filter_bar = tk.Frame(self, bg=self.BG, padx=18, pady=6)
        filter_bar.pack(fill="x")
        tk.Label(filter_bar, text="Search", bg=self.BG, fg=self.MUTED).pack(side="left")
        search_entry = tk.Entry(filter_bar, textvariable=self.search_var, bg="#0b1220", fg=self.TEXT, insertbackground=self.TEXT, relief="flat", width=36)
        search_entry.pack(side="left", padx=(8, 14), ipady=6)
        search_entry.bind("<KeyRelease>", lambda _event: self._refresh_alerts())

        tk.Label(filter_bar, text="Severity", bg=self.BG, fg=self.MUTED).pack(side="left")
        severity_box = ttk.Combobox(filter_bar, textvariable=self.severity_var, values=["All", "Low", "Medium", "High"], width=10, state="readonly")
        severity_box.pack(side="left", padx=(8, 14))
        severity_box.bind("<<ComboboxSelected>>", lambda _event: self._refresh_alerts())

        tk.Button(filter_bar, text="Export TXT", command=self._export_txt, bg="#2563eb", fg="white", relief="flat", padx=12, pady=7).pack(side="right", padx=(8, 0))
        tk.Button(filter_bar, text="Export CSV", command=self._export_csv, bg="#2563eb", fg="white", relief="flat", padx=12, pady=7).pack(side="right")

        content = tk.PanedWindow(self, orient="vertical", bg=self.BG, sashwidth=8)
        content.pack(fill="both", expand=True, padx=18, pady=(8, 18))

        alert_frame = tk.Frame(content, bg=self.PANEL, padx=10, pady=10)
        log_frame = tk.Frame(content, bg=self.PANEL, padx=10, pady=10)
        content.add(alert_frame, stretch="always", minsize=320)
        content.add(log_frame, stretch="always", minsize=160)

        tk.Label(alert_frame, text="Real-Time Alerts", bg=self.PANEL, fg=self.TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        columns = ("timestamp", "severity", "rule", "source_ip", "username", "message")
        self.alert_tree = ttk.Treeview(alert_frame, columns=columns, show="headings")
        widths = {"timestamp": 150, "severity": 80, "rule": 210, "source_ip": 130, "username": 120, "message": 420}
        for column in columns:
            self.alert_tree.heading(column, text=column.replace("_", " ").title())
            self.alert_tree.column(column, width=widths[column], minwidth=70, stretch=True)
        self.alert_tree.pack(fill="both", expand=True, pady=(8, 0), side="left")
        alert_scroll = ttk.Scrollbar(alert_frame, orient="vertical", command=self.alert_tree.yview)
        self.alert_tree.configure(yscrollcommand=alert_scroll.set)
        alert_scroll.pack(side="right", fill="y", pady=(32, 0))

        tk.Label(log_frame, text="Scrollable Log Stream", bg=self.PANEL, fg=self.TEXT, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        self.log_text = tk.Text(log_frame, bg="#0b1220", fg=self.TEXT, insertbackground=self.TEXT, relief="flat", height=8, wrap="word")
        self.log_text.pack(fill="both", expand=True, pady=(8, 0), side="left")
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        log_scroll.pack(side="right", fill="y", pady=(32, 0))

    def _stat_card(self, parent: tk.Frame, title: str, value: str, accent: str) -> tk.StringVar:
        card = tk.Frame(parent, bg=self.PANEL, padx=16, pady=12, highlightbackground=accent, highlightthickness=1)
        card.pack(side="left", fill="x", expand=True, padx=(0, 12))
        tk.Label(card, text=title, bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 10)).pack(anchor="w")
        var = tk.StringVar(value=value)
        tk.Label(card, textvariable=var, bg=self.PANEL, fg=accent, font=("Segoe UI", 22, "bold")).pack(anchor="w")
        return var

    def start_monitoring(self) -> None:
        self.monitor.start()
        self.status_var.set("Monitoring")

    def stop_monitoring(self) -> None:
        self.monitor.stop()
        self.status_var.set("Stopped")

    def _handle_log_line(self, line: str) -> None:
        self.event_queue.put(("log", line))
        for alert in self.detector.analyze_line(line):
            self.alert_manager.add_alert(alert)
            self.event_queue.put(("alert", alert))

    def _handle_status(self, message: str) -> None:
        self.event_queue.put(("status", message))

    def _process_queue(self) -> None:
        try:
            while True:
                item_type, payload = self.event_queue.get_nowait()
                if item_type == "log":
                    self._append_log(str(payload))
                elif item_type == "alert":
                    self._insert_alert(payload)  # type: ignore[arg-type]
                    self._update_stats()
                elif item_type == "status":
                    self.status_var.set(str(payload))
        except queue.Empty:
            pass
        self.after(250, self._process_queue)

    def _append_log(self, line: str) -> None:
        self.log_text.insert("end", line + "\n")
        self.log_text.see("end")

    def _insert_alert(self, alert: Alert) -> None:
        row = alert.as_row()
        self.alert_tree.insert(
            "",
            0,
            values=(
                row["timestamp"],
                row["severity"],
                row["rule"],
                row["source_ip"],
                row["username"],
                row["message"],
            ),
            tags=(row["severity"],),
        )
        self.alert_tree.tag_configure("Low", foreground="#93c5fd")
        self.alert_tree.tag_configure("Medium", foreground=self.WARNING)
        self.alert_tree.tag_configure("High", foreground=self.DANGER)

    def _refresh_alerts(self) -> None:
        for row in self.alert_tree.get_children():
            self.alert_tree.delete(row)
        for alert in reversed(self.alert_manager.search(self.search_var.get(), self.severity_var.get())):
            self._insert_alert(alert)
        self._update_stats()

    def _update_stats(self) -> None:
        stats = self.alert_manager.stats()
        self.total_value.set(str(stats["total_alerts"]))
        self.failed_value.set(str(stats["failed_attempts"]))
        self.ip_value.set(str(stats["suspicious_ip_count"]))

    def _update_rules(self) -> None:
        try:
            self.detector.failed_threshold = int(self.threshold_var.get())
            self.detector.rapid_threshold = int(self.rapid_var.get())
        except tk.TclError:
            messagebox.showerror("Invalid threshold", "Threshold values must be numbers.")

    def _add_sample(self, event_type: str) -> None:
        self._update_rules()
        sample_ip = "10.0.0.13" if event_type == "failed" else "192.168.1.40"
        append_sample_event(self.log_path, event_type, "admin", sample_ip)

    def _selected_or_filtered_alerts(self) -> list[Alert]:
        return self.alert_manager.search(self.search_var.get(), self.severity_var.get())

    def _export_txt(self) -> None:
        try:
            output = self.alert_manager.export_txt(self._selected_or_filtered_alerts())
            messagebox.showinfo("Export complete", f"Alerts exported to:\n{output}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def _export_csv(self) -> None:
        try:
            suggested = self.alert_manager.export_csv(self._selected_or_filtered_alerts())
            chosen = filedialog.asksaveasfilename(
                title="Save CSV report",
                initialfile=suggested.name,
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv")],
            )
            if chosen:
                Path(chosen).write_text(suggested.read_text(encoding="utf-8"), encoding="utf-8")
                messagebox.showinfo("Export complete", f"Alerts exported to:\n{chosen}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def _on_close(self) -> None:
        self.monitor.stop()
        self.destroy()
