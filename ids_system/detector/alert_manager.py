from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Iterable


@dataclass(frozen=True)
class Alert:
    """Represents a single rule-based intrusion detection alert."""

    timestamp: datetime
    severity: str
    rule: str
    message: str
    source_ip: str = "unknown"
    username: str = "unknown"
    raw_event: str = ""
    metadata: dict[str, object] = field(default_factory=dict)

    def as_row(self) -> dict[str, str]:
        return {
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "severity": self.severity,
            "rule": self.rule,
            "source_ip": self.source_ip,
            "username": self.username,
            "message": self.message,
            "raw_event": self.raw_event,
        }


class AlertManager:
    """Stores alerts, maintains counters, and exports reports."""

    def __init__(self, export_dir: str | Path) -> None:
        self.export_dir = Path(export_dir)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self._alerts: list[Alert] = []
        self._lock = Lock()

    def add_alert(self, alert: Alert) -> None:
        with self._lock:
            self._alerts.append(alert)

    def get_alerts(self) -> list[Alert]:
        with self._lock:
            return list(self._alerts)

    def search(self, query: str = "", severity: str = "All") -> list[Alert]:
        query = query.strip().lower()
        with self._lock:
            alerts = list(self._alerts)

        if severity != "All":
            alerts = [alert for alert in alerts if alert.severity == severity]

        if query:
            alerts = [
                alert
                for alert in alerts
                if query in " ".join(alert.as_row().values()).lower()
            ]

        return alerts

    def stats(self) -> dict[str, int]:
        with self._lock:
            alerts = list(self._alerts)

        suspicious_ips = {
            alert.source_ip
            for alert in alerts
            if alert.source_ip != "unknown" and alert.severity in {"Medium", "High"}
        }
        failed_attempt_alerts = sum(
            1 for alert in alerts if "failed" in alert.rule.lower()
        )
        return {
            "total_alerts": len(alerts),
            "failed_attempts": failed_attempt_alerts,
            "suspicious_ip_count": len(suspicious_ips),
        }

    def export_txt(self, alerts: Iterable[Alert] | None = None) -> Path:
        selected_alerts = list(alerts) if alerts is not None else self.get_alerts()
        filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        output_path = self.export_dir / filename
        with output_path.open("w", encoding="utf-8") as file:
            for alert in selected_alerts:
                row = alert.as_row()
                file.write(
                    f"[{row['timestamp']}] {row['severity']} | {row['rule']} | "
                    f"{row['source_ip']} | {row['username']} | {row['message']}\n"
                )
                if row["raw_event"]:
                    file.write(f"  Raw: {row['raw_event']}\n")
        return output_path

    def export_csv(self, alerts: Iterable[Alert] | None = None) -> Path:
        selected_alerts = list(alerts) if alerts is not None else self.get_alerts()
        filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        output_path = self.export_dir / filename
        fieldnames = [
            "timestamp",
            "severity",
            "rule",
            "source_ip",
            "username",
            "message",
            "raw_event",
        ]
        with output_path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            for alert in selected_alerts:
                writer.writerow(alert.as_row())
        return output_path
