from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from detector.alert_manager import Alert


@dataclass
class ParsedEvent:
    """Normalized authentication event parsed from a log line."""

    event_type: str
    username: str
    source_ip: str
    timestamp: datetime
    raw_line: str


class IntrusionDetector:
    """Rule-based detector for authentication log events."""

    FAILED_PATTERNS = [
        re.compile(
            r"Failed password for (?:invalid user )?(?P<user>[\w.\-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"FAILED_LOGIN\s+user=(?P<user>[\w.\-]+)\s+ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"login failed.*user[=: ](?P<user>[\w.\-]+).*ip[=: ](?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
    ]

    SUCCESS_PATTERNS = [
        re.compile(
            r"Accepted password for (?P<user>[\w.\-]+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        re.compile(
            r"SUCCESS_LOGIN\s+user=(?P<user>[\w.\-]+)\s+ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
    ]

    def __init__(
        self,
        failed_threshold: int = 5,
        failed_window_seconds: int = 300,
        rapid_threshold: int = 10,
        rapid_window_seconds: int = 60,
        suspicious_ips: set[str] | None = None,
    ) -> None:
        self.failed_threshold = failed_threshold
        self.failed_window = timedelta(seconds=failed_window_seconds)
        self.rapid_threshold = rapid_threshold
        self.rapid_window = timedelta(seconds=rapid_window_seconds)
        self.suspicious_ips = suspicious_ips or {
            "10.0.0.13",
            "45.155.205.233",
            "185.220.101.1",
        }
        self.failed_attempts: dict[str, deque[datetime]] = defaultdict(deque)
        self.all_attempts: dict[str, deque[datetime]] = defaultdict(deque)
        self._last_alert_keys: dict[tuple[str, str], datetime] = {}
        self.alert_cooldown = timedelta(seconds=30)

    def parse_line(self, line: str) -> ParsedEvent | None:
        line = line.strip()
        if not line:
            return None

        for pattern in self.FAILED_PATTERNS:
            match = pattern.search(line)
            if match:
                return ParsedEvent(
                    event_type="failed",
                    username=match.group("user"),
                    source_ip=match.group("ip"),
                    timestamp=datetime.now(),
                    raw_line=line,
                )

        for pattern in self.SUCCESS_PATTERNS:
            match = pattern.search(line)
            if match:
                return ParsedEvent(
                    event_type="success",
                    username=match.group("user"),
                    source_ip=match.group("ip"),
                    timestamp=datetime.now(),
                    raw_line=line,
                )

        return None

    def analyze_line(self, line: str) -> list[Alert]:
        event = self.parse_line(line)
        if event is None:
            return []

        alerts: list[Alert] = []
        alerts.extend(self._track_login_frequency(event))

        if event.source_ip in self.suspicious_ips:
            alerts.append(
                self._make_alert(
                    event,
                    severity="High",
                    rule="Suspicious IP Address",
                    message=f"Known suspicious IP {event.source_ip} attempted authentication.",
                )
            )

        if event.event_type == "failed":
            alerts.extend(self._track_failed_attempts(event))

        return self._deduplicate(alerts)

    def _track_failed_attempts(self, event: ParsedEvent) -> list[Alert]:
        attempts = self.failed_attempts[event.source_ip]
        attempts.append(event.timestamp)
        self._trim_window(attempts, event.timestamp, self.failed_window)

        if len(attempts) >= self.failed_threshold:
            severity = "High" if len(attempts) >= self.failed_threshold * 2 else "Medium"
            return [
                self._make_alert(
                    event,
                    severity=severity,
                    rule="Repeated Failed Login Attempts",
                    message=(
                        f"{len(attempts)} failed login attempts from {event.source_ip} "
                        f"within {int(self.failed_window.total_seconds())} seconds."
                    ),
                    metadata={"failed_count": len(attempts)},
                )
            ]
        return []

    def _track_login_frequency(self, event: ParsedEvent) -> list[Alert]:
        attempts = self.all_attempts[event.source_ip]
        attempts.append(event.timestamp)
        self._trim_window(attempts, event.timestamp, self.rapid_window)

        if len(attempts) >= self.rapid_threshold:
            return [
                self._make_alert(
                    event,
                    severity="High",
                    rule="Rapid Login Frequency",
                    message=(
                        f"{len(attempts)} authentication events from {event.source_ip} "
                        f"within {int(self.rapid_window.total_seconds())} seconds."
                    ),
                    metadata={"attempt_count": len(attempts)},
                )
            ]
        return []

    def _deduplicate(self, alerts: list[Alert]) -> list[Alert]:
        fresh_alerts: list[Alert] = []
        now = datetime.now()
        for alert in alerts:
            key = (alert.rule, alert.source_ip)
            last_seen = self._last_alert_keys.get(key)
            if last_seen is None or now - last_seen >= self.alert_cooldown:
                self._last_alert_keys[key] = now
                fresh_alerts.append(alert)
        return fresh_alerts

    def _make_alert(
        self,
        event: ParsedEvent,
        severity: str,
        rule: str,
        message: str,
        metadata: dict[str, object] | None = None,
    ) -> Alert:
        return Alert(
            timestamp=datetime.now(),
            severity=severity,
            rule=rule,
            message=message,
            source_ip=event.source_ip,
            username=event.username,
            raw_event=event.raw_line,
            metadata=metadata or {},
        )

    @staticmethod
    def _trim_window(
        attempts: deque[datetime], current_time: datetime, window: timedelta
    ) -> None:
        while attempts and current_time - attempts[0] > window:
            attempts.popleft()
