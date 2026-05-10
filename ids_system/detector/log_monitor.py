from __future__ import annotations

import os
import time
from pathlib import Path
from threading import Event, Thread
from typing import Callable

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment]


class LogFileHandler(FileSystemEventHandler):
    """Reads newly appended log lines whenever the monitored file changes."""

    def __init__(
        self,
        log_path: Path,
        line_callback: Callable[[str], None],
        status_callback: Callable[[str], None] | None = None,
    ) -> None:
        self.log_path = log_path
        self.line_callback = line_callback
        self.status_callback = status_callback
        self.position = 0
        self._open_at_end()

    def on_modified(self, event) -> None:  # type: ignore[override]
        if Path(event.src_path) == self.log_path:
            self.read_new_lines()

    def read_new_lines(self) -> None:
        try:
            if not self.log_path.exists():
                return

            size = self.log_path.stat().st_size
            if size < self.position:
                self.position = 0

            with self.log_path.open("r", encoding="utf-8", errors="replace") as file:
                file.seek(self.position)
                for line in file:
                    cleaned = line.strip()
                    if cleaned:
                        self.line_callback(cleaned)
                self.position = file.tell()
        except OSError as exc:
            if self.status_callback:
                self.status_callback(f"Log read error: {exc}")

    def _open_at_end(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)
        self.position = self.log_path.stat().st_size


class LogMonitor:
    """Runs watchdog in a background thread and tails a chosen auth log file."""

    def __init__(
        self,
        log_path: str | Path,
        line_callback: Callable[[str], None],
        status_callback: Callable[[str], None] | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.line_callback = line_callback
        self.status_callback = status_callback
        self._observer = None
        self._thread: Thread | None = None
        self._stop_event = Event()
        self._handler: LogFileHandler | None = None

    def start(self) -> None:
        if self.is_running:
            return

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)
        self._stop_event.clear()
        self._thread = Thread(target=self._run, name="LogMonitorThread", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)
            self._observer = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self) -> None:
        try:
            self._handler = LogFileHandler(
                self.log_path, self.line_callback, self.status_callback
            )
            if Observer is not None:
                self._observer = Observer()
                self._observer.schedule(
                    self._handler, str(self.log_path.parent), recursive=False
                )
                self._observer.start()
                self._notify(f"Monitoring {self.log_path} with watchdog")
            else:
                self._notify(f"Monitoring {self.log_path} with polling fallback")

            while not self._stop_event.is_set():
                if Observer is None and self._handler is not None:
                    self._handler.read_new_lines()
                time.sleep(0.25)

        except Exception as exc:
            self._notify(f"Monitor error: {exc}")
        finally:
            if self._observer:
                self._observer.stop()
            self._notify("Monitoring stopped")

    def _notify(self, message: str) -> None:
        if self.status_callback:
            self.status_callback(message)


def append_sample_event(log_path: str | Path, event_type: str, username: str, ip: str) -> None:
    """Adds a Windows-friendly simulated authentication event to the log."""

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%b %d %H:%M:%S")
    if event_type == "success":
        line = f"{timestamp} windows-host sshd[1204]: Accepted password for {username} from {ip} port 49152 ssh2"
    else:
        line = f"{timestamp} windows-host sshd[1204]: Failed password for {username} from {ip} port 49152 ssh2"

    with path.open("a", encoding="utf-8") as file:
        file.write(line + os.linesep)
