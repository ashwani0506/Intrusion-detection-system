from __future__ import annotations

from pathlib import Path

from gui.dashboard import Dashboard


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_PATH = BASE_DIR / "logs" / "auth.log"
ALERTS_DIR = BASE_DIR / "alerts"


def main() -> None:
    DEFAULT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    DEFAULT_LOG_PATH.touch(exist_ok=True)

    app = Dashboard(log_path=DEFAULT_LOG_PATH, alerts_dir=ALERTS_DIR)
    app.mainloop()


if __name__ == "__main__":
    main()
