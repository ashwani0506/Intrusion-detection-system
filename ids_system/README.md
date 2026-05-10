# Log-Based Intrusion Detection System

A lightweight educational intrusion detection and system monitoring tool built with Python, Tkinter, regex, watchdog, and threading. It monitors authentication logs in real time and raises rule-based alerts for suspicious login behavior.

## Cybersecurity Purpose

Authentication logs are one of the most useful sources for detecting account compromise attempts. Repeated failed logins, rapid login bursts, and activity from suspicious IP addresses can indicate brute-force attacks, password guessing, credential stuffing, or unauthorized access attempts.

This project demonstrates a defensive, log-based intrusion detection workflow similar to the first layer of monitoring used in SOC environments.

## Rule-Based Detection Concepts

The detector uses clear rules instead of machine learning:

- Repeated failed login attempts from the same IP address.
- Rapid authentication events within a short time window.
- Known suspicious IP address matching.
- Alert severity levels: Low, Medium, High.

Rules are easy to explain, tune, and audit, making them ideal for beginner-friendly cybersecurity projects.

## Features

- Real-time authentication log monitoring.
- Windows-compatible simulated auth log at `logs/auth.log`.
- Regex parsing for common Linux SSH auth logs and simple simulated events.
- Rule-based alerts with severity levels.
- Professional SOC-style Tkinter dashboard.
- Live status indicators and scrollable log stream.
- Search and severity filtering.
- Export alerts to TXT and CSV.
- Dashboard statistics for total alerts, failed attempt alerts, and suspicious IP count.

## Folder Structure

```text
ids_system/
├── main.py
├── detector/
│   ├── log_monitor.py
│   ├── intrusion_detector.py
│   ├── alert_manager.py
├── gui/
│   ├── dashboard.py
├── logs/
├── alerts/
├── requirements.txt
├── README.md
```

## Installation

Requires Python 3.11 or newer.

```bash
cd ids_system
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

On macOS or Linux, activate the virtual environment with:

```bash
source .venv/bin/activate
```

## Usage

1. Start the application with `python main.py`.
2. Click **Start Monitoring**.
3. Use **Add Failed Test Event** several times to simulate suspicious login attempts.
4. Watch alerts appear in the real-time alerts panel.
5. Filter alerts by search text or severity.
6. Export the visible alert set to TXT or CSV.

You can also append your own compatible log lines to `logs/auth.log`:

```text
May 10 10:30:00 host sshd[1234]: Failed password for admin from 10.0.0.13 port 49152 ssh2
May 10 10:31:00 host sshd[1234]: Accepted password for alice from 192.168.1.40 port 49152 ssh2
FAILED_LOGIN user=admin ip=10.0.0.13
SUCCESS_LOGIN user=alice ip=192.168.1.40
```

## Screenshots

Add screenshots here after running the project:

- `screenshots/dashboard.png`
- `screenshots/alerts.png`
- `screenshots/export_report.png`

## Resume-Ready Description

Built a Python-based Log-Based Intrusion Detection System that monitors authentication logs in real time, detects suspicious login activity using rule-based techniques, displays alerts in a SOC-style Tkinter dashboard, and exports timestamped reports for incident review.

## Ethical Usage Note

This project is for educational and defensive cybersecurity use only. It does not include offensive attack functionality. Use it only on systems, logs, and lab environments you own or are explicitly authorized to monitor.
