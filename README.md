# Ransomware Behavior Detection System

A defensive, local file-system monitoring dashboard built with Python, Flask, and Watchdog. It watches a user-selected folder and flags behavior patterns such as bursts of file changes and suspicious-looking filename extensions.

## Features
- Real-time file create, modify, delete, and rename event monitoring
- Heuristic alert when 20 or more file events occur within 10 seconds
- Alerts for selected suspicious-looking file extensions
- Browser dashboard with recent events and alerts
- Harmless demo mode that creates plain text files in a dedicated lab folder

## Requirements
- Python 3.9+
- macOS, Linux, or Windows
- No paid API required

## Run on macOS
Extract the ZIP, open Terminal, and run:

```bash
cd ~/Downloads/Ransomware_Behavior_Detection
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 app.py
```

Open http://127.0.0.1:5001

## How to use
1. Create a dedicated test folder, for example `~/RansomwareLab/monitored`.
2. Paste that folder path into the dashboard.
3. Click **Start monitoring**.
4. Create, edit, rename, or delete harmless test files inside that folder and watch the events.
5. Use **Create harmless demo activity** to create ordinary `.txt` files inside the default lab folder.
6. Click **Stop monitoring** when finished.

## Detection logic
- The monitor records file create, modify, delete, and move events.
- A heuristic alert is raised when 20 or more events occur in a rolling 10-second window.
- Certain extensions such as `.locked`, `.encrypted`, and `.crypt` are flagged as suspicious-looking.

These rules are deliberately simple and can produce false positives. A backup tool, software update, bulk copy, or legitimate file operation can create similar patterns. The project does not inspect file contents, identify a ransomware family, or prove a machine is compromised.

## Safety and privacy
- Monitoring is restricted to a folder explicitly entered by the user.
- Monitoring the filesystem root is blocked.
- The app binds to `127.0.0.1` and does not expose a public network service.
- No files are encrypted, modified, or deleted by the detector.
- Demo activity only creates ordinary text files in `~/RansomwareLab/monitored`.
- Do not monitor folders containing sensitive data unless you have permission.

## Project structure
```text
Ransomware_Behavior_Detection/
├── app.py
├── monitor.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   └── index.html
└── static/
    └── style.css
```
# RansomewareBehaviourDetection
