from flask import Flask, render_template, jsonify, request
from monitor import FileMonitor
from pathlib import Path
import os

app = Flask(__name__)
monitor = FileMonitor()
DEFAULT_FOLDER = str(Path.home() / "RansomwareLab" / "monitored")
os.makedirs(DEFAULT_FOLDER, exist_ok=True)

@app.get("/")
def index():
    return render_template("index.html", default_folder=DEFAULT_FOLDER)

@app.get("/api/status")
def status():
    return jsonify(monitor.status())

@app.post("/api/start")
def start():
    data = request.get_json(silent=True) or {}
    folder = (data.get("folder") or "").strip()
    if not folder:
        return jsonify(ok=False, message="Choose a folder to monitor."), 400
    try:
        result = monitor.start(folder)
        return jsonify(ok=True, message=result)
    except (ValueError, OSError) as exc:
        return jsonify(ok=False, message=str(exc)), 400

@app.post("/api/stop")
def stop():
    monitor.stop()
    return jsonify(ok=True, message="Monitoring stopped.")

@app.post("/api/clear")
def clear():
    monitor.clear_events()
    return jsonify(ok=True, message="Event history cleared.")

@app.post("/api/demo")
def demo():
    # Creates harmless text files only inside the dedicated lab folder.
    folder = Path(DEFAULT_FOLDER)
    folder.mkdir(parents=True, exist_ok=True)
    for i in range(12):
        (folder / f"demo_activity_{i:02d}.txt").write_text(
            f"Harmless ransomware-detection demo event {i}\n", encoding="utf-8"
        )
    return jsonify(ok=True, message=f"Created 12 harmless text files in {folder}. Start monitoring that folder first.")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
