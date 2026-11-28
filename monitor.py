from collections import deque
from datetime import datetime
from pathlib import Path
from threading import Lock
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

# These are suspicious-looking suffixes, not definitive malware indicators.
SUSPICIOUS_SUFFIXES = {".locked", ".encrypted", ".crypt", ".enc", ".ryk", ".wncry"}
CHANGE_EVENTS = {"created", "modified", "deleted", "moved"}

class BehaviorHandler(FileSystemEventHandler):
    def __init__(self, owner):
        self.owner = owner

    def on_created(self, event):
        if not event.is_directory:
            self.owner.record("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.owner.record("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.owner.record("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.owner.record("moved", event.dest_path, detail=f"from {event.src_path}")

class FileMonitor:
    def __init__(self):
        self.lock = Lock()
        self.observer = None
        self.folder = None
        self.events = deque(maxlen=250)
        self.alerts = deque(maxlen=80)
        self.recent_changes = deque(maxlen=500)
        self.total_events = 0
        self.last_alert = 0

    def start(self, folder):
        path = Path(folder).expanduser().resolve()
        if not path.exists() or not path.is_dir():
            raise ValueError("Folder does not exist or is not a directory.")
        if path == Path(path.anchor):
            raise ValueError("For safety, monitoring a filesystem root is not allowed.")
        if self.observer and self.observer.is_alive():
            self.stop()
        self.folder = str(path)
        handler = BehaviorHandler(self)
        observer = Observer()
        observer.schedule(handler, self.folder, recursive=True)
        observer.start()
        self.observer = observer
        return f"Monitoring started: {self.folder}"

    def stop(self):
        observer = self.observer
        self.observer = None
        if observer:
            observer.stop()
            observer.join(timeout=3)

    def clear_events(self):
        with self.lock:
            self.events.clear()
            self.alerts.clear()
            self.recent_changes.clear()
            self.total_events = 0

    def record(self, event_type, path, detail=""):
        now = time.time()
        suffix = Path(path).suffix.lower()
        item = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "event": event_type,
            "path": str(path),
            "detail": detail
        }
        with self.lock:
            self.total_events += 1
            self.events.appendleft(item)
            if event_type in CHANGE_EVENTS:
                self.recent_changes.append(now)
            while self.recent_changes and now - self.recent_changes[0] > 10:
                self.recent_changes.popleft()

            if suffix in SUSPICIOUS_SUFFIXES:
                self.alerts.appendleft({
                    "time": item["time"],
                    "level": "high",
                    "message": f"File has suspicious-looking extension: {suffix}",
                    "path": str(path)
                })

            # Heuristic threshold: many file events in a short interval.
            if len(self.recent_changes) >= 20 and now - self.last_alert > 10:
                self.last_alert = now
                self.alerts.appendleft({
                    "time": item["time"],
                    "level": "high",
                    "message": f"High file-change rate: {len(self.recent_changes)} events in 10 seconds",
                    "path": str(self.folder or "")
                })

    def status(self):
        with self.lock:
            running = bool(self.observer and self.observer.is_alive())
            return {
                "running": running,
                "folder": self.folder or "",
                "total_events": self.total_events,
                "alerts_count": len(self.alerts),
                "events": list(self.events)[:80],
                "alerts": list(self.alerts)[:30]
            }
