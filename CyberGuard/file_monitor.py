"""Non-blocking, read-only file-system event monitor powered by watchdog."""

from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import threading
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from database import add_event, add_monitoring_history, set_module_status, utc_now

_DATA_DIR = Path(os.environ.get("CYBERGUARD_DATA_DIR", Path(__file__).parent)).expanduser().resolve()
DEMO_ROOT = (_DATA_DIR / "demo_environment" / "test_files").resolve()
_ACTIVE = None
_ACTIVE_LOCK = threading.RLock()


def _is_demo_path(path):
    try:
        value = str(path).lower()
        root = str(DEMO_ROOT).lower()
        return value.startswith(root + "\\") or value.startswith(root + "/") or value == root
    except OSError:
        return False


def demo_session_for_path(path):
    """Return the session identifier encoded in CyberGuard's isolated demo path."""
    for candidate in str(path).split(" -> "):
        try:
            relative = Path(candidate).resolve().relative_to(DEMO_ROOT)
            parts = relative.parts
            if len(parts) >= 2 and parts[0] == "live_sessions" and parts[1].startswith("demo-"):
                return parts[1]
        except (OSError, ValueError):
            continue
    return None


class FileActivityHandler(FileSystemEventHandler):
    def __init__(self, watched_folder):
        super().__init__()
        self.watched_folder = Path(watched_folder).resolve()
        self.activity_times = deque(maxlen=300)
        self._recent_activity = deque(maxlen=300)
        self._last_seen = {}
        self._last_alert = 0.0
        self._last_alerts = {}
        self._lock = threading.Lock()

    def record_event(self, event_type, path):
        now = datetime.now(timezone.utc)
        normalized_path = str(path)
        dedupe_key = (event_type, normalized_path.lower())
        with self._lock:
            previous = self._last_seen.get(dedupe_key, 0)
            if time.monotonic() - previous < 0.35:
                return
            self._last_seen[dedupe_key] = time.monotonic()
            self.activity_times.append(now)

        source = "SIMULATION" if _is_demo_path(normalized_path) else "LIVE"
        demo_session_id = demo_session_for_path(normalized_path)
        with self._lock:
            self._recent_activity.append((now, source, demo_session_id))
        key = hashlib.sha256(f"{event_type}|{normalized_path.lower()}|{now.timestamp():.3f}".encode()).hexdigest()
        add_event(timestamp=now.isoformat(timespec="seconds"), event_type=event_type,
                  file_path=normalized_path, risk_level="LOW",
                  message=f"File {event_type.lower()} observed", source=source,
                  module="File Protection", event_key=key, demo_session_id=demo_session_id)
        self.check_for_mass_activity(now)

    def check_for_mass_activity(self, now=None):
        now = now or datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=10)
        with self._lock:
            recent = [item for item in self._recent_activity if item[0] >= cutoff]
            self._recent_activity = deque(recent, maxlen=300)
            self.activity_times = deque((item[0] for item in recent), maxlen=300)
            count = len(recent)
            sessions = {item[2] for item in recent if item[2]}
            per_session = {sid: sum(item[2] == sid for item in recent) for sid in sessions}
            session_id = max(per_session, key=per_session.get) if per_session else None
            session_count = per_session.get(session_id, 0) if session_id else 0
            demo_burst = session_count >= 10
            if demo_burst:
                count = session_count
            alert_scope = session_id if demo_burst else "live"
            if (count < 10 or
                    time.monotonic() - self._last_alerts.get(alert_scope, 0.0) < 30):
                return None
            self._last_alert = time.monotonic()
            self._last_alerts[alert_scope] = self._last_alert
            self.activity_times.clear()
            self._recent_activity.clear()
        alert = f"Rapid file activity: {count} operations in 10 seconds. Review the activity; this is not proof of ransomware."
        simulation_only = demo_burst or (bool(recent) and all(item[1] == "SIMULATION" for item in recent))
        source = "SIMULATION" if simulation_only else "LIVE"
        session_id = session_id if demo_burst and simulation_only else None
        alert_key = hashlib.sha256(f"burst|{self.watched_folder}|{session_id or 'live'}|{int(now.timestamp() // 10)}".encode()).hexdigest()
        add_event(timestamp=now.isoformat(timespec="seconds"), event_type="SECURITY_ALERT",
                  file_path=str(self.watched_folder), risk_level="HIGH", message=alert,
                  source=source, module="File Protection", event_key=alert_key,
                  demo_session_id=session_id)
        return alert

    def _record(self, event, kind, path=None):
        if not getattr(event, "is_directory", False):
            self.record_event(kind, path or event.src_path)

    def on_created(self, event): self._record(event, "CREATED")
    def on_modified(self, event): self._record(event, "MODIFIED")
    def on_deleted(self, event): self._record(event, "DELETED")
    def on_moved(self, event):
        if not getattr(event, "is_directory", False):
            self._record(event, "RENAMED", f"{event.src_path} -> {event.dest_path}")


class FileMonitor:
    def __init__(self, folder, manage_status=True):
        self.folder = Path(folder).expanduser().resolve()
        self.handler = FileActivityHandler(self.folder)
        self.observer = Observer()
        self.manage_status = manage_status

    @property
    def running(self):
        return self.observer.is_alive()

    def start(self):
        if not self.folder.exists() or not self.folder.is_dir():
            raise ValueError(f"Folder does not exist or is not a directory: {self.folder}")
        if self.folder == Path(self.folder.anchor):
            raise ValueError("Choose a specific folder rather than a drive root.")
        self.observer.schedule(self.handler, str(self.folder), recursive=True)
        self.observer.start()
        details = f"Watching {self.folder} recursively; file contents are not read."
        if self.manage_status:
            set_module_status("File Protection", "MONITORING", details, True)
            add_monitoring_history("File Protection", "STARTED", details)
        return self

    def stop(self):
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=5)
        details = f"File monitoring stopped for {self.folder}."
        if self.manage_status:
            set_module_status("File Protection", "STOPPED", details, True)
            add_monitoring_history("File Protection", "STOPPED", details)


def start_monitor(folder):
    """Start or replace the process-wide watcher without blocking the caller."""
    global _ACTIVE
    with _ACTIVE_LOCK:
        if _ACTIVE and _ACTIVE.running and _ACTIVE.folder == Path(folder).expanduser().resolve():
            return _ACTIVE
        if _ACTIVE and _ACTIVE.running:
            _ACTIVE.stop()
        _ACTIVE = FileMonitor(folder).start()
        return _ACTIVE


def stop_monitor():
    global _ACTIVE
    with _ACTIVE_LOCK:
        if _ACTIVE:
            _ACTIVE.stop()
            _ACTIVE = None


def get_active_monitor():
    with _ACTIVE_LOCK:
        return _ACTIVE if _ACTIVE and _ACTIVE.running else None


def is_monitoring_path(folder):
    monitor = get_active_monitor()
    if not monitor:
        return False
    try:
        Path(folder).resolve().relative_to(monitor.folder)
        return True
    except (ValueError, OSError):
        return False


if __name__ == "__main__":
    folder = DEMO_ROOT
    monitor = start_monitor(folder)
    print(f"CyberGuard is monitoring {monitor.folder}. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_monitor()
