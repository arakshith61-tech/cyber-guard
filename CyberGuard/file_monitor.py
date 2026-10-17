from pathlib import Path
from datetime import datetime
from collections import deque
import time

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from database import initialize_database, add_event


class FileActivityHandler(FileSystemEventHandler):

    def __init__(self):
        self.events = deque(maxlen=200)
        self.activity_times = deque(maxlen=100)

        self.suspicious_operations = {
            "MODIFIED",
            "DELETED",
            "RENAMED"
        }

    def record_event(self, event_type, path):

        now = datetime.now()
        timestamp = now.strftime("%Y-%m-%d %H:%M:%S")

        # Normal event information
        message = f"File {event_type.lower()}"

        # Save event into CyberGuard database
        add_event(
            timestamp=timestamp,
            event_type=event_type,
            file_path=str(path),
            risk_level="LOW",
            message=message
        )

        # Keep event in memory too
        event = {
            "time": timestamp,
            "type": event_type,
            "path": str(path)
        }

        self.events.append(event)

        # Show event in terminal for debugging
        print(
            f"[{timestamp}] "
            f"{event_type}: "
            f"{path}"
        )

        # Track suspicious operations
        if event_type in self.suspicious_operations:

            self.activity_times.append(now)
            self.check_for_mass_activity()

    def check_for_mass_activity(self):

        now = datetime.now()

        recent_activity = [
            event_time
            for event_time in self.activity_times
            if (now - event_time).total_seconds() <= 10
        ]

        activity_count = len(recent_activity)

        if activity_count >= 10:

            alert_message = (
                f"Mass file activity detected: "
                f"{activity_count} operations in 10 seconds"
            )

            # Save HIGH-RISK alert to database
            add_event(
                timestamp=now.strftime("%Y-%m-%d %H:%M:%S"),
                event_type="SECURITY_ALERT",
                file_path="",
                risk_level="HIGH",
                message=alert_message
            )

            print()
            print("🚨 SECURITY ALERT 🚨")
            print(alert_message)
            print("Risk level: HIGH")
            print()

            self.activity_times.clear()

    def on_created(self, event):

        if not event.is_directory:
            self.record_event(
                "CREATED",
                event.src_path
            )

    def on_modified(self, event):

        if not event.is_directory:
            self.record_event(
                "MODIFIED",
                event.src_path
            )

    def on_deleted(self, event):

        if not event.is_directory:
            self.record_event(
                "DELETED",
                event.src_path
            )

    def on_moved(self, event):

        if not event.is_directory:
            self.record_event(
                "RENAMED",
                f"{event.src_path} -> {event.dest_path}"
            )


def start_monitor(folder):

    folder = Path(folder)

    folder.mkdir(
        parents=True,
        exist_ok=True
    )

    # Make sure database and table exist
    initialize_database()

    handler = FileActivityHandler()

    observer = Observer()

    observer.schedule(
        handler,
        str(folder),
        recursive=True
    )

    observer.start()

    print()
    print("🛡️ CyberGuard File Monitor")
    print("---------------------------")
    print(f"Monitoring: {folder}")
    print()
    print("Events are now being saved to cyberguard.db")
    print("Press Ctrl+C to stop.")
    print()

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        print("\nStopping monitor...")

        observer.stop()
        observer.join()


if __name__ == "__main__":

    test_folder = (
        Path(__file__).parent
        / "demo_environment"
        / "test_files"
    )

    start_monitor(test_folder)