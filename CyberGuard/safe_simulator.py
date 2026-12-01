"""Harmless file-activity exercise isolated to a unique CyberGuard demo folder."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import tempfile
import time

from database import add_event
from file_monitor import DEMO_ROOT, is_monitoring_path

TEST_FOLDER = DEMO_ROOT


def _record(run_id, kind, path, index):
    add_event(timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
              event_type=kind, file_path=str(path), risk_level="LOW",
              message=f"Safe simulation: harmless test file {kind.lower()} operation",
              source="SIMULATION", module="File Protection",
              event_key=hashlib.sha256(f"{run_id}|{kind}|{index}|{path}".encode()).hexdigest())


def simulate_file_activity():
    """Create, edit, rename and remove only files made in this run's temp folder."""
    DEMO_ROOT.mkdir(parents=True, exist_ok=True)
    run_id = f"demo-{time.time_ns()}"
    monitor_active = is_monitoring_path(DEMO_ROOT)
    operations = []
    with tempfile.TemporaryDirectory(prefix=".cyberguard_demo_", dir=DEMO_ROOT) as temp:
        folder = Path(temp)
        test_files = []
        for index in range(12):
            path = folder / f"sample-{index:02d}.txt"
            path.write_text(f"CyberGuard safe simulation sample {index}\n", encoding="utf-8")
            test_files.append(path)
            operations.append(("CREATED", path))
        for index, path in enumerate(test_files):
            path.write_text(f"Harmless synthetic content revision one: {index}\n", encoding="utf-8")
            path.write_text(f"Harmless synthetic content revision two: {index}\n", encoding="utf-8")
            operations.append(("MODIFIED", path))
        moved = folder / "renamed-sample.txt"
        test_files[0].rename(moved)
        operations.append(("RENAMED", f"{test_files[0]} -> {moved}"))
        for path in test_files[1:]:
            path.unlink(missing_ok=True)
            operations.append(("DELETED", path))
        moved.unlink(missing_ok=True)
        operations.append(("DELETED", moved))

        if not monitor_active:
            # The action really ran in the isolated temp folder, but without a watcher
            # its results are explicitly stored as simulation records.
            for index, (kind, path) in enumerate(operations):
                _record(run_id, kind, path, index)
            add_event(event_type="SECURITY_ALERT", risk_level="HIGH",
                      message="SIMULATION ONLY: rapid harmless file activity was exercised in the dedicated CyberGuard test folder.",
                      file_path=str(folder), source="SIMULATION", module="File Protection",
                      event_key=hashlib.sha256(f"{run_id}|alert".encode()).hexdigest())
        time.sleep(0.25)

    return {"ok": True, "source": "SIMULATION", "operation_count": len(operations),
            "watcher_active": monitor_active,
            "message": "Safe simulation completed. Only unique temporary files inside demo_environment/test_files were used and removed."}


if __name__ == "__main__":
    print(simulate_file_activity())
