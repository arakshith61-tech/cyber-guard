"""Managed, repeatable and filesystem-isolated CyberGuard live demonstrations."""

from collections import Counter
from collections.abc import MutableMapping
from contextlib import contextmanager
from copy import deepcopy
import contextvars
from datetime import datetime, timezone
import csv
import io
import json
from pathlib import Path
import re
import shutil
import threading
import time
import uuid

from ai_engine import AIAnomalyEngine, REFERENCE_BASELINE
from database import (get_demo_event_records, get_recent_events,
                      get_recent_event_records, get_recent_demo_sessions,
                      save_demo_session, utc_now)
from feature_engine import extract_features, extract_training_windows
from file_monitor import DEMO_ROOT, FileMonitor, get_active_monitor, is_monitoring_path
from risk_engine import assess_risk
from system_monitor import (analyze_file_event_rate, check_privacy_permissions,
                            network_snapshot, process_snapshot)

SESSION_ROOT = (DEMO_ROOT / "live_sessions").resolve()
STAGES = (
    "Initializing demonstration", "Creating isolated test environment",
    "Generating normal activity", "Detecting file activity",
    "Simulating unusual behavior", "AI analysis", "Risk assessment",
    "Security alert review", "Generating final report",
)
_LOCK = threading.RLock()
_LOCAL_OWNER = "local"
_OWNER = contextvars.ContextVar("cyberguard_demo_owner", default=_LOCAL_OWNER)
_STATES = {}


def _new_state():
    return {"session_id": None, "status": "IDLE", "stage": "Ready", "progress": 0,
            "timeline": [], "report": None, "thread": None, "cancel": None,
            "folder": None, "owned_monitor": None}


@contextmanager
def _owner_scope(owner_id=None):
    if owner_id is None:
        yield
        return
    owner_id = str(owner_id)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", owner_id):
        raise ValueError("Invalid demonstration owner")
    token = _OWNER.set(owner_id)
    try:
        yield
    finally:
        _OWNER.reset(token)


class _OwnerState(MutableMapping):
    """Route legacy state operations to the calling Streamlit visitor's state."""

    def _state(self):
        with _LOCK:
            return _STATES.setdefault(_OWNER.get(), _new_state())

    def __getitem__(self, key):
        return self._state()[key]

    def __setitem__(self, key, value):
        self._state()[key] = value

    def __delitem__(self, key):
        del self._state()[key]

    def __iter__(self):
        return iter(tuple(self._state()))

    def __len__(self):
        return len(self._state())


_STATE = _OwnerState()
_DEMO_WATCHER_LOCK = threading.RLock()
_DEMO_WATCHER = None
_DEMO_WATCHER_USERS = 0


def _stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _snapshot(owner_id=None):
    with _owner_scope(owner_id), _LOCK:
        return {k: deepcopy(v) if k in {"timeline", "report", "metrics"} else v
                for k, v in _STATE.items() if k not in {"thread", "cancel", "owned_monitor"}}


def get_demo_status(owner_id=None):
    return _snapshot(owner_id)


def get_demo_history(limit=10, owner_id=None):
    with _owner_scope(owner_id):
        return get_recent_demo_sessions(limit, owner_id=_OWNER.get())


def _safe_session_folder(session_id):
    if not session_id or Path(str(session_id)).name != str(session_id) or not str(session_id).startswith("demo-"):
        return None
    expected = (SESSION_ROOT / str(session_id)).resolve()
    if expected.parent != SESSION_ROOT or not expected.is_relative_to(SESSION_ROOT):
        return None
    return expected


def get_live_file_activity(session_id, owner_id=None):
    """Read the real session folder plus its actual persisted watcher events."""
    with _owner_scope(owner_id):
        if _STATE.get("session_id") != session_id:
            return {"available": False, "session_id": session_id, "folder": "",
                    "files": [], "events": [], "content_changes": []}
        return _get_live_file_activity(session_id)


def _get_live_file_activity(session_id):
    folder = _safe_session_folder(session_id)
    if folder is None or not folder.is_dir():
        return {"available": False, "session_id": session_id, "folder": str(folder) if folder else "",
                "files": [], "events": [], "content_changes": []}

    with _LOCK:
        content_changes = deepcopy(_STATE.get("metrics", {}).get("content_changes", [])) if _STATE.get("session_id") == session_id else []
        if not content_changes:
            previous = get_recent_demo_sessions(100, owner_id=_OWNER.get())
            session = next((item for item in previous if item["session_id"] == session_id), None)
            if session:
                content_changes = deepcopy(session["report"].get("content_changes", []))

    events = get_demo_event_records(session_id, 10000)
    events_by_name = {}
    for event in events:
        raw_path = str(event[3] or "")
        parts = raw_path.split(" -> ")
        names = [Path(part).name for part in parts]
        for name in names:
            if name:
                events_by_name[name] = event

    files = []
    for path in sorted(folder.iterdir(), key=lambda p: p.name.lower()):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(folder):
                continue
            stat = path.stat(follow_symlinks=False)
            created_epoch = getattr(stat, "st_birthtime", stat.st_ctime)
            created_at = datetime.fromtimestamp(created_epoch, timezone.utc).isoformat(timespec="seconds")
            modified_at = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(timespec="seconds")
            content = ""
            readable = path.suffix.lower() in {".txt", ".md", ".log", ".csv", ".json"}
            if readable and stat.st_size <= 8192:
                content = path.read_text(encoding="utf-8", errors="replace")
            event = events_by_name.get(path.name)
            kind = event[2] if event else "PENDING MONITOR EVENT"
            files.append({"name": path.name, "type": path.suffix.lstrip(".").upper() or "FILE",
                          "size_bytes": stat.st_size, "created_at": created_at,
                          "modified_at": modified_at, "last_event": kind,
                          "event_time": event[1] if event else None,
                          "content": content if readable else None})
        except (OSError, UnicodeError):
            continue

    event_rows = [{"id": row[0], "time": row[1], "event": row[2], "path": row[3],
                   "severity": row[4], "details": row[5], "source": row[6],
                   "session_id": row[8]} for row in events]
    return {"available": True, "session_id": session_id, "folder": str(folder),
            "files": files, "events": event_rows, "content_changes": content_changes}


def _append_content_change(session_id, operation, before_name, after_name, before, after):
    change = {"time": _stamp(), "operation": operation, "before_name": before_name,
              "after_name": after_name, "before": before, "after": after}
    with _LOCK:
        if _STATE.get("session_id") != session_id:
            return
        changes = _STATE.setdefault("metrics", {}).setdefault("content_changes", [])
        changes.append(change)
        del changes[:-60]


def _write_demo_file(session_id, path, content):
    if _STATE.get("session_id") != session_id:
        raise ValueError("Demo session is not owned by this visitor")
    folder = _safe_session_folder(session_id)
    target = path.resolve()
    if folder is None or not target.is_relative_to(folder) or target.parent != folder:
        raise ValueError("Demo file write escaped its isolated session directory")
    existed = path.exists()
    before = path.read_text(encoding="utf-8", errors="replace") if existed else "(file did not exist)"
    path.write_text(content, encoding="utf-8")
    after = path.read_text(encoding="utf-8", errors="replace")
    _append_content_change(session_id, "MODIFIED" if existed else "CREATED",
                           path.name if existed else "(new file)", path.name, before, after)


def _rename_demo_file(session_id, source, destination):
    if _STATE.get("session_id") != session_id:
        raise ValueError("Demo session is not owned by this visitor")
    folder = _safe_session_folder(session_id)
    if (folder is None or source.resolve().parent != folder
            or destination.resolve().parent != folder):
        raise ValueError("Demo file rename escaped its isolated session directory")
    before = source.read_text(encoding="utf-8", errors="replace")
    source.rename(destination)
    after = destination.read_text(encoding="utf-8", errors="replace")
    _append_content_change(session_id, "RENAMED", source.name, destination.name, before, after)


def _timeline(stage, detail, state="complete"):
    item = {"time": _stamp(), "stage": stage, "state": state, "detail": str(detail)}
    with _LOCK:
        _STATE["stage"] = stage
        _STATE["timeline"].append(item)
        _STATE["progress"] = min(99, int(len(_STATE["timeline"]) / len(STAGES) * 100))
        report = _make_report_locked()
        _persist_locked(report)


def _make_report_locked():
    sid = _STATE.get("session_id")
    return {
        "session_id": sid,
        "started_at": _STATE.get("started_at"),
        "completed_at": _STATE.get("completed_at"),
        "status": _STATE.get("status"),
        "stage": _STATE.get("stage"),
        "progress": _STATE.get("progress", 0),
        "timeline": list(_STATE.get("timeline", [])),
        **dict(_STATE.get("metrics", {})),
    }


def _persist_locked(report=None):
    if _STATE.get("session_id"):
        save_demo_session(_STATE["session_id"], _STATE["started_at"],
                          _STATE.get("completed_at"), _STATE["status"],
                          report or _make_report_locked(), owner_id=_OWNER.get())


def start_demo(owner_id=None, collect_host_snapshots=True):
    with _owner_scope(owner_id):
        return _start_demo(bool(collect_host_snapshots))


def _start_demo(collect_host_snapshots):
    """Start one background session; return immediately for Streamlit responsiveness."""
    with _LOCK:
        thread = _STATE.get("thread")
        if thread and thread.is_alive():
            return {"ok": False, "message": "A live demonstration is already running.", "state": _snapshot()}
        sid = f"demo-{datetime.now().strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        folder = (SESSION_ROOT / sid).resolve()
        if not folder.is_relative_to(SESSION_ROOT):
            raise ValueError("Unsafe demo folder path")
        cancel = threading.Event()
        _STATE.update({"session_id": sid, "status": "RUNNING", "stage": STAGES[0],
                       "progress": 0, "timeline": [], "report": None, "started_at": _stamp(),
                       "completed_at": None, "metrics": {"session_folder": str(folder)}, "folder": folder,
                       "cancel": cancel, "owned_monitor": None, "thread": None})
        _persist_locked(_make_report_locked())
        owner_id = _OWNER.get()
        thread = threading.Thread(target=_run_demo, args=(sid, folder, cancel, owner_id, collect_host_snapshots),
                                  name=f"cyberguard-{sid}", daemon=True)
        _STATE["thread"] = thread
        thread.start()
        return {"ok": True, "session_id": sid, "message": "Live demonstration started."}


def stop_demo(timeout=8, owner_id=None):
    with _owner_scope(owner_id):
        return _stop_demo(timeout)


def _stop_demo(timeout=8):
    with _LOCK:
        cancel = _STATE.get("cancel")
        thread = _STATE.get("thread")
        if not thread or not thread.is_alive():
            return get_demo_status()
        if cancel:
            cancel.set()
    if thread and thread is not threading.current_thread():
        thread.join(timeout=max(0.1, timeout))
    return get_demo_status()


def _wait(cancel, duration):
    return cancel.wait(duration)


def _events(sid):
    return get_demo_event_records(sid, 10000)


def _wait_for_events(sid, minimum, cancel, timeout=5):
    deadline = time.monotonic() + timeout
    rows = _events(sid)
    while len(rows) < minimum and time.monotonic() < deadline and not cancel.is_set():
        time.sleep(0.1)
        rows = _events(sid)
    return rows


def _ensure_demo_watcher():
    global _DEMO_WATCHER, _DEMO_WATCHER_USERS
    SESSION_ROOT.mkdir(parents=True, exist_ok=True)
    if is_monitoring_path(SESSION_ROOT):
        return None, "Existing file monitor already covers the isolated demo folder"
    # Share one observer across concurrent visitor sessions so it records each OS change once.
    with _DEMO_WATCHER_LOCK:
        if _DEMO_WATCHER and _DEMO_WATCHER.running:
            _DEMO_WATCHER_USERS += 1
            return _DEMO_WATCHER, "Shared the dedicated observer for concurrent isolated demo sessions"
        watcher = FileMonitor(DEMO_ROOT, manage_status=False).start()
        _DEMO_WATCHER = watcher
        _DEMO_WATCHER_USERS = 1
        return watcher, "Started a dedicated observer for the isolated demo folder"


def _release_demo_watcher(watcher):
    global _DEMO_WATCHER, _DEMO_WATCHER_USERS
    if watcher is None:
        return
    with _DEMO_WATCHER_LOCK:
        if watcher is not _DEMO_WATCHER:
            return
        _DEMO_WATCHER_USERS = max(0, _DEMO_WATCHER_USERS - 1)
        if _DEMO_WATCHER_USERS == 0:
            watcher.stop()
            _DEMO_WATCHER = None


def _run_demo(session_id, folder, cancel, owner_id, collect_host_snapshots):
    with _owner_scope(owner_id):
        return _run_demo_session(session_id, folder, cancel, collect_host_snapshots)


def _run_demo_session(session_id, folder, cancel, collect_host_snapshots):
    watcher = None
    file_count = 0
    operation_count = 0
    ai_result = None
    risk_before = None
    risk_after = None
    process_result = {"available": False, "reason": "Not checked"}
    network_result = {"available": False, "reason": "Not checked"}
    privacy_result = {"available": False, "note": "Not checked"}
    normal_events = []
    unusual_start_id = 0
    try:
        _timeline(STAGES[0], f"Session {session_id}; file and device actions are limited to this demo.")
        if cancel.is_set():
            return
        baseline_events = get_recent_events(2000) if collect_host_snapshots else []
        risk_before = assess_risk(baseline_events, persist=False)
        _timeline(STAGES[1], "Preparing a unique folder under demo_environment/test_files/live_sessions.", "running")
        folder.mkdir(parents=True, exist_ok=False)
        watcher, watcher_note = _ensure_demo_watcher()
        with _LOCK:
            _STATE["owned_monitor"] = watcher
        time.sleep(0.25)  # Allow watchdog to attach before the first file is created.
        _timeline(STAGES[1], watcher_note)
        if cancel.is_set():
            return

        _timeline(STAGES[2], "Creating and reading four ordinary sample documents.", "running")
        samples = {
            "brief.txt": "CyberGuard classroom demo — harmless text sample.\n",
            "sample-report.md": "# Sample report\nNormal, low-rate file activity for demonstration.\n",
            "demo.log": "INFO demo environment ready\n",
            "sample-data.csv": "item,value\nalpha,1\nbeta,2\n",
        }
        paths = []
        for filename, content in samples.items():
            if cancel.is_set():
                break
            path = folder / filename
            _write_demo_file(session_id, path, content)
            paths.append(path)
            file_count += 1
            operation_count += 1
            _wait(cancel, 0.18)
        for path in paths:
            if cancel.is_set():
                break
            _ = path.read_text(encoding="utf-8")  # Reading is an operation, but OS file watchers do not report reads.
            operation_count += 1
        if paths and not cancel.is_set():
            _write_demo_file(session_id, paths[0], samples["brief.txt"] + "Ordinary sample revision.\n")
            operation_count += 1
            renamed = folder / "brief-reviewed.txt"
            _rename_demo_file(session_id, paths[0], renamed)
            operation_count += 1
            paths[0] = renamed
        normal_events = _wait_for_events(session_id, 3, cancel)
        normal_records = len(normal_events)
        with _LOCK:
            _STATE["metrics"]["normal_activity"] = {
                "sample_files_created": file_count, "file_operations_including_reads": operation_count,
                "watcher_events": normal_records,
                "note": "Read operations are included in operation count but are not emitted by filesystem watchers.",
            }
        _timeline(STAGES[2], f"Created {file_count} sample files; watcher stored {normal_records} actual file events.")
        if cancel.is_set():
            return

        _timeline(STAGES[3], "Waiting for real file-monitor rows tagged with this demo session.", "running")
        if not normal_events:
            normal_events = _wait_for_events(session_id, 1, cancel, timeout=3)
        with _LOCK:
            _STATE["metrics"]["watcher_attached"] = bool(normal_events)
        _timeline(STAGES[3], f"Observed {len(normal_events)} persisted watcher event(s).")
        if cancel.is_set():
            return

        before_unusual = _events(session_id)
        unusual_start_id = before_unusual[-1][0] if before_unusual else 0
        _timeline(STAGES[4], "Running a brief burst of harmless create, edit and rename activity in this session folder.", "running")
        for index in range(12):
            if cancel.is_set():
                break
            path = folder / f"burst-{index:02d}.txt"
            _write_demo_file(session_id, path, f"Harmless synthetic sample {index}\n")
            file_count += 1
            operation_count += 1
            _wait(cancel, 0.20)
            _write_demo_file(session_id, path, f"Harmless synthetic sample {index}; revised once.\n")
            operation_count += 1
            _wait(cancel, 0.20)
            if index < 6:
                renamed = folder / f"burst-renamed-{index:02d}.txt"
                _rename_demo_file(session_id, path, renamed)
                operation_count += 1
            _wait(cancel, 0.20)
        all_events = _wait_for_events(session_id, max(10, len(before_unusual) + 10), cancel, timeout=5)
        unusual_rows = [row for row in all_events if row[0] > unusual_start_id]
        with _LOCK:
            _STATE["metrics"]["unusual_activity"] = {
                "file_operations": max(0, operation_count - _STATE["metrics"].get("normal_activity", {}).get("file_operations_including_reads", 0)),
                "watcher_events": len(unusual_rows),
                "note": "Synthetic file activity executed only in this session folder; counts below are monitor-observed rows.",
            }
        _timeline(STAGES[4], f"File monitor observed {len(unusual_rows)} event(s) during the burst.")
        if cancel.is_set():
            return

        _timeline(STAGES[5], "Running the local Isolation Forest on this session's watcher-derived feature vector.", "running")
        session_events = _events(session_id)
        features = extract_features(session_events)
        clean_windows = extract_training_windows(session_events)
        baseline_source = ("stored ordinary event windows" if clean_windows else
                           "bundled reference baseline (not enough clean stored windows yet)")
        engine = AIAnomalyEngine().train(clean_windows or REFERENCE_BASELINE, baseline_source=baseline_source)
        ai_result = engine.analyze(features)
        with _LOCK:
            _STATE["metrics"]["ai"] = {"prediction": ai_result["prediction"],
                "label": "UNUSUAL PATTERN · REVIEW" if ai_result["prediction"] == -1 else "WITHIN BASELINE",
                "anomaly_score": ai_result["anomaly_score"], "explanation": ai_result["explanation"],
                "features": dict(zip(ai_result["feature_names"], features)),
                "baseline_source": ai_result["baseline_source"],
                "insufficient_baseline": not bool(clean_windows)}
        _timeline(STAGES[5], f"Prediction {ai_result['prediction']} · score {ai_result['anomaly_score']:.4f}; {baseline_source}.")
        if cancel.is_set():
            return

        _timeline(STAGES[6], "Applying the existing risk engine to this session's detected rows.", "running")
        session_events = _events(session_id)
        risk_after = assess_risk(session_events, ai_result=ai_result, persist=True)
        with _LOCK:
            _STATE["metrics"]["risk"] = {"before": risk_before, "after": risk_after,
                                           "increase": risk_after["score"] - risk_before["score"],
                                           "reasons": risk_after["reasons"]}
        _timeline(STAGES[6], f"Risk {risk_before['score']}/100 → {risk_after['score']}/100 ({risk_after['status']}).")
        if cancel.is_set():
            return

        _timeline(STAGES[7], "Reviewing alerts emitted by the watcher; no alert is fabricated by the demo.", "running")
        session_events = _events(session_id)
        alerts = [row for row in session_events if row[2] == "SECURITY_ALERT"]
        with _LOCK:
            _STATE["metrics"]["alerts"] = [{"time": row[1], "severity": row[4], "details": row[5], "source": row[6]} for row in alerts]
        _timeline(STAGES[7], f"{len(alerts)} watcher-generated alert(s) in the session." if alerts else "No alert row was emitted; this result is reported without substituting a mock alert.")
        if cancel.is_set():
            return

        _timeline(STAGES[8], "Collecting live read-only process, socket metadata and supported privacy permission checks.", "running")
        if collect_host_snapshots:
            process_result = process_snapshot(limit=50)
            network_result = network_snapshot(limit=100)
            try:
                privacy_result = check_privacy_permissions()
            except Exception as exc:
                privacy_result = {"available": False, "note": f"Permission check unavailable: {exc}"}
        else:
            process_result = {"available": False, "reason": "Disabled in hosted demo; visitor devices are not inspected"}
            network_result = {"available": False, "reason": "Disabled in hosted demo; visitor devices are not inspected"}
            privacy_result = {"available": False, "note": "Disabled in hosted demo; visitor devices are not inspected"}
        session_events = _events(session_id)
        behavior_result = analyze_file_event_rate(session_events)
        event_types = Counter(row[2] for row in session_events)
        normal_count = _STATE.get("metrics", {}).get("normal_activity", {}).get("watcher_events", 0)
        unusual_count = _STATE.get("metrics", {}).get("unusual_activity", {}).get("watcher_events", 0)
        demonstrated = ["File Protection"] if session_events else []
        if ai_result:
            demonstrated.append("AI Analysis")
        if risk_after:
            demonstrated.append("Risk Assessment")
        if normal_count and unusual_count:
            demonstrated.append("Behavior Monitor (demo event-frequency comparison)")
        if process_result.get("available"):
            demonstrated.append("Process Monitor (read-only snapshot)")
        if network_result.get("available"):
            demonstrated.append("Network Monitor (read-only socket metadata)")
        if privacy_result.get("available"):
            demonstrated.append("Privacy Monitor (permission settings only)")
        modules = ["File Protection", "AI Analysis", "Risk Assessment", "Behavior Monitor", "Process Monitor", "Network Monitor", "Privacy Monitor"]
        not_verified = [name for name in modules if not any(name in item for item in demonstrated)]
        with _LOCK:
            _STATE["metrics"].update({
                "completed_at": _stamp(), "files_created": file_count,
                "file_operations_performed": operation_count,
                "watcher_events_detected": len(session_events),
                "event_counts_by_type": dict(event_types),
                "normal_vs_unusual": {"normal_watcher_events": normal_count,
                                      "unusual_watcher_events": unusual_count,
                                      "comparison": "Actual event rows from the normal and burst phases; demo-only."},
                "behavior_analysis": behavior_result,
                "process_snapshot": {"available": process_result.get("available"), "reason": process_result.get("reason"),
                                     "visible_process_count": len(process_result.get("processes", [])),
                                     "processes": process_result.get("processes", [])[:15]},
                "network_snapshot": {"available": network_result.get("available"), "reason": network_result.get("reason"),
                                     "connection_count": network_result.get("total", len(network_result.get("connections", []))),
                                     "connections": network_result.get("connections", [])[:15]},
                "privacy_permissions": privacy_result,
                "modules_demonstrated": demonstrated, "modules_not_verified": not_verified,
                "session_folder": str(folder),
                "limitations": ["Reads are not reported by the file-system watcher.",
                    "AI uses the bundled reference baseline because demo events are not valid clean training data." if not clean_windows else "AI baseline came from stored ordinary activity windows.",
                    ("Host process/socket and privacy snapshots were disabled for this hosted session; visitor devices are never inspected." if not collect_host_snapshots else "Process/socket access depends on operating-system permissions."),
                    "Privacy values indicate permission settings, not active camera or microphone use.",
                    "Any anomaly or alert is a review signal, not proof of malware."],
            })
        _timeline(STAGES[8], "Session report saved. Sample files remain in the isolated folder until Reset Demo.")
        with _LOCK:
            _STATE["status"] = "COMPLETE"
            _STATE["progress"] = 100
            _STATE["completed_at"] = _stamp()
            _STATE["report"] = _make_report_locked()
            _persist_locked(_STATE["report"])
    except Exception as exc:
        with _LOCK:
            _STATE["status"] = "ERROR"
            _STATE["completed_at"] = _stamp()
            _STATE["metrics"]["error"] = f"{type(exc).__name__}: {exc}"
            _STATE["report"] = _make_report_locked()
            _persist_locked(_STATE["report"])
        _timeline("Demonstration error", str(exc), "error")
    finally:
        _release_demo_watcher(watcher)
        with _LOCK:
            _STATE["owned_monitor"] = None
            if _STATE.get("cancel") is cancel and cancel.is_set() and _STATE["status"] == "RUNNING":
                _STATE["status"] = "STOPPED"
                _STATE["completed_at"] = _stamp()
                _STATE["metrics"]["stopped_early"] = True
                _STATE["report"] = _make_report_locked()
                _persist_locked(_STATE["report"])


def reset_demo(owner_id=None):
    with _owner_scope(owner_id):
        return _reset_demo()


def _reset_demo():
    """Stop this demo and remove only its uniquely named session directory."""
    stop_demo()
    with _LOCK:
        thread = _STATE.get("thread")
        if thread and thread.is_alive():
            raise RuntimeError("The demonstration is still stopping; wait a moment before resetting.")
        cleanup_targets = []
        if _STATE.get("folder"):
            cleanup_targets.append((_STATE["session_id"], _STATE["folder"]))
        # Repeated sessions are all uniquely generated below SESSION_ROOT. Their reports
        # and event rows stay in SQLite while Reset removes only those generated folders.
        for previous in get_recent_demo_sessions(100, owner_id=_OWNER.get()):
            path = previous["report"].get("session_folder")
            if path:
                cleanup_targets.append((previous["session_id"], path))
        for sid, folder in cleanup_targets:
            target = Path(folder).resolve()
            if (target.parent != SESSION_ROOT or target.name != sid
                    or not sid.startswith("demo-") or not target.is_relative_to(SESSION_ROOT)):
                raise ValueError("Refusing to remove a path outside this demo session")
            if target.exists():
                shutil.rmtree(target)
        _STATE.update({"session_id": None, "status": "IDLE", "stage": "Ready",
                       "progress": 0, "timeline": [], "report": None, "folder": None,
                       "cancel": None, "thread": None, "owned_monitor": None,
                       "started_at": None, "completed_at": None, "metrics": {}})
    return {"ok": True, "message": "This demo session folder was removed; its report and database event history were retained."}


def report_csv(report):
    """Create a compact CSV containing report metrics and the observed event breakdown."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("section", "item", "value"))
    for key, value in report.items():
        if key in {"timeline", "event_counts_by_type", "modules_demonstrated", "modules_not_verified", "alerts", "limitations"}:
            continue
        writer.writerow(("report", key, json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value))
    for event, count in report.get("event_counts_by_type", {}).items():
        writer.writerow(("observed events", event, count))
    for module in report.get("modules_demonstrated", []):
        writer.writerow(("modules demonstrated", module, "verified"))
    for module in report.get("modules_not_verified", []):
        writer.writerow(("modules not verified", module, "unavailable or not observed"))
    return output.getvalue()

