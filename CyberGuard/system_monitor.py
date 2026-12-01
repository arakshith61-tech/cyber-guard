"""Read-only process, socket-metadata and Windows privacy checks."""

from datetime import datetime, timedelta, timezone
import platform
import subprocess
import threading
import time

try:
    import psutil
except ImportError:  # the dashboard can still explain this module is unavailable
    psutil = None

from database import add_event, add_monitoring_history, get_recent_events, set_module_status, utc_now

_monitor = None
_monitor_lock = threading.RLock()


def process_snapshot(limit=60):
    if psutil is None:
        return {"available": False, "reason": "Install psutil to read process metrics.", "processes": []}
    rows = []
    denied = 0
    try:
        for proc in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent", "status"]):
            try:
                item = proc.info
                mem = item.get("memory_info")
                rows.append({"name": item.get("name") or "(unknown)", "pid": int(item["pid"]),
                             "cpu_percent": round(float(item.get("cpu_percent") or 0), 1),
                             "memory_mb": round(mem.rss / (1024 * 1024), 1) if mem else 0,
                             "status": item.get("status") or "unknown"})
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                denied += 1
        rows.sort(key=lambda row: (row["cpu_percent"], row["memory_mb"]), reverse=True)
        return {"available": True, "reason": f"Read-only process snapshot; {denied} protected process(es) were skipped.",
                "processes": rows[:max(1, min(int(limit), 250))]}
    except (OSError, RuntimeError) as exc:
        return {"available": False, "reason": f"Process metrics unavailable: {exc}", "processes": []}


def network_snapshot(limit=100):
    if psutil is None:
        return {"available": False, "reason": "Install psutil to read connection metadata.", "connections": []}
    try:
        connections = psutil.net_connections(kind="inet")
        rows = []
        for item in connections:
            try:
                proc_name = psutil.Process(item.pid).name() if item.pid else "(system/unknown)"
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                proc_name = "(protected/unknown)"
            local = getattr(item, "laddr", None)
            remote = getattr(item, "raddr", None)
            rows.append({"protocol": "TCP" if item.type == 1 else "UDP",
                         "status": item.status or "BOUND",
                         "local": f"{local.ip}:{local.port}" if local else "—",
                         "remote": f"{remote.ip}:{remote.port}" if remote else "—",
                         "pid": item.pid or "—", "process": proc_name})
        rows.sort(key=lambda row: (row["status"] != "ESTABLISHED", row["protocol"], str(row["pid"])))
        return {"available": True, "reason": f"Read-only socket metadata; {len(rows)} connection(s). Message contents are never inspected.",
                "connections": rows[:max(1, min(int(limit), 500))], "total": len(rows)}
    except (psutil.AccessDenied, PermissionError):
        return {"available": False, "reason": "Windows denied the full socket list. Run CyberGuard with standard user rights and inspect supported connections only; no packet capture is used.", "connections": []}
    except (OSError, RuntimeError) as exc:
        return {"available": False, "reason": f"Connection metadata unavailable: {exc}", "connections": []}


def check_privacy_permissions():
    """Read Windows permission registry values only; this does not query device use."""
    if platform.system() != "Windows":
        result = {"available": False, "camera": "Unsupported on this platform", "microphone": "Unsupported on this platform",
                  "note": "This check reports permission settings only, never whether a device is currently active."}
        set_module_status("Privacy Monitor", "UNAVAILABLE", result["note"], False)
        add_monitoring_history("Privacy Monitor", "CHECKED", result["note"])
        return result

    root = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
    results = {}
    for device, key in (("camera", "webcam"), ("microphone", "microphone")):
        try:
            response = subprocess.run(["reg.exe", "query", f"{root}\\{key}", "/v", "Value"],
                                      capture_output=True, text=True, timeout=5, check=False)
            if response.returncode != 0:
                value = "Not configured or unavailable"
            else:
                text = response.stdout.lower()
                value = "Allowed" if "allow" in text else "Denied" if "deny" in text else "Setting not reported"
            results[device] = value
        except (OSError, subprocess.TimeoutExpired) as exc:
            results[device] = f"Check unavailable: {exc}"
    results["available"] = True
    results["note"] = "Windows permission setting only; this does not indicate current camera or microphone use."
    summary = f"Camera: {results['camera']}; microphone: {results['microphone']}. Permission settings only, not usage."
    set_module_status("Privacy Monitor", "CHECK COMPLETE", summary, True)
    add_monitoring_history("Privacy Monitor", "CHECKED", summary)
    return results


def analyze_file_event_rate(events, now=None):
    """Apply the behavior monitor's existing one-minute vs prior-hour rule."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    stamps = []
    for event in events:
        if str(event[2]).upper() not in {"CREATED", "MODIFIED", "DELETED", "RENAMED"}:
            continue
        try:
            stamp = datetime.fromisoformat(str(event[1]).replace("Z", "+00:00"))
            stamp = stamp.replace(tzinfo=timezone.utc) if stamp.tzinfo is None else stamp.astimezone(timezone.utc)
        except (TypeError, ValueError):
            continue
        if now - timedelta(hours=1) <= stamp <= now:
            stamps.append(stamp)
    recent = sum(stamp >= now - timedelta(minutes=1) for stamp in stamps)
    prior = sum(stamp < now - timedelta(minutes=1) for stamp in stamps)
    baseline = prior / 59
    unusual = recent >= 10 and recent > max(8, baseline * 3)
    return {"available": True, "events_last_minute": recent,
            "prior_hour_baseline_per_minute": round(baseline, 2),
            "unusual": unusual,
            "status": "UNUSUAL ACTIVITY RATE" if unusual else "ANALYZING AGGREGATE EVENTS"}


class SystemMonitor:
    """One daemon sampler, with thresholds and cooldowns to avoid duplicate alerts."""
    def __init__(self, interval=15):
        self.interval = max(5, int(interval))
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, name="cyberguard-system-monitor", daemon=True)
        self._last_alert = {}
        self._network_baseline = None
        self._high_counts = {}
        self._behavior_last_alert = 0.0

    @property
    def running(self):
        return self.thread.is_alive()

    def start(self):
        if psutil is None:
            raise RuntimeError("System monitoring requires psutil. Install the requirements first.")
        # Prime CPU counters; the first process/system sample is always zero.
        psutil.cpu_percent(interval=None)
        for proc in psutil.process_iter():
            try:
                proc.cpu_percent(interval=None)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                pass
        set_module_status("Process Monitor", "MONITORING", "Read-only process resource sampling every 15 seconds.", True)
        set_module_status("Network Monitor", "MONITORING", "Read-only socket metadata sampling; no traffic contents are inspected.", True)
        add_monitoring_history("Process Monitor", "STARTED", f"Read-only sample interval: {self.interval}s")
        add_monitoring_history("Network Monitor", "STARTED", "Read-only connection metadata monitoring started")
        self.thread.start()
        return self

    def stop(self):
        self.stop_event.set()
        if self.thread.is_alive():
            self.thread.join(timeout=self.interval + 2)
        for module in ("Process Monitor", "Network Monitor"):
            set_module_status(module, "STOPPED", "Background resource/connection sampling stopped.", True)
            add_monitoring_history(module, "STOPPED", "Background monitoring stopped")

    def _emit_once(self, key, event_type, message, severity, module):
        now = time.monotonic()
        if now - self._last_alert.get(key, 0) < 600:
            return
        self._last_alert[key] = now
        add_event(event_type=event_type, risk_level=severity, message=message, source="LIVE", module=module)

    def _sample_processes(self):
        snapshot = process_snapshot(limit=250)
        if not snapshot["available"]:
            set_module_status("Process Monitor", "LIMITED", snapshot["reason"], False)
            return
        set_module_status("Process Monitor", "MONITORING", f"Read {len(snapshot['processes'])} visible processes; sampling is read-only.", True)
        for proc in snapshot["processes"]:
            pid = proc["pid"]
            high_cpu = proc["cpu_percent"] >= 85
            try:
                memory_pct = proc["memory_mb"] / max(psutil.virtual_memory().total / (1024 * 1024), 1) * 100
            except (OSError, AttributeError):
                memory_pct = 0
            high_mem = memory_pct >= 25
            self._high_counts[pid] = self._high_counts.get(pid, 0) + 1 if high_cpu or high_mem else 0
            if self._high_counts[pid] >= 2:
                reason = "CPU" if high_cpu else "memory"
                detail = f"{proc['name']} (PID {pid}) repeatedly showed high {reason} use: CPU {proc['cpu_percent']}%, memory {proc['memory_mb']} MB. Review manually."
                self._emit_once(f"proc:{pid}:{reason}", "PROCESS_RESOURCE_SPIKE", detail, "MEDIUM", "Process Monitor")
        live_pids = {p["pid"] for p in snapshot["processes"]}
        self._high_counts = {pid: count for pid, count in self._high_counts.items() if pid in live_pids}

    def _sample_network(self):
        snapshot = network_snapshot(limit=500)
        if not snapshot["available"]:
            set_module_status("Network Monitor", "LIMITED", snapshot["reason"], False)
            return
        total = snapshot["total"]
        established = sum(row["status"] == "ESTABLISHED" for row in snapshot["connections"])
        set_module_status("Network Monitor", "MONITORING", f"Read-only metadata: {total} sockets, {established} established. Payloads are not read.", True)
        if self._network_baseline is None:
            self._network_baseline = total
        elif total >= max(150, self._network_baseline * 2.5) and total - self._network_baseline >= 50:
            detail = f"Socket count is {total}, compared with the initial sample of {self._network_baseline}. Review connection activity; no traffic contents were inspected."
            self._emit_once("network:count-spike", "NETWORK_CONNECTION_SPIKE", detail, "MEDIUM", "Network Monitor")

    def _sample_behavior(self):
        events = get_recent_events(2000)
        result = analyze_file_event_rate(events)
        recent = result["events_last_minute"]
        baseline = result["prior_hour_baseline_per_minute"]
        unusual = result["unusual"]
        state = result["status"]
        set_module_status("Behavior Monitor", state,
                          f"{recent} file events in the last minute; prior-hour baseline {baseline:.2f}/min. No keyboard input is captured.", True)
        if unusual and time.monotonic() - self._behavior_last_alert >= 600:
            self._behavior_last_alert = time.monotonic()
            add_event(event_type="BEHAVIOR_ACTIVITY_SPIKE", risk_level="MEDIUM",
                      message=f"Unusual aggregate file activity rate: {recent} operations in one minute versus {baseline:.2f}/min baseline. Review manually.",
                      source="LIVE", module="Behavior Monitor")

    def _run(self):
        while not self.stop_event.is_set():
            try:
                self._sample_processes()
                self._sample_network()
                self._sample_behavior()
            except Exception as exc:
                set_module_status("System Monitoring", "ERROR", f"Read-only sampler error: {exc}", False)
            self.stop_event.wait(self.interval)


def start_system_monitor():
    global _monitor
    with _monitor_lock:
        if _monitor and _monitor.running:
            return _monitor
        _monitor = SystemMonitor().start()
        return _monitor


def stop_system_monitor():
    global _monitor
    with _monitor_lock:
        if _monitor:
            _monitor.stop()
            _monitor = None


def is_system_monitoring():
    with _monitor_lock:
        return bool(_monitor and _monitor.running)
