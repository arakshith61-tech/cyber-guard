import math
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import database
import demo_lab
import file_monitor
from ai_engine import AIAnomalyEngine
from feature_engine import extract_features, extract_training_windows
from file_monitor import FileActivityHandler, start_monitor, stop_monitor
from risk_engine import analyze_system, assess_risk
from safe_simulator import simulate_file_activity
from system_monitor import check_privacy_permissions, network_snapshot, process_snapshot


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cyberguard-test-")
        self.old_db_path = database.DATABASE_PATH
        database.DATABASE_PATH = Path(self.temp.name) / "test.db"
        database._SCHEMA_READY.discard(str(database.DATABASE_PATH.resolve()))
        database.initialize_database()

    def tearDown(self):
        stop_monitor()
        database.DATABASE_PATH = self.old_db_path
        self.temp.cleanup()

    def test_database_persistence_and_duplicate_suppression(self):
        key = "test-event-1"
        database.add_event(event_type="CREATED", file_path="sample.txt", source="LIVE", event_key=key)
        database.add_event(event_type="CREATED", file_path="sample.txt", source="LIVE", event_key=key)
        records = database.get_recent_event_records(20)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][6], "LIVE")
        self.assertEqual(records[0][7], "File Protection")
        self.assertEqual(database.get_event_count(), 1)

    def test_old_schema_migrates_and_keeps_rows(self):
        legacy = Path(self.temp.name) / "legacy.db"
        conn = sqlite3.connect(legacy)
        try:
            conn.execute("CREATE TABLE security_events(id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, event_type TEXT NOT NULL, file_path TEXT, risk_level TEXT, message TEXT)")
            conn.execute("INSERT INTO security_events(timestamp,event_type,file_path,risk_level,message) VALUES(?,?,?,?,?)",
                         ("2026-01-01 00:00:00", "MODIFIED", "old.txt", "LOW", "legacy row"))
            conn.commit()
        finally:
            conn.close()
        key = str(legacy.resolve())
        database._SCHEMA_READY.discard(key)
        with patch.object(database, "DATABASE_PATH", legacy):
            database.initialize_database()
            row = database.get_recent_event_records(10)[0]
        self.assertEqual(row[2], "MODIFIED")
        self.assertEqual(row[6], "HISTORICAL")
        self.assertEqual(row[7], "File Protection")

    def test_real_file_create_modify_rename_delete_events(self):
        folder = Path(self.temp.name) / "watched"
        folder.mkdir()
        start_monitor(folder)
        try:
            first = folder / "one.txt"
            first.write_text("one", encoding="utf-8")
            time.sleep(0.15)
            first.write_text("two", encoding="utf-8")
            renamed = folder / "renamed.txt"
            first.rename(renamed)
            renamed.unlink()
            deadline = time.time() + 6
            kinds = set()
            while time.time() < deadline:
                kinds = {row[2] for row in database.get_recent_events(100, module="File Protection")}
                if {"CREATED", "MODIFIED", "RENAMED", "DELETED"}.issubset(kinds):
                    break
                time.sleep(0.1)
            self.assertTrue({"CREATED", "MODIFIED", "RENAMED", "DELETED"}.issubset(kinds), kinds)
        finally:
            stop_monitor()

    def test_mass_activity_rule_records_high_severity_alert(self):
        handler = FileActivityHandler(Path(self.temp.name))
        for index in range(10):
            handler.record_event("MODIFIED", Path(self.temp.name) / f"sample-{index}.txt")
        events = database.get_recent_events(30)
        self.assertTrue(any(row[2] == "SECURITY_ALERT" and row[4] == "HIGH" for row in events))

    def test_safe_simulation_records_simulated_source_and_cleans_up(self):
        sandbox = Path(self.temp.name) / "demo"
        sandbox.mkdir()
        with patch("safe_simulator.DEMO_ROOT", sandbox):
            result = simulate_file_activity()
        self.assertEqual(result["source"], "SIMULATION")
        self.assertGreaterEqual(result["operation_count"], 30)
        self.assertEqual(list(sandbox.iterdir()), [])
        rows = database.get_recent_event_records(100)
        self.assertTrue(rows)
        self.assertTrue(all(row[6] == "SIMULATION" for row in rows))
        self.assertTrue(any(row[2] == "SECURITY_ALERT" for row in rows))

    def test_features_only_use_recent_activity_and_ai_scores(self):
        old = (1, (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(), "MODIFIED", "a", "LOW", "old", "LIVE", "File Protection")
        self.assertEqual(extract_features([old])[0], 0)
        now = datetime.now(timezone.utc)
        events = [(i, (now - timedelta(seconds=i)).isoformat(), "MODIFIED", f"{i}.txt", "LOW", "test", "LIVE", "File Protection") for i in range(12)]
        features = extract_features(events, now=now)
        self.assertEqual(features[0], 12)
        self.assertEqual(features[1], 12)
        self.assertEqual(len(extract_training_windows(events)), 0)
        engine = AIAnomalyEngine().train()
        normal = engine.analyze([0, 0, 0, 0, 0, 0, 0, 0.0])
        unusual = engine.analyze([300, 220, 40, 25, 15, 3, 3, 60.0])
        self.assertIn(normal["prediction"], (-1, 1))
        self.assertEqual(unusual["prediction"], -1)
        self.assertTrue(math.isfinite(unusual["anomaly_score"]))
        self.assertTrue(unusual["explanation"])

    def test_risk_is_recent_explainable_and_persisted(self):
        now = datetime.now(timezone.utc)
        stale = (1, (now - timedelta(days=1)).isoformat(), "SECURITY_ALERT", "", "CRITICAL", "old alert")
        normal = assess_risk([stale], persist=False, now=now)
        self.assertEqual(normal["score"], 0)
        current = (2, now.isoformat(), "SECURITY_ALERT", "folder", "HIGH", "recent alert")
        assessed = assess_risk([current], {"prediction": -1}, now=now)
        self.assertEqual(assessed["score"], 65)
        self.assertEqual(assessed["status"], "HIGH")
        with database.get_connection() as conn:
            saved = conn.execute("SELECT score,status FROM risk_assessments").fetchone()
        self.assertEqual(saved, (65, "HIGH"))

    def test_demo_risk_stays_scoped_to_its_report(self):
        database.add_event(event_type="SECURITY_ALERT", risk_level="HIGH",
                           message="Demo-only alert", source="SIMULATION",
                           module="File Protection", demo_session_id="demo-test")
        self.assertEqual(analyze_system()["score"], 0)
        self.assertEqual(analyze_system(include_simulation=True)["score"], 55)

    def test_read_only_system_and_privacy_checks(self):
        processes = process_snapshot()
        connections = network_snapshot()
        self.assertIn("available", processes)
        self.assertIn("processes", processes)
        self.assertIn("available", connections)
        self.assertIn("connections", connections)
        privacy = check_privacy_permissions()
        self.assertIn("available", privacy)
        self.assertIn("note", privacy)
        history = database.get_monitoring_history(10, "Privacy Monitor")
        self.assertTrue(history)

    def test_live_demo_uses_watcher_ai_risk_cleanup_and_repeats(self):
        demo_root = Path(self.temp.name) / "demo_root"
        sessions_root = demo_root / "live_sessions"
        old_demo_root, old_sessions_root = demo_lab.DEMO_ROOT, demo_lab.SESSION_ROOT
        old_monitor_root = file_monitor.DEMO_ROOT
        demo_lab.DEMO_ROOT = demo_root
        demo_lab.SESSION_ROOT = sessions_root
        file_monitor.DEMO_ROOT = demo_root
        try:
            for run_number in range(2):
                started = demo_lab.start_demo()
                self.assertTrue(started["ok"], started)
                deadline = time.time() + 45
                state = demo_lab.get_demo_status()
                while time.time() < deadline and state["status"] == "RUNNING":
                    time.sleep(0.15)
                    state = demo_lab.get_demo_status()
                self.assertEqual(state["status"], "COMPLETE", state)
                report = state["report"]
                self.assertEqual(report["session_id"], started["session_id"])
                self.assertGreaterEqual(report["files_created"], 10)
                self.assertGreater(report["watcher_events_detected"], 0)
                self.assertTrue(report.get("ai", {}).get("prediction") in (-1, 1))
                self.assertIsNotNone(report.get("risk", {}).get("after"))
                self.assertTrue(report.get("behavior_analysis", {}).get("unusual"))
                self.assertTrue(report.get("alerts"))
                records = database.get_demo_event_records(started["session_id"], 1000)
                self.assertTrue(records)
                self.assertTrue(all(row[6] == "SIMULATION" for row in records))
                self.assertTrue(all(row[8] == started["session_id"] for row in records))
                file_view = demo_lab.get_live_file_activity(started["session_id"])
                self.assertTrue(file_view["available"])
                self.assertTrue(any(item["name"] == "sample-report.md" for item in file_view["files"]))
                self.assertTrue(any(item["content"] and "Sample report" in item["content"] for item in file_view["files"]))
                self.assertTrue(any(row["event"] == "RENAMED" and " -> " in row["path"] for row in file_view["events"]))
                self.assertTrue(any(change["operation"] == "MODIFIED" and change["before"] != change["after"] for change in file_view["content_changes"]))
                self.assertTrue(Path(report["session_folder"]).is_dir())
                demo_lab.reset_demo()
                self.assertFalse(Path(report["session_folder"]).exists())
                stored = database.get_demo_session(started["session_id"])
                self.assertIsNotNone(stored)
                self.assertGreater(len(database.get_demo_event_records(started["session_id"], 1000)), 0)
        finally:
            if demo_lab.get_demo_status().get("session_id"):
                demo_lab.stop_demo(timeout=10)
                demo_lab.reset_demo()
            demo_lab.DEMO_ROOT = old_demo_root
            demo_lab.SESSION_ROOT = old_sessions_root
            file_monitor.DEMO_ROOT = old_monitor_root

    def test_demo_files_and_reports_are_scoped_to_visitor_owner(self):
        demo_root = Path(self.temp.name) / "owner_demo_root"
        sessions_root = demo_root / "live_sessions"
        old_demo_root, old_sessions_root = demo_lab.DEMO_ROOT, demo_lab.SESSION_ROOT
        old_monitor_root = file_monitor.DEMO_ROOT
        owner_a, owner_b = "visitor-a", "visitor-b"
        demo_lab.DEMO_ROOT = demo_root
        demo_lab.SESSION_ROOT = sessions_root
        file_monitor.DEMO_ROOT = demo_root
        started = None
        try:
            started = demo_lab.start_demo(owner_a, collect_host_snapshots=False)
            self.assertTrue(started["ok"], started)
            folder = sessions_root / started["session_id"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not list(folder.glob("*.txt")):
                time.sleep(0.05)

            self.assertEqual(demo_lab.get_demo_status(owner_b)["status"], "IDLE")
            self.assertTrue(demo_lab.get_live_file_activity(started["session_id"], owner_a)["available"])
            self.assertFalse(demo_lab.get_live_file_activity(started["session_id"], owner_b)["available"])
            samples = list(folder.glob("*.txt"))
            self.assertTrue(samples, "the demo should create a real text sample")
            sample = samples[0]
            original_content = sample.read_text(encoding="utf-8")
            with demo_lab._owner_scope(owner_b):
                with self.assertRaises(ValueError):
                    demo_lab._write_demo_file(started["session_id"], sample, "visitor B must not edit visitor A's file")
            self.assertEqual(sample.read_text(encoding="utf-8"), original_content)
            demo_lab.reset_demo(owner_b)
            self.assertTrue(folder.exists(), "a different visitor's reset must not remove this session folder")
            self.assertTrue(any(row["session_id"] == started["session_id"]
                                for row in demo_lab.get_demo_history(10, owner_a)))
            self.assertFalse(any(row["session_id"] == started["session_id"]
                                 for row in demo_lab.get_demo_history(10, owner_b)))
        finally:
            if started and started.get("ok"):
                demo_lab.stop_demo(timeout=5, owner_id=owner_a)
                demo_lab.reset_demo(owner_a)
            demo_lab.DEMO_ROOT = old_demo_root
            demo_lab.SESSION_ROOT = old_sessions_root
            file_monitor.DEMO_ROOT = old_monitor_root


if __name__ == "__main__":
    unittest.main()
