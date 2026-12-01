"""Small, thread-safe SQLite persistence layer for CyberGuard."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading

_DATA_DIR = Path(os.environ.get("CYBERGUARD_DATA_DIR", Path(__file__).parent)).expanduser()
DATABASE_PATH = Path(os.environ.get("CYBERGUARD_DB_PATH", _DATA_DIR / "cyberguard.db")).expanduser()
_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY = set()


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    try:
        connection.execute("PRAGMA busy_timeout=10000")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _initialize_database():
    """Create current tables and safely add fields to older databases."""
    with get_connection() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_path TEXT,
                risk_level TEXT,
                message TEXT
            )
        """)
        columns = {row[1] for row in connection.execute("PRAGMA table_info(security_events)")}
        if "source" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN source TEXT NOT NULL DEFAULT 'HISTORICAL'")
        if "module" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN module TEXT NOT NULL DEFAULT 'System'")
        if "event_key" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN event_key TEXT")
        if "demo_session_id" not in columns:
            connection.execute("ALTER TABLE security_events ADD COLUMN demo_session_id TEXT")
        connection.execute("""
            UPDATE security_events SET module = CASE
                WHEN event_type IN ('CREATED','MODIFIED','DELETED','RENAMED','SECURITY_ALERT') THEN 'File Protection'
                WHEN event_type LIKE 'PROCESS%' THEN 'Process Monitor'
                WHEN event_type LIKE 'NETWORK%' THEN 'Network Monitor'
                WHEN event_type LIKE 'CAMERA%' OR event_type LIKE 'MICROPHONE%' THEN 'Privacy Monitor'
                ELSE module END
            WHERE module = 'System'
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_security_events_event_key
            ON security_events(event_key) WHERE event_key IS NOT NULL
        """)
        connection.executescript("""
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_security_events_module ON security_events(module);
            CREATE INDEX IF NOT EXISTS idx_security_events_demo_session ON security_events(demo_session_id);
            CREATE TABLE IF NOT EXISTS ai_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                signature TEXT NOT NULL UNIQUE,
                features_json TEXT NOT NULL,
                anomaly_score REAL NOT NULL,
                prediction INTEGER NOT NULL,
                explanation TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                signature TEXT NOT NULL UNIQUE,
                score INTEGER NOT NULL,
                status TEXT NOT NULL,
                reasons_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS module_status (
                module TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                details TEXT NOT NULL,
                available INTEGER NOT NULL,
                checked_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitoring_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                module TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS demo_sessions (
                session_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                status TEXT NOT NULL,
                report_json TEXT NOT NULL,
                owner_id TEXT NOT NULL DEFAULT 'local'
            );
        """)
        demo_columns = {row[1] for row in connection.execute("PRAGMA table_info(demo_sessions)")}
        if "owner_id" not in demo_columns:
            connection.execute("ALTER TABLE demo_sessions ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_demo_sessions_owner_started ON demo_sessions(owner_id, started_at)")


def initialize_database():
    path_key = str(DATABASE_PATH.resolve())
    if path_key in _SCHEMA_READY:
        return
    with _SCHEMA_LOCK:
        if path_key not in _SCHEMA_READY:
            _initialize_database()
            _SCHEMA_READY.add(path_key)


def add_event(timestamp=None, event_type="INFO", file_path="", risk_level="LOW", message="", source="LIVE", module=None, event_key=None, demo_session_id=None):
    initialize_database()
    module = module or _module_for_event(event_type)
    timestamp = timestamp or utc_now()
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT OR IGNORE INTO security_events
            (timestamp, event_type, file_path, risk_level, message, source, module, event_key, demo_session_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (str(timestamp), str(event_type), str(file_path or ""), str(risk_level or "INFO"),
              str(message or ""), str(source or "LIVE").upper(), str(module), event_key, demo_session_id))
        return cursor.lastrowid


def _module_for_event(event_type):
    if event_type in {"CREATED", "MODIFIED", "DELETED", "RENAMED", "SECURITY_ALERT"}:
        return "File Protection"
    if event_type.startswith("PROCESS"):
        return "Process Monitor"
    if event_type.startswith("NETWORK"):
        return "Network Monitor"
    if event_type.startswith("CAMERA") or event_type.startswith("MICROPHONE"):
        return "Privacy Monitor"
    return "System"


def get_recent_events(limit=50, module=None, source=None):
    initialize_database()
    limit = max(1, min(int(limit), 10000))
    clauses, params = [], []
    if module:
        clauses.append("module = ?")
        params.append(module)
    if source:
        clauses.append("source = ?")
        params.append(source.upper())
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with get_connection() as connection:
        return connection.execute(f"""
            SELECT id, timestamp, event_type, file_path, risk_level, message
            FROM security_events{where} ORDER BY id DESC LIMIT ?
        """, (*params, limit)).fetchall()


def get_recent_event_records(limit=100, module=None):
    """Extended rows for the UI: the original six columns plus source and module."""
    initialize_database()
    limit = max(1, min(int(limit), 10000))
    query = "SELECT id,timestamp,event_type,file_path,risk_level,message,source,module,demo_session_id FROM security_events"
    params = []
    if module:
        query += " WHERE module = ?"
        params.append(module)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_connection() as connection:
        return connection.execute(query, params).fetchall()


def get_event_count():
    initialize_database()
    with get_connection() as connection:
        return connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]


def get_demo_event_records(session_id, limit=5000):
    """Read only events tagged by the real file watcher for one live demo."""
    initialize_database()
    limit = max(1, min(int(limit), 20000))
    with get_connection() as connection:
        return connection.execute("""
            SELECT id,timestamp,event_type,file_path,risk_level,message,source,module,demo_session_id
            FROM security_events WHERE demo_session_id=? ORDER BY id ASC LIMIT ?
        """, (str(session_id), limit)).fetchall()


def save_demo_session(session_id, started_at, completed_at, status, report, owner_id="local"):
    initialize_database()
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO demo_sessions(session_id,started_at,completed_at,status,report_json,owner_id)
            VALUES(?,?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET
            completed_at=excluded.completed_at,status=excluded.status,report_json=excluded.report_json,
            owner_id=excluded.owner_id
        """, (str(session_id), str(started_at), completed_at, str(status), json.dumps(report, sort_keys=True), str(owner_id)))


def get_demo_session(session_id, owner_id="local"):
    initialize_database()
    with get_connection() as connection:
        row = connection.execute("SELECT session_id,started_at,completed_at,status,report_json FROM demo_sessions WHERE session_id=? AND owner_id=?", (str(session_id), str(owner_id))).fetchone()
    if not row:
        return None
    return {"session_id": row[0], "started_at": row[1], "completed_at": row[2], "status": row[3], "report": json.loads(row[4])}


def get_recent_demo_sessions(limit=10, owner_id="local"):
    initialize_database()
    limit = max(1, min(int(limit), 100))
    with get_connection() as connection:
        rows = connection.execute("SELECT session_id,started_at,completed_at,status,report_json FROM demo_sessions WHERE owner_id=? ORDER BY started_at DESC LIMIT ?", (str(owner_id), limit)).fetchall()
    return [{"session_id": r[0], "started_at": r[1], "completed_at": r[2], "status": r[3], "report": json.loads(r[4])} for r in rows]


def set_module_status(module, status, details="", available=True):
    initialize_database()
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO module_status(module,status,details,available,checked_at) VALUES(?,?,?,?,?)
            ON CONFLICT(module) DO UPDATE SET status=excluded.status, details=excluded.details,
                available=excluded.available, checked_at=excluded.checked_at
        """, (module, status, details, int(bool(available)), utc_now()))


def get_module_statuses():
    initialize_database()
    with get_connection() as connection:
        return {r[0]: {"status": r[1], "details": r[2], "available": bool(r[3]), "checked_at": r[4]}
                for r in connection.execute("SELECT module,status,details,available,checked_at FROM module_status")}


def add_monitoring_history(module, action, details=""):
    initialize_database()
    with get_connection() as connection:
        connection.execute("INSERT INTO monitoring_history(timestamp,module,action,details) VALUES(?,?,?,?)",
                           (utc_now(), module, action, details))


def get_monitoring_history(limit=50, module=None):
    initialize_database()
    limit = max(1, min(int(limit), 1000))
    query = "SELECT id,timestamp,module,action,details FROM monitoring_history"
    params = []
    if module:
        query += " WHERE module = ?"
        params.append(module)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_connection() as connection:
        return connection.execute(query, params).fetchall()


def save_ai_analysis(features, result):
    initialize_database()
    canonical = json.dumps({"features": features, "score": result["anomaly_score"],
                            "prediction": result["prediction"]}, sort_keys=True)
    signature = __import__("hashlib").sha256(canonical.encode()).hexdigest()
    with get_connection() as connection:
        connection.execute("""
            INSERT OR IGNORE INTO ai_analysis(timestamp,signature,features_json,anomaly_score,prediction,explanation)
            VALUES(?,?,?,?,?,?)
        """, (utc_now(), signature, json.dumps(features), float(result["anomaly_score"]),
              int(result["prediction"]), str(result.get("explanation", ""))))


def save_risk_assessment(result, event_signature):
    initialize_database()
    with get_connection() as connection:
        connection.execute("""
            INSERT OR IGNORE INTO risk_assessments(timestamp,signature,score,status,reasons_json)
            VALUES(?,?,?,?,?)
        """, (utc_now(), event_signature, int(result["score"]), result["status"], json.dumps(result["reasons"])))


if __name__ == "__main__":
    initialize_database()
    print(f"Database ready: {DATABASE_PATH}")
