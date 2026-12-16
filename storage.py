import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Storage:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with sqlite3.connect(path) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS results (
                uri TEXT PRIMARY KEY,
                protocol TEXT, address TEXT, port INTEGER,
                latency_ms REAL, speed_mbps REAL,
                ok INTEGER, error TEXT, checked_at TEXT
            )""")
            cols = [r[1] for r in c.execute("PRAGMA table_info(results)")]
            if "speed_mbps" not in cols:
                c.execute("ALTER TABLE results ADD COLUMN speed_mbps REAL")

    def save(self, uri, config, result):
        addr = config.get("address")
        port = config.get("port")
        with sqlite3.connect(self.path) as c:
            c.execute("""INSERT INTO results
                (uri, protocol, address, port, latency_ms, speed_mbps,
                 ok, error, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(uri) DO UPDATE SET
                  latency_ms=excluded.latency_ms,
                  speed_mbps=excluded.speed_mbps,
                  ok=excluded.ok, error=excluded.error,
                  checked_at=excluded.checked_at""",
                (uri, config["protocol"], addr,
                 int(port) if port else None,
                 result["latency_ms"], result.get("speed_mbps"),
                 1 if result["ok"] else 0, result["error"],
                 datetime.now(timezone.utc).isoformat()))
