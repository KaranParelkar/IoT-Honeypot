"""SQLite store: the only writer is the collector thread.

The API opens a read connection per request. Journal mode is WAL, so readers
never block the ingest path and a slow dashboard query cannot stall collection.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .parsers import Event
from .scoring import attacker_score, geolocate, severity_for

log = logging.getLogger(__name__)

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
DEFAULT_TAGS: tuple[str, ...] = ()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(path: Path) -> None:
    conn = connect(path)
    try:
        conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def serialize_event(row: sqlite3.Row) -> dict[str, Any]:
    """The exact shape frontend/src/lib/types.ts AttackEvent expects."""
    payload: dict[str, Any] = {
        "id": row["id"],
        "ts": row["ts"],
        "decoy": row["decoy"],
        "service": row["service"],
        "proto": row["proto"],
        "srcIp": row["src_ip"],
        "srcPort": row["src_port"],
        "dstPort": row["dst_port"],
        "type": row["event_type"],
        "severity": row["severity"],
        "score": row["score"],
        "message": row["message"],
        "country": row["country"],
    }
    for source, key in (("username", "username"), ("password", "password"), ("command", "command")):
        if row[source]:
            payload[key] = row[source]
    return payload


class Store:
    """Writer-side store. Not shared between threads."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = connect(self.path)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # -- ingest -------------------------------------------------------------
    def insert_event(self, evt: Event) -> dict[str, Any] | None:
        """Insert one normalized event. Returns None when it was already stored."""
        event_id = hashlib.sha1(f"{evt.decoy}|{evt.raw}".encode("utf-8", "replace")).hexdigest()
        epoch = evt.ts.timestamp()
        severity = severity_for(evt.score)
        country, asn = geolocate(evt.src_ip)

        with self._lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO events
                    (id, ts, ts_epoch, decoy, service, proto, src_ip, src_port, dst_port,
                     event_type, severity, score, message, country, asn,
                     username, password, command, session_id, raw)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    event_id,
                    _iso(epoch),
                    epoch,
                    evt.decoy,
                    evt.service,
                    evt.proto,
                    evt.src_ip,
                    evt.src_port,
                    evt.dst_port,
                    evt.event_type,
                    severity,
                    evt.score,
                    evt.message,
                    country,
                    asn,
                    evt.username,
                    evt.password,
                    evt.command,
                    evt.session_id,
                    evt.raw[:4000],
                ),
            )
            if cur.rowcount == 0:
                return None
            self._record_session(evt, epoch)
            self._record_iocs(evt, epoch, severity)
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()

        return serialize_event(row) if row is not None else None

    def _record_session(self, evt: Event, epoch: float) -> None:
        if not evt.session_id or evt.decoy != "cowrie":
            return
        self.conn.execute(
            """
            INSERT INTO sessions (id, decoy, src_ip, start_epoch, start_ts, username)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT (id) DO UPDATE SET
                end_epoch = excluded.start_epoch
            """,
            (evt.session_id, evt.decoy, evt.src_ip, epoch, _iso(epoch), evt.username),
        )
        if evt.command:
            self.conn.execute(
                "INSERT INTO session_steps (session_id, ts, ts_epoch, input, output) VALUES (?,?,?,?,?)",
                (evt.session_id, _iso(epoch), epoch, evt.command, ""),
            )
        if evt.event_type == "session.closed":
            self.conn.execute(
                "UPDATE sessions SET end_epoch = ? WHERE id = ? AND (end_epoch IS NULL OR end_epoch < ?)",
                (epoch, evt.session_id, epoch),
            )

    def _record_iocs(self, evt: Event, epoch: float, severity: str) -> None:
        candidates: list[tuple[str, str, str, int]] = []
        for kind, value in evt.iocs:
            candidates.append((kind, value, "payload", 92 if kind in {"sha256", "url"} else 84))
        # A source that reached critical is itself an indicator worth sharing.
        if severity == "critical":
            candidates.append(("ip", evt.src_ip, "attacker", evt.score))

        for kind, value, tag, confidence in candidates:
            ioc_id = hashlib.sha1(f"{kind}|{value}".encode()).hexdigest()[:16]
            self.conn.execute(
                """
                INSERT INTO iocs (id, type, value, confidence, source, first_seen, first_epoch,
                                  last_seen, last_epoch, tags, exported)
                VALUES (?,?,?,?,?,?,?,?,?,?,0)
                ON CONFLICT (id) DO UPDATE SET
                    confidence = MAX(iocs.confidence, excluded.confidence),
                    last_seen  = excluded.last_seen,
                    last_epoch = excluded.last_epoch
                """,
                (
                    ioc_id,
                    kind,
                    value,
                    confidence,
                    evt.decoy,
                    _iso(epoch),
                    epoch,
                    _iso(epoch),
                    epoch,
                    json.dumps([tag, f"source:{evt.decoy}"]),
                ),
            )

    # -- maintenance --------------------------------------------------------
    def prune(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = time.time() - retention_days * 86400
        with self._lock:
            cur = self.conn.execute("DELETE FROM events WHERE ts_epoch < ?", (cutoff,))
            self.conn.execute("DELETE FROM iocs WHERE last_epoch < ?", (cutoff,))
            self.conn.execute(
                "DELETE FROM sessions WHERE start_epoch < ?", (cutoff,)
            )
            self.conn.commit()
        return cur.rowcount

    # -- tail offsets -------------------------------------------------------
    def get_offset(self, name: str) -> tuple[str, int]:
        with self._lock:
            row = self.conn.execute(
                "SELECT inode, offset FROM ingest_offsets WHERE file = ?", (name,)
            ).fetchone()
        return (str(row["inode"] or ""), int(row["offset"])) if row else ("", 0)

    def insert_detection(self, detection: dict[str, Any]) -> bool:
        """Persist one rule hit. False when it was already stored."""
        with self._lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO detections
                    (id, event_id, rule_id, rule_name, description, severity, score,
                     ts, ts_epoch, src_ip, decoy, service, event_type, message,
                     evidence, tags, mitre, response, occurrences)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    detection["id"],
                    detection["eventId"],
                    detection["ruleId"],
                    detection["ruleName"],
                    detection.get("description", ""),
                    detection["severity"],
                    int(detection["score"]),
                    detection["ts"],
                    float(detection["tsEpoch"]),
                    detection["srcIp"],
                    detection["decoy"],
                    detection.get("service", ""),
                    detection["eventType"],
                    detection.get("message", "")[:500],
                    json.dumps(detection.get("evidence", {})),
                    json.dumps(detection.get("tags", [])),
                    json.dumps(detection.get("mitre", [])),
                    json.dumps(detection.get("response", [])),
                    int(detection.get("occurrences", 1)),
                ),
            )
            if cur.rowcount == 0:
                return False
            self.conn.commit()
        return True

    def save_analysis(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO analysis
                    (src_ip, created_epoch, created_ts, status, model, verdict, confidence,
                     summary, activity, tags, mitre, action, event_count, last_event_epoch, max_score)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT (src_ip) DO UPDATE SET
                    created_epoch = excluded.created_epoch,
                    created_ts = excluded.created_ts,
                    status = excluded.status,
                    model = excluded.model,
                    verdict = excluded.verdict,
                    confidence = excluded.confidence,
                    summary = excluded.summary,
                    activity = excluded.activity,
                    tags = excluded.tags,
                    mitre = excluded.mitre,
                    action = excluded.action,
                    event_count = excluded.event_count,
                    last_event_epoch = excluded.last_event_epoch,
                    max_score = excluded.max_score
                """,
                (
                    record["src_ip"],
                    float(record["created_epoch"]),
                    record["created_ts"],
                    record.get("status", "ok"),
                    record.get("model", ""),
                    record.get("verdict", "unknown"),
                    int(record.get("confidence", 0)),
                    record.get("summary", ""),
                    record.get("activity", ""),
                    json.dumps(record.get("tags", [])),
                    json.dumps(record.get("mitre", [])),
                    record.get("action", ""),
                    int(record.get("event_count", 0)),
                    float(record.get("last_event_epoch", 0)),
                    int(record.get("max_score", 0)),
                ),
            )
            self.conn.commit()

    def pending_analysis_ips(self, min_score: int, since_epoch: float, limit: int = 4) -> list[dict[str, Any]]:
        """Sources with new high-value activity that the model has not seen yet."""
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT e.src_ip AS src_ip, COUNT(*) AS n, MAX(e.score) AS max_score,
                       MAX(e.ts_epoch) AS last_epoch
                FROM events e
                LEFT JOIN analysis a ON a.src_ip = e.src_ip
                WHERE e.ts_epoch >= ? AND e.score >= ?
                  AND (a.src_ip IS NULL OR a.last_event_epoch < e.ts_epoch)
                GROUP BY e.src_ip
                ORDER BY max_score DESC, n DESC
                LIMIT ?
                """,
                (since_epoch, min_score, limit),
            ).fetchall()
        return [
            {
                "srcIp": str(row["src_ip"]),
                "events": int(row["n"]),
                "maxScore": int(row["max_score"]),
                "lastEpoch": float(row["last_epoch"]),
            }
            for row in rows
        ]

    def events_for_source(self, src_ip: str, since_epoch: float, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT ts, decoy, service, event_type, score, message
                FROM events WHERE src_ip = ? AND ts_epoch >= ?
                ORDER BY ts_epoch DESC LIMIT ?
                """,
                (src_ip, since_epoch, limit),
            ).fetchall()
        return [
            {
                "ts": row["ts"],
                "decoy": row["decoy"],
                "service": row["service"],
                "type": row["event_type"],
                "score": int(row["score"]),
                "message": row["message"],
            }
            for row in reversed(rows)
        ]

    def set_offset(self, name: str, inode: str, offset: int) -> None:
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO ingest_offsets (file, inode, offset, updated_at) VALUES (?,?,?,?)
                ON CONFLICT (file) DO UPDATE SET
                    inode = excluded.inode,
                    offset = excluded.offset,
                    updated_at = excluded.updated_at
                """,
                (name, inode, offset, _iso(time.time())),
            )
            self.conn.commit()


# =============================================================================
# Reader-side queries. A fresh connection per request: cheap for SQLite and it
# keeps no state between dashboard polls.
# =============================================================================

def _rows(path: Path, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    conn = connect(path)
    try:
        return conn.execute(sql, tuple(params)).fetchall()
    finally:
        conn.close()


def list_events(path: Path, limit: int, decoy: str | None = None, min_score: int = 0) -> list[dict[str, Any]]:
    sql = "SELECT * FROM events WHERE score >= ?"
    params: list[Any] = [min_score]
    if decoy:
        sql += " AND decoy = ?"
        params.append(decoy)
    sql += " ORDER BY ts_epoch DESC LIMIT ?"
    params.append(limit)
    return [serialize_event(r) for r in _rows(path, sql, params)]


def count_events(path: Path, since_epoch: float) -> int:
    rows = _rows(path, "SELECT COUNT(*) AS n FROM events WHERE ts_epoch >= ?", (since_epoch,))
    return int(rows[0]["n"]) if rows else 0


def count_by_decoy(path: Path, since_epoch: float) -> dict[str, int]:
    rows = _rows(
        path,
        "SELECT decoy, COUNT(*) AS n FROM events WHERE ts_epoch >= ? GROUP BY decoy",
        (since_epoch,),
    )
    return {str(r["decoy"]): int(r["n"]) for r in rows}


def list_attackers(path: Path, hours: int = 24, limit: int = 200) -> list[dict[str, Any]]:
    since = time.time() - hours * 3600
    rows = _rows(
        path,
        """
        SELECT src_ip, decoy, severity, score, ts_epoch, country, asn, session_id
        FROM events WHERE ts_epoch >= ? ORDER BY ts_epoch DESC
        """,
        (since,),
    )
    buckets = 24
    per_ip: dict[str, dict[str, Any]] = {}
    for row in rows:
        ip = str(row["src_ip"])
        entry = per_ip.get(ip)
        if entry is None:
            entry = {
                "ip": ip,
                "country": row["country"],
                "asn": row["asn"],
                "max_score": 0,
                "events": 0,
                "sessions": set(),
                "decoys": set(),
                "first": float(row["ts_epoch"]),
                "last": float(row["ts_epoch"]),
                "critical": False,
                "series": [0] * buckets,
            }
            per_ip[ip] = entry
        epoch = float(row["ts_epoch"])
        entry["max_score"] = max(entry["max_score"], int(row["score"]))
        entry["events"] += 1
        entry["decoys"].add(str(row["decoy"]))
        entry["first"] = min(entry["first"], epoch)
        entry["last"] = max(entry["last"], epoch)
        if row["severity"] == "critical":
            entry["critical"] = True
        if row["session_id"]:
            entry["sessions"].add(str(row["session_id"]))
        slot = int((epoch - since) / 3600)
        if 0 <= slot < buckets:
            entry["series"][slot] += 1

    attackers: list[dict[str, Any]] = []
    for entry in per_ip.values():
        decoys = sorted(entry["decoys"])
        tags: list[str] = []
        if entry["critical"]:
            tags.append("credential-accepted")
        if len(decoys) > 1:
            tags.append("multi-decoy")
        if entry["events"] >= 50:
            tags.append("high-volume")
        if entry["events"] <= 2:
            tags.append("scanner")
        attackers.append(
            {
                "ip": entry["ip"],
                "country": entry["country"],
                "asn": entry["asn"],
                "score": attacker_score(
                    entry["max_score"], entry["events"], len(decoys), entry["critical"]
                ),
                "events": entry["events"],
                "sessions": len(entry["sessions"]),
                "decoys": decoys,
                "firstSeen": _iso(entry["first"]),
                "lastSeen": _iso(entry["last"]),
                "tags": tags,
                "series": entry["series"],
            }
        )

    attackers.sort(key=lambda a: (-a["score"], -a["events"]))
    return attackers[:limit]


def list_iocs(path: Path, limit: int = 500) -> list[dict[str, Any]]:
    rows = _rows(path, "SELECT * FROM iocs ORDER BY last_epoch DESC LIMIT ?", (limit,))
    return [
        {
            "id": row["id"],
            "type": row["type"],
            "value": row["value"],
            "confidence": int(row["confidence"]),
            "source": row["source"],
            "firstSeen": row["first_seen"],
            "lastSeen": row["last_seen"],
            "tags": json.loads(row["tags"] or "[]"),
            "exported": bool(row["exported"]),
        }
        for row in rows
    ]


def list_sessions(path: Path, limit: int = 50) -> list[dict[str, Any]]:
    rows = _rows(
        path,
        "SELECT * FROM sessions ORDER BY start_epoch DESC LIMIT ?",
        (limit,),
    )
    sessions: list[dict[str, Any]] = []
    for row in rows:
        steps = _rows(
            path,
            "SELECT ts, input, output FROM session_steps WHERE session_id = ? ORDER BY seq ASC",
            (row["id"],),
        )
        start = float(row["start_epoch"])
        end = float(row["end_epoch"]) if row["end_epoch"] is not None else None
        duration = int(max(0, (end if end is not None else start) - start)) or max(1, len(steps) * 6)
        sessions.append(
            {
                "id": row["id"],
                "decoy": row["decoy"],
                "srcIp": row["src_ip"],
                "start": row["start_ts"],
                "durationS": duration,
                "commands": [
                    {"ts": s["ts"], "input": s["input"], "output": s["output"]} for s in steps
                ],
            }
        )
    return sessions


# =============================================================================
# Detections (rule engine) and LLM analysis
# =============================================================================

def _json_list(raw: Any) -> list[Any]:
    try:
        value = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _json_dict(raw: Any) -> dict[str, Any]:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def serialize_detection(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "eventId": row["event_id"],
        "ruleId": row["rule_id"],
        "ruleName": row["rule_name"],
        "description": row["description"],
        "severity": row["severity"],
        "score": int(row["score"]),
        "ts": row["ts"],
        "tsEpoch": float(row["ts_epoch"]),
        "srcIp": row["src_ip"],
        "decoy": row["decoy"],
        "service": row["service"],
        "eventType": row["event_type"],
        "message": row["message"],
        "evidence": _json_dict(row["evidence"]),
        "tags": _json_list(row["tags"]),
        "mitre": _json_list(row["mitre"]),
        "response": _json_list(row["response"]),
        "occurrences": int(row["occurrences"]),
    }


def serialize_analysis(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "srcIp": row["src_ip"],
        "createdAt": row["created_ts"],
        "createdEpoch": float(row["created_epoch"]),
        "status": row["status"],
        "model": row["model"],
        "verdict": row["verdict"],
        "confidence": int(row["confidence"]),
        "summary": row["summary"],
        "activity": row["activity"],
        "tags": _json_list(row["tags"]),
        "mitre": _json_list(row["mitre"]),
        "action": row["action"],
        "eventCount": int(row["event_count"]),
        "maxScore": int(row["max_score"]),
    }


def list_detections(
    path: Path,
    limit: int = 200,
    since_epoch: float = 0.0,
    severity: str | None = None,
    src_ip: str | None = None,
) -> list[dict[str, Any]]:
    sql = "SELECT * FROM detections WHERE ts_epoch >= ?"
    params: list[Any] = [since_epoch]
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if src_ip:
        sql += " AND src_ip = ?"
        params.append(src_ip)
    sql += " ORDER BY ts_epoch DESC LIMIT ?"
    params.append(limit)
    return [serialize_detection(row) for row in _rows(path, sql, params)]


def count_detections(path: Path, since_epoch: float = 0.0) -> int:
    rows = _rows(path, "SELECT COUNT(*) AS n FROM detections WHERE ts_epoch >= ?", (since_epoch,))
    return int(rows[0]["n"]) if rows else 0


def detection_counts_by_ip(path: Path, hours: int = 24) -> dict[str, int]:
    since = time.time() - hours * 3600
    rows = _rows(
        path,
        "SELECT src_ip, COUNT(*) AS n FROM detections WHERE ts_epoch >= ? GROUP BY src_ip",
        (since,),
    )
    return {str(row["src_ip"]): int(row["n"]) for row in rows}


def rule_ids_by_ip(path: Path, hours: int = 24) -> dict[str, list[str]]:
    since = time.time() - hours * 3600
    rows = _rows(
        path,
        "SELECT src_ip, rule_id, COUNT(*) AS n FROM detections WHERE ts_epoch >= ? "
        "GROUP BY src_ip, rule_id ORDER BY n DESC",
        (since,),
    )
    out: dict[str, list[str]] = {}
    for row in rows:
        out.setdefault(str(row["src_ip"]), []).append(str(row["rule_id"]))
    return out


def analysis_map(path: Path) -> dict[str, dict[str, Any]]:
    rows = _rows(path, "SELECT * FROM analysis", ())
    return {str(row["src_ip"]): serialize_analysis(row) for row in rows}


def list_analysis(path: Path, limit: int = 200) -> list[dict[str, Any]]:
    rows = _rows(path, "SELECT * FROM analysis ORDER BY created_epoch DESC LIMIT ?", (limit,))
    return [serialize_analysis(row) for row in rows]


def hourly_series(path: Path, hours: int = 24) -> list[dict[str, Any]]:
    """Per-hour totals, used by the dashboard when it wants a server-side view."""
    since = time.time() - hours * 3600
    rows = _rows(
        path,
        """
        SELECT CAST((ts_epoch - ?) / 3600 AS INTEGER) AS slot, severity, COUNT(*) AS n
        FROM events WHERE ts_epoch >= ? GROUP BY slot, severity
        """,
        (since, since),
    )
    slots: dict[int, dict[str, Any]] = {
        i: {"t": _iso(since + i * 3600), "low": 0, "medium": 0, "high": 0, "critical": 0}
        for i in range(hours)
    }
    for row in rows:
        slot = int(row["slot"])
        if slot in slots:
            slots[slot][str(row["severity"])] = int(row["n"])
    return [slots[i] for i in range(hours)]
