"""Session-aware WAN attribution. Legacy attribution remains untouched."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timedelta

_FIELDS = re.compile(r'\b([A-Za-z_][A-Za-z_0-9]*)=("[^"]*"|[^\s]+)')
_SESSION_FIELDS = ("devid", "vd", "sessionid", "proto", "srcip", "dstip")
_last_prune: dict[str, float] = {}


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS wan_attribution_meta_v2 (
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS wan_attribution_sessions_v2 (
            session_key TEXT PRIMARY KEY, event_ns INTEGER NOT NULL,
            duration INTEGER, sent INTEGER NOT NULL, received INTEGER NOT NULL,
            closed INTEGER NOT NULL, seen_epoch REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_wan_attribution_sessions_seen_v2
            ON wan_attribution_sessions_v2(seen_epoch);
        CREATE TABLE IF NOT EXISTS wan_bandwidth_talkers_v2 (
            event_key TEXT PRIMARY KEY, recorded_at TEXT NOT NULL,
            event_ns INTEGER NOT NULL, source_ip TEXT NOT NULL,
            source_name TEXT NOT NULL, source_mac TEXT NOT NULL,
            master_mac TEXT NOT NULL, source_interface TEXT NOT NULL,
            application TEXT NOT NULL, application_category TEXT NOT NULL,
            policy_id TEXT NOT NULL, session_id TEXT NOT NULL,
            log_id TEXT NOT NULL, upload_bytes INTEGER NOT NULL,
            download_bytes INTEGER NOT NULL, byte_count INTEGER NOT NULL,
            accounting_method TEXT NOT NULL,
            CHECK (upload_bytes >= 0 AND download_bytes >= 0),
            CHECK (byte_count = upload_bytes + download_bytes)
        );
        CREATE INDEX IF NOT EXISTS idx_wan_talkers_recorded_at_v2
            ON wan_bandwidth_talkers_v2(recorded_at);
    """)
    conn.execute("INSERT OR IGNORE INTO wan_attribution_meta_v2 VALUES ('cutover_epoch', ?)",
                 (str(datetime.now().timestamp()),))


def _nonnegative(fields: dict, key: str) -> int | None:
    try:
        value = int(fields[key])
        return value if 0 <= value <= (2**63 - 1)//2 else None
    except (KeyError, TypeError, ValueError):
        return None


def _event_ns(fields: dict, recorded_at: datetime) -> int:
    try:
        value = int(fields["eventtime"])
        # FortiOS sends epoch nanoseconds; accept seconds or milliseconds too.
        if 10**9 <= value < 10**10:
            value *= 10**9
        elif 10**12 <= value < 10**13:
            value *= 10**6
        if 10**18 <= value < 2**63:
            return value
    except (KeyError, ValueError):
        pass
    return int(recorded_at.timestamp() * 10**9)


def _positive_delta(value: int | None) -> int:
    return value if value is not None else 0


def account(conn: sqlite3.Connection, recorded_at: datetime, message: str) -> bool:
    """May write a session checkpoint; returns True if positive usage was inserted.
    Caller owns the transaction and initializes schema before using this function.
    """
    f = {m.group(1).lower(): m.group(2).strip('"') for m in _FIELDS.finditer(message)}
    log_id = f.get("logid", "").lstrip("0")
    # Limit attribution to outbound forward traffic; security event collector is unchanged.
    if (f.get("type"), f.get("subtype"), f.get("dstintf")) != ("traffic", "forward", "wan1"):
        return False
    if log_id not in {"13", "20"} or f.get("action", "").lower() in {
        "", "deny", "start", "block", "blocked", "drop"
    } or not f.get("srcip") or not f.get("sessionid"):
        return False
    sent, received = _nonnegative(f, "sentbyte"), _nonnegative(f, "rcvdbyte")
    if sent is None or received is None:
        return False
    ds, dr = _nonnegative(f, "sentdelta"), _nonnegative(f, "rcvddelta")
    duration = _nonnegative(f, "duration")
    ns = _event_ns(f, recorded_at)
    key = json.dumps([f.get(k, "") for k in _SESSION_FIELDS], separators=(",", ":"))
    eid = hashlib.sha256(json.dumps(f, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if conn.execute("SELECT 1 FROM wan_bandwidth_talkers_v2 WHERE event_key=?", (eid,)).fetchone():
        return False
    old = conn.execute("""SELECT event_ns,duration,sent,received,closed
        FROM wan_attribution_sessions_v2 WHERE session_key=?""", (key,)).fetchone()
    if old and ns <= old[0]:
        return False  # late or repeated update; never add stale cumulative counters
    # Estimate session start using duration. A markedly different start indicates
    # session-ID reuse/new session, even if a firewall reboot wasn't seen.
    if old and duration is not None and old[1] is not None:
        old_start = old[0]/1e9 - old[1]
        new_start = ns/1e9 - duration
        if abs(new_start - old_start) > 10 and (old[4] or duration + 10 < old[1]):
            old = None
    if old and old[4]:
        return False  # no additional accounting on an already closed session

    if old:
        if sent >= old[2] and received >= old[3]:
            upload, download = sent-old[2], received-old[3]
            method = "session_difference"
        else:
            # Ambiguous counter reset. Do not add the entire cumulative total.
            upload, download = min(sent, _positive_delta(ds)), min(received, _positive_delta(dr))
            method = "reset_delta"
    elif log_id == "20":
        upload, download = min(sent, _positive_delta(ds)), min(received, _positive_delta(dr))
        method = "first_interim_delta"
    else:
        cutover = float(conn.execute("SELECT value FROM wan_attribution_meta_v2 WHERE key='cutover_epoch'").fetchone()[0])
        # A short/unseen session that began after cutover has not been counted.
        # For a pre-cutover session, count only its available incremental data.
        if duration is not None and ns/1e9 - duration >= cutover:
            upload, download = sent, received
            method = "complete_total"
        else:
            upload, download = min(sent, _positive_delta(ds)), min(received, _positive_delta(dr))
            method = "precutover_or_unknown_delta"

    conn.execute("""INSERT INTO wan_attribution_sessions_v2
        VALUES (?,?,?,?,?,?,?) ON CONFLICT(session_key) DO UPDATE SET
        event_ns=excluded.event_ns,duration=excluded.duration,
        sent=excluded.sent,received=excluded.received,closed=excluded.closed,
        seen_epoch=excluded.seen_epoch""",
        (key, ns, duration, sent, received, int(log_id == "13"), recorded_at.timestamp()))
    if upload + download == 0:
        return False
    conn.execute("""INSERT INTO wan_bandwidth_talkers_v2 VALUES
        (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (eid, recorded_at.isoformat(), ns, f["srcip"], f.get("srcname",""),
         f.get("srcmac","").lower(), f.get("mastersrcmac","").lower(),
         f.get("srcintf",""), f.get("app",""), f.get("appcat",""),
         f.get("policyid",""), f["sessionid"], log_id, upload, download,
         upload + download, method))
    return True


def save_wan_attribution(config: object, recorded_at: datetime, message: str) -> None:
    # Cheap early filter avoids opening a DB connection for non-traffic syslog.
    if 'type="traffic"' not in message and 'type=traffic' not in message:
        return
    if 'dstintf="wan1"' not in message and 'dstintf=wan1' not in message:
        return
    if re.search(r'\baction=(?:"(?:deny|start|block|blocked|drop)"|(?:deny|start|block|blocked|drop)(?:\s|$))', message):
        return
    path = str(getattr(config, "db_path"))
    conn = sqlite3.connect(path, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            account(conn, recorded_at, message)
            now = recorded_at.timestamp()
            if now - _last_prune.get(path, 0) >= 300:
                days = max(1, int(getattr(config, "wan_bandwidth_aggregate_retention_days", 7)))
                conn.execute("DELETE FROM wan_bandwidth_talkers_v2 WHERE recorded_at < ?",
                             ((recorded_at - timedelta(days=days)).isoformat(),))
                # Keep closed checkpoints for the whole usage retention window, and
                # open checkpoints for at least 30 days to withstand restarts.
                conn.execute("""DELETE FROM wan_attribution_sessions_v2
                    WHERE (closed=1 AND seen_epoch < ?) OR seen_epoch < ?""",
                    (now-days*86400, now-max(days,30)*86400))
                _last_prune[path] = now
    finally:
        conn.close()
