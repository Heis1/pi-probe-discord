from __future__ import annotations

import socket
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from .fortigate import fortigate_dashboard_event
from .storage import init_database, save_fortigate_event
from .wan_attribution import save_wan_attribution


_FIELD_RE = re.compile(r'\b(?P<key>[A-Za-z_]+)=(?P<value>"[^"]*"|[^\s]+)')


def _traffic_talker(message: str):
    """Legacy cumulative parser is intentionally disabled."""
    raise RuntimeError("Legacy cumulative WAN attribution is disabled.")


def backfill_wan_talkers(config: object) -> int:
    """Historical cumulative records cannot be safely imported as v2 traffic."""
    raise RuntimeError("Legacy WAN backfill is disabled; preserved history is not reliable incremental accounting.")


def run_fortigate_syslog_receiver(config: object) -> int:
    init_database(config)
    allowed = set(getattr(config, "fortigate_syslog_allowed_sources", []))
    log_file = Path(str(getattr(config, "fortigate_syslog_log_file")))
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind((str(getattr(config, "fortigate_syslog_bind_host")), int(getattr(config, "fortigate_syslog_port"))))
        while True:
            payload, address = server.recvfrom(16384)
            if allowed and address[0] not in allowed:
                continue
            message = payload.decode("utf-8", errors="replace").replace("\x00", " ").replace("\n", " ").strip()
            if message:
                received_at = datetime.now().astimezone()
                dashboard_event = fortigate_dashboard_event(message)
                if dashboard_event is not None:
                    # Retain enforcement and operational records for the
                    # security summary. Accepted traffic is persisted as
                    # compact WAN attribution below, not copied endlessly to
                    # a text log.
                    with log_file.open("a", encoding="utf-8") as output:
                        output.write(f"{received_at.isoformat()} source={address[0]} {message}\n")
                    save_fortigate_event(
                        config,
                        received_at,
                        dashboard_event["eventType"],
                        dashboard_event["severity"],
                        dashboard_event["source"],
                        dashboard_event["summary"],
                    )
                save_wan_attribution(config, received_at, message)
