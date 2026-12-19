import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from pi_probe_discord.storage import init_database, load_wan_talkers
from pi_probe_discord.wan_attribution import account, ensure_schema


class WanAttributionTests(unittest.TestCase):
    def _message(self, *, eventtime: int, session: int, log_id: int, sent: int, received: int, duration: int, sentdelta: int | None = None, rcvdelta: int | None = None, action: str = "accept") -> str:
        fields = [
            'devid="FGT"', 'vd="root"', f'logid="{log_id:010d}"', 'type="traffic"', 'subtype="forward"',
            'dstintf="wan1"', 'srcip=192.168.10.20', 'srcname="Laptop"', 'srcmac="aa:bb:cc:dd:ee:ff"',
            'dstip=1.1.1.1', 'proto=6', f'sessionid={session}', f'eventtime={eventtime * 1_000_000_000}',
            f'action="{action}"', f'duration={duration}', f'sentbyte={sent}', f'rcvdbyte={received}',
        ]
        if sentdelta is not None:
            fields.append(f'sentdelta={sentdelta}')
        if rcvdelta is not None:
            fields.append(f'rcvddelta={rcvdelta}')
        return " ".join(fields)

    def test_interim_counters_are_not_repeated_as_full_totals(self):
        conn = sqlite3.connect(":memory:")
        ensure_schema(conn)
        conn.execute("UPDATE wan_attribution_meta_v2 SET value='1000' WHERE key='cutover_epoch'")
        now = lambda second: datetime.fromtimestamp(second, timezone.utc)
        self.assertTrue(account(conn, now(2000), self._message(eventtime=2000, session=7, log_id=20, sent=1000, received=2000, duration=60, sentdelta=100, rcvdelta=200)))
        self.assertTrue(account(conn, now(2060), self._message(eventtime=2060, session=7, log_id=20, sent=1600, received=2900, duration=120, sentdelta=600, rcvdelta=900)))
        self.assertTrue(account(conn, now(2120), self._message(eventtime=2120, session=7, log_id=13, sent=1800, received=3200, duration=180)))
        self.assertFalse(account(conn, now(2120), self._message(eventtime=2120, session=7, log_id=13, sent=1800, received=3200, duration=180)))
        self.assertEqual(conn.execute("SELECT SUM(upload_bytes), SUM(download_bytes) FROM wan_bandwidth_talkers_v2").fetchone(), (900, 1400))

    def test_denied_traffic_is_not_attributed(self):
        conn = sqlite3.connect(":memory:")
        ensure_schema(conn)
        self.assertFalse(account(conn, datetime.now(timezone.utc), self._message(eventtime=2000, session=9, log_id=13, sent=99, received=99, duration=1, action="deny")))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM wan_bandwidth_talkers_v2").fetchone()[0], 0)

    def test_dashboard_reader_uses_v2_and_not_legacy_rows(self):
        with tempfile.TemporaryDirectory() as temp:
            db_path = str(Path(temp) / "probe.db")
            config = SimpleNamespace(db_path=db_path)
            init_database(config)
            with sqlite3.connect(db_path) as conn:
                conn.execute("INSERT INTO wan_bandwidth_talkers VALUES (?, ?, ?, ?)", ("2026-01-01T00:00:00+00:00", "192.0.2.1", "legacy", 999999))
                conn.execute("INSERT INTO wan_bandwidth_talkers_v2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", ("event", "2026-01-01T00:00:00+00:00", 1, "192.0.2.2", "corrected", "", "", "", "", "", "", "1", "13", 40, 60, 100, "complete_total"))
            rows = load_wan_talkers(config, datetime(2025, 12, 31, tzinfo=timezone.utc), datetime(2026, 1, 2, tzinfo=timezone.utc))
            self.assertEqual(rows, [{"at": "2026-01-01T00:00:00+00:00", "ip": "192.0.2.2", "name": "corrected", "bytes": 100}])
