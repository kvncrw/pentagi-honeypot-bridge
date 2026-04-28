import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pentagi_watcher as watcher


class FakeClient:
    def __init__(self, active=0):
        self.active = active
        self.created = []

    def active_flow_count(self, stale_after):
        return self.active

    def create_flow(self, model_provider, prompt):
        self.created.append((model_provider, prompt))
        return {"id": str(len(self.created)), "title": "test", "status": "running"}


def make_args(tmp_path: Path, max_active=2):
    return SimpleNamespace(
        blocked_url="http://example.test/blocked.json",
        timeout=1,
        state_file=str(tmp_path / "state.json"),
        max_age_days=7,
        max_active_flows=max_active,
        stale_flow_minutes=30,
        model_provider="custom",
        abuseipdb_enabled=False,
    )


class WatcherTests(unittest.TestCase):
    def test_run_once_respects_active_flow_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            now = datetime.now(timezone.utc)
            feed = [
                {"ip": f"203.0.113.{i}", "first_seen": (now - timedelta(minutes=i)).isoformat()}
                for i in range(1, 5)
            ]
            client = FakeClient(active=1)
            with patch.object(watcher, "fetch_blocked", return_value=feed):
                created = watcher.run_once(make_args(tmp_path, max_active=2), client)
            self.assertEqual(created, 1)
            self.assertEqual(len(client.created), 1)

    def test_run_once_skips_seen_and_old_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            now = datetime.now(timezone.utc)
            state_file = tmp_path / "state.json"
            state_file.write_text(json.dumps({"seen": {"203.0.113.10": now.isoformat()}}))
            feed = [
                {"ip": "203.0.113.10", "first_seen": now.isoformat()},
                {"ip": "203.0.113.20", "first_seen": (now - timedelta(days=10)).isoformat()},
                {"ip": "203.0.113.30", "first_seen": now.isoformat()},
            ]
            client = FakeClient(active=0)
            with patch.object(watcher, "fetch_blocked", return_value=feed):
                created = watcher.run_once(make_args(tmp_path, max_active=2), client)
            saved = json.loads(state_file.read_text())
            self.assertEqual(created, 1)
            self.assertEqual(saved["seen"]["203.0.113.20"], "skipped-too-old")
            self.assertIn("203.0.113.30", saved["seen"])


if __name__ == "__main__":
    unittest.main()
