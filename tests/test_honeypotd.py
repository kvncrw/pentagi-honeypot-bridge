import tempfile
import unittest
from pathlib import Path

from honeypotd import BlockStore, parse_ignore_cidrs


class BlockStoreTests(unittest.TestCase):
    def test_mark_skips_ignored_cidr(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = BlockStore(Path(tmp) / "blocked.json", parse_ignore_cidrs("10.0.0.0/8,127.0.0.0/8"))
            store.mark("10.1.2.3", "ftp-connect")
            store.mark("127.0.0.1", "ftp-connect")
            self.assertEqual(store.as_payload()["count"], 0)

    def test_mark_records_when_ignore_list_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = BlockStore(Path(tmp) / "blocked.json", parse_ignore_cidrs(""))
            store.mark("127.0.0.1", "ftp-connect")
            payload = store.as_payload()
            self.assertEqual(payload["count"], 1)
            self.assertEqual(payload["blocked"][0]["ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
