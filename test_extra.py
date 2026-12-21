import tempfile
import unittest
from unittest.mock import patch
from identity import Identity, Records, verify, key_for
from wire import BITS, CFG
from routing import distance


class AdditionalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.owner = Identity(folder.name)
        self.store = Records(folder.name)
        self.key = key_for(self.owner.id)
        self.record = self.owner.issue(["127.0.0.1", 5001])

    def test_width(self):
        self.assertEqual(len(self.owner.id)*4, BITS)
        self.assertEqual(len(self.key)*4, BITS)
        self.assertEqual(len(self.owner.public), 64)

    def test_distance(self):
        self.assertEqual(distance("a", "f"), 5)

    def test_wrong_address(self):
        bad = self.owner.issue(["invalid", 5000])
        with self.assertRaises(ValueError):
            verify(bad, self.key)

    def test_oversize(self):
        with self.assertRaisesRegex(ValueError, "размер"):
            verify(dict(self.record, signature="00"*4097), self.key)

    def test_expired_removed(self):
        self.store.accept(self.key, self.record, store=True)
        with patch("identity.time.time", return_value=self.record["expires_at"]):
            self.assertIsNone(self.store.get(self.key))
            self.assertNotIn(self.key, self.store.values)

    def test_conflict(self):
        self.store.accept(self.key, self.record)
        (self.owner.directory/"sequence").write_text("0")
        second = self.owner.issue(["127.0.0.1", 5050])
        with self.assertRaisesRegex(ValueError, "конфликт"):
            self.store.accept(self.key, second)

    def test_future(self):
        with self.assertRaises(ValueError):
            verify(self.record, self.key, self.record["issued_at"]-1)

    def test_newest(self):
        self.store.accept(self.key, self.record, store=True)
        new = self.owner.issue(["127.0.0.1", 5003])
        self.store.accept(self.key, new, store=True)
        self.assertEqual(self.store.get(self.key), new)
