"""Проверки отдельных правил протокола. Интеграционный тест сети — demo.py."""
import asyncio
import tempfile
import unittest
from unittest.mock import patch

from identity import Identity, Records, check_peer, key_for, verify
from routing import Routing
from wire import CFG, HEADER, PING, frame, read_frame


class FrameTests(unittest.IsolatedAsyncioTestCase):
    async def test_limit_and_next_frame(self):
        reader = asyncio.StreamReader()
        payload = bytes(CFG["max_payload"])
        reader.feed_data(frame(PING, payload) + frame(PING, b"abc"))
        self.assertEqual((await read_frame(reader))[3], payload)
        self.assertEqual((await read_frame(reader))[3], b"abc")

    async def test_split_header_and_body(self):
        reader = asyncio.StreamReader()
        raw = frame(PING, b"abcdef")
        task = asyncio.create_task(read_frame(reader))
        for part in (raw[:3], raw[3:25]):
            reader.feed_data(part)
            await asyncio.sleep(.01)
            self.assertFalse(task.done())
        reader.feed_data(raw[25:])
        self.assertEqual((await task)[3], b"abcdef")

    async def test_invalid_headers(self):
        for version, kind, flags, length in [(2,PING,0,0),(1,255,0,0),(1,PING,4,0),(1,PING,0,65537)]:
            with self.subTest(version=version, kind=kind, length=length):
                reader = asyncio.StreamReader()
                reader.feed_data(HEADER.pack(version, kind, flags, bytes(16), length))
                with self.assertRaises(ValueError):
                    await read_frame(reader)

    async def test_eof(self):
        raw = frame(PING, b"abcdef")
        for size in (1, 23, 24, 27):
            reader = asyncio.StreamReader()
            reader.feed_data(raw[:size])
            reader.feed_eof()
            with self.assertRaises(asyncio.IncompleteReadError):
                await read_frame(reader)

    async def test_timeout(self):
        with patch.dict(CFG, timeout=.02):
            with self.assertRaises(TimeoutError):
                await read_frame(asyncio.StreamReader())


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.owner = Identity(self.temp.name)
        self.addr = ["127.0.0.1", 5001]
        self.record = self.owner.issue(self.addr)
        self.key = key_for(self.owner.id)

    def test_restart(self):
        other = Identity(self.temp.name)
        self.assertEqual(other.id, self.owner.id)
        self.assertEqual(other.issue(self.addr)["sequence_number"], 2)

    def test_identity(self):
        with self.assertRaises(ValueError):
            check_peer(dict(id="0"*64, public=self.owner.public, addr=self.addr))

    def test_signature(self):
        for edited in (dict(signature="00"*64), dict(addresses=[["127.0.0.1", 5002]]),
                       dict(identity_public_key="11"*32), dict(addresses=[["127.0.0.1", 0]])):
            with self.assertRaises(ValueError):
                verify(dict(self.record, **edited), self.key)
        with self.assertRaises(ValueError):
            verify(self.record, "00"*32)

    def test_expiry(self):
        verify(self.record, self.key, self.record["expires_at"]-1)
        with self.assertRaises(ValueError):
            verify(self.record, self.key, self.record["expires_at"])

    def test_store_rejects_rollback_after_restart(self):
        records = Records(self.temp.name)
        records.accept(self.key, self.owner.issue(self.addr), store=True)
        for store in [records, Records(self.temp.name)]:
            with self.assertRaises(ValueError):
                store.accept(self.key, self.record, store=True)


class BucketTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_and_dead_oldest(self):
        table = Routing("0")
        probes = []
        async def alive(peer):
            probes.append(peer["id"])
            return len(probes) == 1
        for number in (8, 9, 10, 11, 12):
            await table.learn({"id": format(number, "x")}, alive)
        self.assertEqual(probes, ["8", "9"])
        self.assertEqual(list(table.buckets[3]), ["a", "8", "c"])


if __name__ == "__main__":
    unittest.main()
