"""Границы маршрута, повтор после перезапуска и работа живой цепочки."""
import tempfile
import time
import unittest
from pathlib import Path

from node import Node
from secure import Authority
from tunnel import validate
from wire import CFG, TUNNEL_DATA


class TunnelTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        ca = Authority()
        self.nodes = []
        for i in range(5):
            owner = ca.provision(Path(temp.name)/str(i))
            node = Node(owner.directory)
            await node.start()
            self.nodes.append(node)
        self.route = [n.peer for n in self.nodes[:4]]

    async def asyncTearDown(self):
        for n in self.nodes:
            n.server.close()
            await n.server.wait_closed()

    def test_loops(self):
        with self.assertRaises(ValueError):
            validate(self.route[:3]+[self.route[0]], time.time()+10)

    def test_bounds(self):
        for route in [self.route[:3], [n.peer for n in self.nodes]]:
            with self.assertRaises(ValueError):
                validate(route, time.time()+10)

    def test_expiry(self):
        for expiry in [time.time()-1, time.time()+CFG["tunnel_ttl"]+5]:
            with self.assertRaises(ValueError):
                validate(self.route, expiry)

    def test_history(self):
        a, b = self.nodes[:2]
        msg = (a.identity.id, "1"*32, "Привет")
        self.assertEqual(b.tunnels.deliver(*msg), "received")
        again = Node(b.identity.directory)
        self.assertEqual(again.tunnels.deliver(*msg), "duplicate")
        with self.assertRaises(ValueError):
            again.tunnels.deliver(*msg[:2], "Иной текст")
        self.assertEqual(len(again.tunnels.entries()), 1)

    async def test_real_chain(self):
        a, b, c, d, outsider = self.nodes
        for n in (b, c, d):
            await n.command(dict(action="join", addr=a.peer["addr"], expected=a.peer["id"]))
        await d.publish()
        built = await a.command(dict(action="build", target=d.identity.id))
        tid = built["tunnel_id"]
        with self.assertRaises(ValueError):
            await outsider.exchange(b.peer["addr"], TUNNEL_DATA, b.identity.id, tid=tid, data="")
        await a.command(dict(action="send", text="Тест"))
        self.assertEqual(d.tunnels.entries()[0]["text"], "Тест")
        await a.command(dict(action="close"))
        self.assertFalse(any(n.tunnels.parts for n in self.nodes))

    async def test_no_direct_fallback(self):
        a, b = self.nodes[:2]
        await b.command(dict(action="join", addr=a.peer["addr"], expected=a.peer["id"]))
        await b.publish()
        with self.assertRaises(ValueError):
            await a.command(dict(action="build", target=b.identity.id))
        self.assertEqual(b.tunnels.entries(), [])
