"""Один исходящий туннель и независимые участки чужих маршрутов."""
import asyncio
import base64
import itertools
import json
import time
import uuid

from end_to_end import Channel, check_text
from identity import check_id, check_peer, key_for
from secure import context
from wire import (CFG, APP_ACK, APP_MESSAGE, TUNNEL_BUILD, TUNNEL_DATA,
                  TUNNEL_CLOSE, encode)

ERRORS = (OSError, EOFError, ValueError, TypeError, KeyError)


def validate(route, expiry):
    if not isinstance(route, list) or not 4 <= len(route) <= CFG["max_hops"] + 1:
        raise ValueError("Недопустимое число переходов")
    ids = [check_peer(p)["id"] for p in route]
    if len(set(ids)) != len(ids):
        raise ValueError("Петля в маршруте")
    now = time.time()
    if type(expiry) not in (int, float) or not now < expiry <= now + CFG["tunnel_ttl"]:
        raise ValueError("Неверный TTL туннеля")
    return ids


def elapsed(start):
    return round(1000 * (time.monotonic() - start), 3)


class Tunnels:
    def __init__(self, node):
        self.node = node
        self.me = node.identity.id
        self.parts = {}
        self.lock = asyncio.Lock()
        self.capture = None
        self.current = None
        self.target = None
        self.history = node.identity.directory / "history.jsonl"
        self.received = {(x["peer"], x["message_id"]): x["text"]
                         for x in self.entries() if x["direction"] == "in"}
        if not (2 <= CFG["relay_count"] < CFG["max_hops"] and CFG["pool_size"] == 1
                and 0 < CFG["heartbeat"] < CFG["tunnel_ttl"] and CFG["failure_threshold"] >= 1):
            raise ValueError("Проверьте параметры туннеля")

    def entries(self):
        if not self.history.exists():
            return []
        return [json.loads(line) for line in self.history.read_bytes().splitlines()]

    def save(self, direction, peer, ident, text, status):
        with self.history.open("ab") as file:
            file.write(encode(dict(time=time.time(), direction=direction, peer=peer,
                                   message_id=ident, text=text, status=status)) + b"\n")

    def deliver(self, sender, ident, text):
        check_text(text)
        key = (sender, ident)
        if key in self.received:
            if self.received[key] != text:
                raise ValueError("Конфликт message_id")
            return "duplicate"
        self.save("in", sender, ident, text, "received")
        self.received[key] = text
        return "received"

    def state(self, part, state):
        part["state"] = state
        self.node.event(dict(operation="TUNNEL", node=self.me, time=time.time(),
                             tunnel_id=part["tid"], route=part["ids"], state=state))

    async def forward(self, peer, kind, **fields):
        return await self.node.exchange(peer["addr"], kind, peer["id"], **fields)

    async def handle(self, kind, msg):
        tid = check_id(msg["tid"], 32)
        previous = msg["sender"]["id"]
        if kind == TUNNEL_BUILD:
            ids = validate(msg["route"], msg["expiry"])
            pos = ids.index(self.me)
            if pos == 0 or previous != ids[pos-1] or tid in self.parts:
                raise ValueError("Неверный сосед или повтор построения")
            route = msg["route"]
            nxt = route[pos+1] if pos+1 < len(ids) else None
            part = dict(tid=tid, ids=ids, previous=previous, next=nxt, expiry=msg["expiry"])
            self.parts[tid] = part
            self.state(part, "BUILDING")
            try:
                if nxt:
                    reply = await self.forward(nxt, kind, tid=tid, route=route, expiry=msg["expiry"])
                    if reply["path"] != ids[pos+1:]:
                        raise ValueError("Неполное подтверждение маршрута")
                else:
                    part["channel"] = Channel(context(self.node.identity, True), ids[0], True)
                self.state(part, "ACTIVE")
                return {"path": ids[pos:]}
            except ERRORS:
                self.drop(part)
                raise

        part = self.parts.get(tid)
        if not part or part["previous"] != previous or part["state"] != "ACTIVE":
            raise ValueError("Нет активного участка для этого соседа")
        if time.time() >= part["expiry"]:
            self.drop(part)
            raise ValueError("Истёк TTL")
        nxt = part["next"]
        if kind == TUNNEL_CLOSE:
            self.state(part, "CLOSING")
            try:
                if nxt:
                    await self.forward(nxt, kind, tid=tid)
                return {"tid": tid}
            finally:
                self.drop(part)
        try:
            if nxt:
                reply = await self.forward(nxt, kind, tid=tid, data=msg["data"])
                data = reply["data"]
            else:
                raw = base64.b64decode(msg["data"], validate=True)
                result = part["channel"].receive(raw, self.deliver)
                data = base64.b64encode(result).decode()
            self.node.event(dict(operation="FORWARD" if nxt else "END", tunnel_id=tid,
                                 node=self.me, previous=previous, next=nxt and nxt["id"]))
            return dict(tid=tid, data=data)
        except ERRORS:
            self.state(part, "DEGRADED")
            self.drop(part)
            raise

    def drop(self, part):
        self.parts.pop(part["tid"], None)
        self.state(part, "DEAD")

    async def transfer(self, part, data):
        answer = await self.forward(part["next"], TUNNEL_DATA, tid=part["tid"],
                                    data=base64.b64encode(data).decode())
        if answer["tid"] != part["tid"]:
            raise ValueError("Ответ другого туннеля")
        result = base64.b64decode(answer["data"], validate=True)
        if self.capture is not None:
            # Экспорт сквозного потока для контрольного опыта (Upper PDU).
            a, b = self.node.peer["addr"][1], part["port"]
            for src, dst, chunk in ((a, b, data), (b, a, result)):
                while chunk:
                    size = 5 + int.from_bytes(chunk[3:5], "big")
                    self.capture.append((time.time_ns()//1000, src, dst, chunk[:size]))
                    chunk = chunk[size:]
        return result

    async def close(self):
        part, self.current = self.current, None
        if part:
            self.state(part, "CLOSING")
            try:
                await self.forward(part["next"], TUNNEL_CLOSE, tid=part["tid"])
            except ERRORS:
                pass  # Недоступные участки удалятся по TTL.
            self.state(part, "DEAD")

    async def build(self, target, avoid=()):
        check_id(target)
        if target == self.me:
            raise ValueError("Получатель совпадает с отправителем")
        started = time.monotonic()
        await self.close()
        key = key_for(target)
        lookup = await self.node.lookup(key, values=True)
        record = lookup["record"]
        if not record or record["node_id"] != target:
            raise ValueError("Подписанная запись адресата не найдена")
        self.node.records.accept(key, record)
        dest = dict(id=target, public=record["identity_public_key"], addr=record["addresses"][0])
        known = self.node.table.contacts() + lookup["nearest"]
        peers = list({p["id"]: p for p in known if p["id"] not in (target, self.me)}.values())
        if len(peers) < CFG["relay_count"]:
            extra = await self.node.lookup(target, exact=True)
            peers = list({p["id"]: p for p in peers + extra["nearest"]
                          if p["id"] not in (target, self.me)}.values())
        peers.sort(key=lambda p: p["id"] in avoid)
        live = await asyncio.gather(*(self.node.alive(p) for p in peers))
        candidates = [p for p, ok in zip(peers, live) if ok]
        for relays in itertools.combinations(candidates, CFG["relay_count"]):
            route = [self.node.peer, *relays, dest]
            expiry = time.time() + CFG["tunnel_ttl"]
            ids = validate(route, expiry)
            tid = uuid.uuid4().hex
            part = dict(tid=tid, ids=ids, next=relays[0], port=dest["addr"][1], expiry=expiry, failures=0)
            self.current = part
            self.state(part, "BUILDING")
            try:
                answer = await self.forward(relays[0], TUNNEL_BUILD, tid=tid, route=route, expiry=expiry)
                if answer["path"] != ids[1:]:
                    raise ValueError("Не все переходы подтверждены")
                channel = Channel(self.node.client, target)
                part["channel"] = channel
                # ClientHello, ответ сервера и завершающее сообщение клиента.
                for _ in range(6):
                    channel.handshake()
                    packet = channel.output.read()
                    if packet:
                        channel.input.write(await self.transfer(part, packet))
                    if channel.ready:
                        self.state(part, "ACTIVE")
                        part["build_ms"] = elapsed(started)
                        self.target = target
                        return self.status()
                raise ValueError("Не завершён TLS")
            except ERRORS as exc:
                self.node.event(dict(operation="BUILD_FAIL", reason=str(exc), tunnel_id=tid))
                await self.close()
        raise ValueError("Не удалось построить туннель через доступные узлы")

    def status(self):
        part = self.current
        if not part:
            return dict(state="DEAD")
        return dict(tunnel_id=part["tid"], state=part["state"], route=part["ids"],
                    build_ms=part["build_ms"], tls=part["channel"].tls.version())

    async def request(self, ident, body):
        part = self.current
        if time.time() >= part["expiry"]:
            raise ValueError("Истёк TTL")
        channel = part["channel"]
        packet = channel.pack(APP_MESSAGE, ident, body)
        channel.input.write(await self.transfer(part, packet))
        ack, reply = channel.unpack(APP_ACK)
        allowed = ("alive",) if "ping" in body else ("received", "duplicate")
        if ack != ident or reply["status"] not in allowed:
            raise ValueError("Нет подтверждения получателя")
        return reply["status"]

    async def recover(self):
        avoid = []
        if self.current:
            self.state(self.current, "DEGRADED")
            avoid = self.current["ids"][1:-1]
        await self.build(self.target, avoid)

    async def send(self, text, ident):
        check_text(text)
        if not self.target:
            raise ValueError("Сначала постройте туннель")
        start = time.monotonic()
        try:
            try:
                if not self.current:
                    raise ValueError("Нет маршрута")
                status = await self.request(ident, {"text": text})
            except ERRORS:
                await self.recover()
                status = await self.request(ident, {"text": text})
        except ERRORS:
            self.save("out", self.target, ident, text, "unconfirmed")
            raise
        delay = elapsed(start)
        self.save("out", self.target, ident, text, status)
        return dict(self.status(), status=status, message_id=ident, delay_ms=delay)

    async def monitor(self):
        while True:
            await asyncio.sleep(CFG["heartbeat"])
            for part in list(self.parts.values()):
                if time.time() >= part["expiry"]:
                    self.drop(part)
            async with self.lock:
                if not self.target:
                    continue
                try:
                    if self.current:
                        await self.request(uuid.uuid4().hex, {"ping": True})
                        self.current["failures"] = 0
                    else:
                        await self.recover()
                except ERRORS as exc:
                    self.node.event(dict(operation="HEARTBEAT_FAIL", reason=str(exc)))
                    if self.current:
                        self.current["failures"] += 1
                        if self.current["failures"] >= CFG["failure_threshold"]:
                            try:
                                await self.recover()
                            except ERRORS as error:
                                self.node.event(dict(operation="REBUILD_FAIL", reason=str(error)))

    async def command(self, cmd):
        async with self.lock:
            action = cmd["action"]
            if action == "build":
                self.target = None
                self.capture = [] if cmd.get("capture") else None
                return await self.build(cmd["target"])
            if action == "send":
                return await self.send(cmd["text"], check_id(cmd.get("message_id", uuid.uuid4().hex), 32))
            if action == "close":
                self.target = None
                await self.close()
                if self.capture:
                    from capture_tls import write_pcap
                    write_pcap(self.node.identity.directory / "inner.pcap", self.capture)
                self.capture = None
            if action == "history":
                return {"messages": self.entries()}
            return self.status()
