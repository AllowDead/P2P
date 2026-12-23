"""Один процесс узла: сетевые операции и локальный пульт через stdin."""
import asyncio
from secure import connect, remote, context
import json
import secrets
import sys
import time
import uuid
from pathlib import Path

from identity import Identity, Records, check_id, check_peer, key_for
from tunnel import Tunnels
from wire import TUNNEL_BUILD, TUNNEL_BUILD_FAIL, TUNNEL_DATA, TUNNEL_CLOSE
from transport_check import transport
from routing import Routing, nearest
from wire import (BITS, CFG, ERROR, FIND_NODE, FIND_VALUE, PING, REPLIES, STORE,
                  encode, frame, read_frame)

FAILURES = (ValueError, KeyError, TypeError, OSError, EOFError)


class Node:
    def __init__(self, directory):
        self.identity = Identity(directory)
        self.client = context(self.identity)
        self.actions = 0
        self.table = Routing(self.identity.id)
        self.records = Records(directory)
        self.log = Path(directory) / "events.jsonl"
        self.tunnels = Tunnels(self)
        self.publishing = False
        self.reject_store = False
        self.pause_lookup = False

    def event(self, data):
        with self.log.open("ab") as file:
            file.write(encode(data) + b"\n")

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0,
            ssl=context(self.identity, True), ssl_handshake_timeout=CFG["timeout"])
        self.peer = dict(id=self.identity.id, public=self.identity.public,
                         addr=list(self.server.sockets[0].getsockname()))

    async def handle(self, reader, writer):
        try:
            public = remote(writer)
            sid = secrets.token_bytes(32)
            writer.write(sid)
            seen = set()
            while len(seen) < 4096:
                async with asyncio.timeout(CFG["timeout"]):
                    claimed = await reader.readexactly(32)
                kind, flags, ident, raw = await read_frame(reader)
                if flags or kind not in REPLIES:
                    break
                try:
                    if claimed != sid or ident in seen:
                        raise ValueError("Replay rejected")
                    seen.add(ident)
                    msg = json.loads(raw)
                    sender = check_peer(msg["sender"])
                    if sender["public"] != public:
                        raise ValueError("Certificate sender mismatch")
                    if kind in (TUNNEL_BUILD, TUNNEL_DATA, TUNNEL_CLOSE):
                        body = await self.tunnels.handle(kind, msg)
                    else:
                        if not msg.get("probe"):
                            await self.table.learn(sender, self.alive)
                        body = self.answer(kind, msg)
                    self.actions += 1
                    reply = frame(REPLIES[kind], encode(dict(body, sender=self.peer)), ident, 1)
                except FAILURES as exc:
                    reply = frame(TUNNEL_BUILD_FAIL if kind == TUNNEL_BUILD else ERROR, encode({"error": str(exc)}), ident, 3)
                writer.write(reply)
                await writer.drain()
        except FAILURES:
            pass
        finally:
            writer.close()

    def answer(self, kind, msg):
        if kind == PING:
            return {"echo": msg.get("echo")}
        key = check_id(msg["key"])
        if kind == STORE:
            if self.reject_store:
                raise ValueError("Контрольный отказ STORE")
            self.records.accept(key, msg["record"], store=True)
            return {"ok": True}
        peers = nearest(self.table.contacts() + [self.peer], key)[:CFG["k"]]
        record = self.records.get(key) if kind == FIND_VALUE else None
        return {"peers": peers, "record": record}

    async def exchange(self, addr, kind, expected=None, **fields):
        async with asyncio.timeout(CFG["timeout"]):
            reader, writer, sid, public = await connect(self.client, addr, expected)
            try:
                ident = uuid.uuid4().bytes
                writer.write(sid + frame(kind, encode(dict(fields, sender=self.peer)), ident))
                await writer.drain()
                reply, flags, received, raw = await read_frame(reader)
                data = json.loads(raw)
                if received != ident or reply != REPLIES[kind] or flags != 1:
                    raise ValueError(data.get("error", "Неверный ответ"))
                peer = check_peer(data["sender"])
                if peer["public"] != public or expected != peer["id"]:
                    raise ValueError("Неожиданный NodeID")
                return data
            finally:
                writer.close()

    async def alive(self, peer):
        try:
            # Проверка старого контакта должна оставить время на ответ исходному RPC.
            async with asyncio.timeout(CFG["timeout"] / 2):
                await self.exchange(peer["addr"], PING, peer["id"], probe=True)
            return True
        except FAILURES:
            return False

    async def lookup(self, key, values=False, exact=False):
        check_id(key)
        started = time.monotonic()
        known = {p["id"]: p for p in self.table.contacts()}
        tried = set()
        live = {self.peer["id"]: self.peer}
        rounds, errors = [], []
        best = self.records.get(key) if values else None
        while True:
            # Новый раунд нужен, пока среди ближайших остаётся неопрошенный контакт.
            frontier = nearest(known.values(), key)[:CFG["k"]]
            batch = [p for p in frontier if p["id"] not in tried][:CFG["alpha"]]
            if not batch and exact and key not in live:
                # Если ближайшая тройка исчерпана, пробуем запасные известные пути.
                batch = [p for p in nearest(known.values(), key) if p["id"] not in tried][:CFG["alpha"]]
            if not batch:
                break
            if self.pause_lookup and exact and not rounds:
                self.pause_lookup = False
                # Локальный барьер для остановки посредника после выбора группы.
                print(json.dumps({"candidate": batch[0]["id"]}), flush=True)
                if (await asyncio.to_thread(sys.stdin.readline)).strip() != "resume":
                    raise ValueError("Не получен сигнал продолжения")
            rounds.append([p["id"] for p in batch])
            tried.update(rounds[-1])
            kind = FIND_VALUE if values else FIND_NODE
            answers = await asyncio.gather(*(self.exchange(p["addr"], kind, p["id"], key=key)
                                             for p in batch), return_exceptions=True)
            for p, answer in zip(batch, answers):
                if isinstance(answer, Exception):
                    errors.append([p["id"], type(answer).__name__])
                    known.pop(p["id"], None)
                    continue
                live[p["id"]] = p
                await self.table.learn(p, self.alive)
                for hint in answer["peers"]:
                    check_peer(hint)
                    if hint["id"] != self.peer["id"] and hint["id"] not in tried:
                        known[hint["id"]] = hint
                record = answer.get("record")
                if values and record:
                    try:
                        self.records.accept(key, record)
                    except ValueError as exc:
                        errors.append([p["id"], str(exc)])
                    else:
                        if not best or record["sequence_number"] > best["sequence_number"]:
                            best = record
        result = dict(lookup_id=uuid.uuid4().hex, initiator=self.identity.id, target=key,
                      rounds=rounds, rpc=sum(map(len, rounds)), iterations=len(rounds),
                      errors=errors, duration_ms=round((time.monotonic()-started)*1000, 3),
                      found=bool(best) if values else key in live, operation="FIND_VALUE" if values else "FIND_NODE")
        self.event(result)
        return dict(result, nearest=nearest(live.values(), key)[:CFG["replicas"]], record=best)

    async def publish(self):
        record = self.identity.issue(self.peer["addr"])
        key = key_for(self.identity.id)
        lookup = await self.lookup(key)
        keepers = []
        for p in lookup["nearest"]:
            try:
                if p == self.peer:
                    self.records.accept(key, record, store=True)
                else:
                    response = await self.exchange(p["addr"], STORE, p["id"], key=key, record=record)
                    if response.get("ok") is not True:
                        continue
                keepers.append(p["id"])
            except FAILURES:
                continue
        result = dict(key=key, keepers=keepers, sequence=record["sequence_number"], ok=len(keepers)>=2)
        self.event(result)
        return result

    async def maintain(self, interval, publish):
        while True:
            await asyncio.sleep(interval)
            if publish and self.publishing:
                try:
                    await self.publish()
                except FAILURES as exc:
                    self.event(dict(operation="REPUBLISH_ERROR", error=str(exc)))
            elif not publish:
                for key in list(self.records.values):
                    self.records.get(key)
                # Перебираем занятые диапазоны расстояний, меняя младшие биты.
                self.event(dict(operation="REFRESH", buckets=list(self.table.buckets)))
                for bit in list(self.table.buckets):
                    target = int(self.identity.id, 16) ^ (1 << bit) ^ secrets.randbits(bit)
                    await self.lookup(f"{target:0{BITS//4}x}")

    async def command(self, cmd):
        action = cmd["action"]
        if action in ("build", "send", "close", "history", "tunnel"):
            return await self.tunnels.command(cmd)
        if action == "actions":
            return {"count": self.actions}
        if action == "reject_store":
            self.reject_store = cmd["enabled"]
            return {"enabled": self.reject_store}
        if action == "fault_lookup":
            self.pause_lookup = True
            return await self.lookup(cmd["key"], exact=True)
        if action == "store_once":
            peer = check_peer(cmd["peer"])
            return await self.exchange(peer["addr"], STORE, peer["id"], key=key_for(self.identity.id), record=cmd["record"])
        if action == "issue_once":
            return self.identity.issue(self.peer["addr"])
        if action == "frames":
            return await transport(self.peer, cmd["addr"], self.client, cmd["expected"])
        if action == "join":
            data = await self.exchange(cmd["addr"], PING, cmd["expected"])
            await self.table.learn(data["sender"], self.alive)
            return await self.lookup(self.identity.id)
        if action == "state":
            return {str(i): list(bucket) for i, bucket in self.table.buckets.items()}
        if action == "find":
            return await self.lookup(cmd["key"], cmd.get("values", False), exact=not cmd.get("values", False))
        if action == "publish":
            self.publishing = True
            return await self.publish()
        raise ValueError("Неизвестная команда")


async def main():
    node = Node(sys.argv[1])
    await node.start()
    tasks = [asyncio.create_task(node.tunnels.monitor()),
             asyncio.create_task(node.maintain(CFG["refresh"], False)),
             asyncio.create_task(node.maintain(CFG["republish"], True))]
    print(json.dumps(node.peer), flush=True)
    try:
        while line := await asyncio.to_thread(sys.stdin.readline):
            try:
                reply = await node.command(json.loads(line))
            except FAILURES as exc:
                reply = {"error": str(exc)}
            print(json.dumps(reply), flush=True)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        node.server.close()
        await node.server.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
