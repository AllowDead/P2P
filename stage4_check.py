"""Контрольный обмен с отдельным процессом узла на loopback."""
import asyncio
import json
import uuid
from pathlib import Path
from capture_tls import capture, write_pcap
from identity import key_for
from node import Node
from secure import connect
from test_tls import negative_tls
from wire import PING, PONG, ERROR, STORE, STORED, encode, frame, read_frame


def require(ok, label):
    if not ok:
        raise AssertionError(label)


async def run(client_path, server, out):
    client = Node(client_path)
    await client.start()
    try:
        async with asyncio.timeout(25):
            return await check(client, server, out)
    finally:
        client.server.close()
        await client.server.wait_closed()


async def check(client, server, out):
    marker = "P2P-STAGE4-" + uuid.uuid4().hex
    target = server.peer["addr"]
    records = []
    results = dict(marker=marker, tls_rejections=negative_tls(), checks={})
    checks = results["checks"]
    def count():
        return server.call("actions")["count"]

    try:
        await connect(client.client, target, client.identity.id)
    except ValueError as exc:
        require(str(exc) == "Certificate NodeID mismatch", str(exc))
        checks["wrong_server_id"] = str(exc)
    else:
        raise AssertionError("Wrong server accepted")

    def packet(sid, sender, record=None):
        data = dict(sender=sender)
        if record:
            data.update(key=key_for(client.identity.id), record=record)
        else:
            data["echo"] = marker
        return sid + frame(STORE if record else PING, encode(data))

    async def send(blob, expected, name, reason=None):
        before = count()
        writer.write(blob)
        await writer.drain()
        kind, flags, ident, raw = await read_frame(reader)
        require(ident == blob[36:52] and kind == expected, name)
        reply = json.loads(raw)
        delta = count() - before
        if expected == ERROR:
            require(flags == 3 and delta == 0 and reason in reply["error"], (name, reply))
        else:
            require(flags == 1 and delta == 1, name)
            require(reply["sender"]["public"] == public, name)
            if expected == PONG:
                require(reply["echo"] == marker, name)
            else:
                require(reply["ok"] is True, name)
        checks[name] = dict(actions=delta, result=reply.get("error", "accepted"))

    async with capture(target[1], records) as addr:
        reader, writer, sid, public = await connect(client.client, addr, server.id)
        try:
            tls = writer.get_extra_info("ssl_object")
            results.update(version=tls.version(), cipher=tls.cipher()[0], reused=tls.session_reused,
                           server_id=server.id, client_id=client.identity.id)
            original = packet(sid, client.peer)
            await send(original, PONG, "control")
            await send(original, ERROR, "same_session", "Replay")
        finally:
            writer.close()
            await writer.wait_closed()
    reader, writer, new, public = await connect(client.client, target, server.id)
    try:
        require(new != sid, "session_id")
        await send(original, ERROR, "closed_session", "Replay")
        await send(packet(new, server.peer), ERROR, "wrong_identity", "Certificate sender")
        await send(packet(new, dict(client.peer, id=server.id)), ERROR, "wrong_node_id", "NodeID")
        old, fresh = [client.identity.issue(client.peer["addr"]) for _ in range(2)]
        await send(packet(new, client.peer, dict(old, signature="00"*64)), ERROR, "signature", "подпись")
        await send(packet(new, client.peer, fresh), STORED, "store")
        await send(packet(new, client.peer, old), ERROR, "rollback", "Откат")
        await send(packet(new, client.peer), PONG, "final_control")
    finally:
        writer.close()
        await writer.wait_closed()
    path = out/"channel.pcap"
    write_pcap(path, records)
    stream = b"".join(r[-1] for r in records)
    require(len(records) > 5 and marker.encode() not in stream and marker.encode() not in path.read_bytes(),
            "Invalid TLS capture")
    results.update(records=len(records), marker_visible=False, passed=True)
    (out/"security.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), "utf-8")
    return results


if __name__ == "__main__":
    from demo import ROOT, security
    folder = ROOT/"results"/("security_"+uuid.uuid4().hex[:12])
    folder.mkdir(parents=True)
    print(folder)
    report = security(folder)
    print(report["version"], report["cipher"], "OK")
