"""Клиент проверки TCP, выполняется внутри первого узла."""
import asyncio
from secure import connect
import json
import uuid

from wire import CFG, HEADER, PING, PONG, encode, frame, read_frame


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


async def transport(sender, addr, ctx, expected):
    reader, writer, sid, public = await connect(ctx, addr, expected)
    try:
        ids = [uuid.uuid4().bytes for _ in range(100)]
        frames = [sid + frame(PING, encode({"sender": sender, "echo": "x"*i}), ident)
                  for i, ident in enumerate(ids)]
        # Пишем неполный заголовок, затем часть тела, затем серию кадров подряд.
        for part in (frames[0][:39], frames[0][39:63], frames[0][63:] + b"".join(frames[1:])):
            writer.write(part)
            await writer.drain()
            await asyncio.sleep(.01)
        pairs = []
        for i, ident in enumerate(ids):
            kind, flags, received, raw = await read_frame(reader)
            require((kind, flags, received) == (PONG, 1, ident) and json.loads(raw)["echo"] == "x"*i,
                    "Нарушена граница кадра")
            pairs.append({"number": i + 1, "request": "PING", "response": "PONG",
                          "ping_id": ident.hex(), "pong_id": received.hex(),
                          "ping_payload_bytes": len(frames[i]) - HEADER.size - len(sid),
                          "pong_payload_bytes": len(raw), "echo_bytes": i, "matched": True})

        # Дополнительное поле увеличивает запрос до границы, ответ остаётся коротким.
        limit = CFG["max_payload"]
        sample = {"sender": sender, "echo": "limit", "padding": ""}
        sample["padding"] = "x" * (limit - len(encode(sample)))
        maximum_id = uuid.uuid4().bytes
        maximum = frame(PING, encode(sample), maximum_id)
        require(len(maximum) == limit + HEADER.size, "Неверная длина контрольного кадра")
        writer.write(sid + maximum)
        await writer.drain()
        kind, flags, received, raw = await read_frame(reader)
        require((kind, flags, received) == (PONG, 1, maximum_id)
                and json.loads(raw)["echo"] == "limit", "Максимальный кадр не подтверждён")
        writer.write(sid + HEADER.pack(1, PING, 0, uuid.uuid4().bytes, limit + 1))
        await writer.drain()
        end = await asyncio.wait_for(reader.read(1), CFG["timeout"] / 2)
        require(end == b"", "Узел не отклонил заголовок без тела")
        return {"pong": len(pairs), "pairs": pairs, "max_payload_accepted": limit,
                "max_frame_bytes": len(maximum), "max_request_id": maximum_id.hex(),
                "oversize_rejected": limit + 1, "oversize_bytes_sent": HEADER.size}
    finally:
        writer.close()
        await writer.wait_closed()


