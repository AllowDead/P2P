"""Двоичный заголовок и чтение кадров из TCP-потока."""
import asyncio
import json
import struct
import uuid
from pathlib import Path

CFG = json.loads(Path(__file__).with_name("settings.json").read_text("utf-8"))
BITS = CFG["NODE_ID_BITS"]
if type(BITS) is not int or not 128 <= BITS <= 256 or BITS % 8:
    raise ValueError("NODE_ID_BITS должен быть кратным 8 в диапазоне 128–256")
if not 0 < CFG["republish"] <= CFG["ttl"]/2 or CFG["refresh"] <= 0:
    raise ValueError("Неверные интервалы обслуживания")
HEADER = struct.Struct("!BBH16sI")
PING, PONG, FIND_NODE, NODES, STORE, STORED, FIND_VALUE, VALUE, ERROR = range(1, 10)
REPLIES = {PING: PONG, FIND_NODE: NODES, STORE: STORED, FIND_VALUE: VALUE}
TUNNEL_BUILD, TUNNEL_BUILD_OK, TUNNEL_BUILD_FAIL = 10, 11, 12
TUNNEL_DATA, TUNNEL_ACK, TUNNEL_CLOSE = 13, 14, 15
APP_MESSAGE, APP_ACK = 16, 17
REPLIES.update({TUNNEL_BUILD: TUNNEL_BUILD_OK, TUNNEL_DATA: TUNNEL_ACK,
                TUNNEL_CLOSE: TUNNEL_ACK})
KINDS = {TUNNEL_BUILD_FAIL, APP_MESSAGE, APP_ACK} | set(REPLIES) | set(REPLIES.values()) | {ERROR}


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def frame(kind, payload, request_id=None, flags=0):
    if len(payload) > CFG["max_payload"]:
        raise ValueError("Превышен размер кадра")
    return HEADER.pack(1, kind, flags, request_id or uuid.uuid4().bytes, len(payload)) + payload


async def read_frame(reader):
    async with asyncio.timeout(CFG["timeout"]):
        raw = await reader.readexactly(HEADER.size)
        version, kind, flags, ident, length = HEADER.unpack(raw)
        if version != 1 or kind not in KINDS or length > CFG["max_payload"]:
            raise ValueError("Недопустимый заголовок")
        if flags not in (0, 1, 3):
            raise ValueError("Неподдерживаемые флаги")
        return kind, flags, ident, await reader.readexactly(length)
