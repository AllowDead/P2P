"""Запись реальных TLS records тестового соединения в Wireshark Upper PDU."""
import asyncio
import struct
import time
from contextlib import asynccontextmanager


def write_pcap(path, records):
    with path.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 252))
        for timestamp, source, dest, record in records:
            def tag(number, value):
                return struct.pack("!HH", number, len(value)) + value
            ip = bytes([127, 0, 0, 1])
            header = (tag(12, b"tls\0") + tag(20, ip) + tag(21, ip)
                      + tag(24, struct.pack("!I", 2)) + tag(25, struct.pack("!I", source))
                      + tag(26, struct.pack("!I", dest)) + bytes(4))
            packet = header + record
            file.write(struct.pack("<IIII", *divmod(timestamp, 1000000), len(packet), len(packet)))
            file.write(packet)


@asynccontextmanager
async def capture(port, records):
    # Прозрачная копия только одного локального контрольного потока.
    done = asyncio.Event()
    async def stream(reader, writer, src, dst):
        try:
            while True:
                head = await reader.readexactly(5)
                body = await reader.readexactly(int.from_bytes(head[3:], "big"))
                records.append((time.time_ns()//1000, src, dst, head+body))
                writer.write(head+body)
                await writer.drain()
        except (EOFError, OSError):
            pass
        finally:
            writer.close()

    async def local(reader, writer):
        try:
            upstream, sock = await asyncio.open_connection("127.0.0.1", port)
            client = sock.get_extra_info("sockname")[1]
            await asyncio.gather(stream(reader, sock, client, port),
                                 stream(upstream, writer, port, client))
        finally:
            writer.close()
            done.set()

    async with await asyncio.start_server(local, "127.0.0.1", 0) as listener:
        yield listener.sockets[0].getsockname()
        await asyncio.wait_for(done.wait(), 5)
