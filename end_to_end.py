"""Сквозной TLS поверх туннеля. Только конечные узлы видят внутренний кадр."""
import json
import ssl
from secure import check_tls
from wire import HEADER, APP_MESSAGE, APP_ACK, encode, frame

MAX_TEXT = 4096


def check_text(text):
    if not isinstance(text, str) or not text.strip() or len(text.encode()) > MAX_TEXT:
        raise ValueError("Нужен непустой текст до 4096 байт UTF-8")


class Channel:
    def __init__(self, ctx, expected, server=False):
        self.input = ssl.MemoryBIO()
        self.output = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.input, self.output, server_side=server)
        self.expected = expected
        self.ready = False

    def handshake(self):
        try:
            self.tls.do_handshake()
        except ssl.SSLWantReadError:
            return
        check_tls(self.tls, self.expected)
        self.ready = True

    def pack(self, kind, ident, body):
        data = frame(kind, encode(body), bytes.fromhex(ident), int(kind == APP_ACK))
        if self.tls.write(data) != len(data):
            raise ValueError("Неполная запись TLS")
        return self.output.read()

    def unpack(self, expected):
        # Один запрос за раз. Все TLS-записи одного кадра приходят в одном RPC.
        def take(size):
            data = bytearray()
            while len(data) < size:
                part = self.tls.read(size - len(data))
                if not part:
                    raise EOFError("Закрыт сквозной канал")
                data.extend(part)
            return data
        version, kind, flags, ident, size = HEADER.unpack(take(HEADER.size))
        if (version, kind, flags) != (1, expected, int(expected == APP_ACK)) or size > 30000:
            raise ValueError("Неверный внутренний кадр")
        return ident.hex(), json.loads(take(size))

    def receive(self, data, deliver):
        self.input.write(data)
        if not self.ready:
            self.handshake()
            return self.output.read()
        ident, body = self.unpack(APP_MESSAGE)
        if not isinstance(body, dict):
            raise ValueError("Некорректное сообщение")
        status = "alive" if body == {"ping": True} else deliver(self.expected, ident, body["text"])
        return self.pack(APP_ACK, ident, {"status": status})
