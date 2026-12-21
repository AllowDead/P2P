"""Идентичность, каноническая подпись записи и проверка версии."""
import hashlib
import ipaddress
import json
import os
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from wire import BITS, CFG, encode


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identifier(data):
    return digest(data)[:BITS // 4]


def key_for(node_id):
    return identifier(("node:" + node_id).encode("ascii"))


def check_id(value, width=BITS // 4):
    if not isinstance(value, str) or len(value) != width or bytes.fromhex(value).hex() != value:
        raise ValueError("Неверный идентификатор")
    return value


def endpoint(addr):
    if not isinstance(addr, (list, tuple)) or len(addr) != 2 or not isinstance(addr[0], str):
        raise ValueError("Неверный формат адреса")
    host, port = addr
    if ipaddress.IPv4Address(host).is_unspecified or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Неверный адрес")
    return host, port


def check_peer(peer):
    public = bytes.fromhex(check_id(peer["public"], 64))
    if identifier(public) != check_id(peer["id"]):
        raise ValueError("Ключ не соответствует NodeID")
    endpoint(peer["addr"])
    return peer


class Identity:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / "identity.key"
        if not path.exists():
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                    serialization.NoEncryption())
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
                file.write(raw)
        self.key = Ed25519PrivateKey.from_private_bytes(path.read_bytes())
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public, self.id = raw.hex(), identifier(raw)

    def issue(self, addr):
        path = self.directory / "sequence"
        seq = int(path.read_text()) + 1 if path.exists() else 1
        tmp = path.with_suffix(".tmp")
        tmp.write_text(str(seq))
        tmp.replace(path)
        now = int(time.time())
        record = dict(node_id=self.id, identity_public_key=self.public, addresses=[list(addr)],
                      sequence_number=seq, issued_at=now, expires_at=now + CFG["ttl"])
        return dict(record, signature=self.key.sign(encode(record)).hex())


def verify(record, key, now=None):
    if not isinstance(record, dict) or len(encode(record)) > 4096:
        raise ValueError("Недопустимый размер записи")
    body = dict(record)
    signature = bytes.fromhex(body.pop("signature"))
    if set(body) != {"node_id", "identity_public_key", "addresses", "sequence_number", "issued_at", "expires_at"}:
        raise ValueError("Неверные поля записи")
    public = bytes.fromhex(check_id(body["identity_public_key"], 64))
    if identifier(public) != body["node_id"] or key_for(body["node_id"]) != key:
        raise ValueError("Подмена владельца или ключа записи")
    if not isinstance(body["addresses"], list) or not body["addresses"]:
        raise ValueError("Нет адреса")
    for addr in body["addresses"]:
        endpoint(addr)
    issued, expires, seq = body["issued_at"], body["expires_at"], body["sequence_number"]
    now = time.time() if now is None else now
    if any(type(x) is not int for x in (issued, expires, seq)) or seq < 1:
        raise ValueError("Неверный номер или время")
    if not issued <= now < expires or expires - issued > CFG["ttl"]:
        raise ValueError("Недействительный срок записи")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, encode(body))
    except InvalidSignature as exc:
        raise ValueError("Неверная подпись") from exc


class Records:
    def __init__(self, directory):
        self.path = Path(directory) / "versions.json"
        self.versions = json.loads(self.path.read_text()) if self.path.exists() else {}
        self.values = {}

    def accept(self, key, record, store=False):
        verify(record, key)
        seq, fingerprint = record["sequence_number"], digest(encode(record))
        old, previous = self.versions.get(key, [0, ""])
        if seq < old or (seq == old and previous != fingerprint):
            raise ValueError("Откат или конфликт версии")
        if seq > old:
            self.versions[key] = [seq, fingerprint]
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.versions))
            tmp.replace(self.path)
        if store:
            self.values[key] = record

    def get(self, key):
        record = self.values.get(key)
        if record:
            try:
                self.accept(key, record)
            except ValueError:
                del self.values[key]
                return None
        return record
