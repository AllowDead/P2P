"""Локальный выпуск сертификатов и проверка обоих участников TLS."""
import asyncio
import datetime as dt
import os
import ssl
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from identity import Identity, identifier
from wire import CFG

PEM = ser.Encoding.PEM


class Authority:
    """Закрытый ключ УЦ существует только в памяти оркестратора."""
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "P2P laboratory CA")])
        self.ca = self.issue(self.name, self.key.public_key(), True)

    def issue(self, name, key, ca=False):
        now = dt.datetime.now(dt.timezone.utc)
        builder = (x509.CertificateBuilder().issuer_name(self.name).subject_name(name)
                   .public_key(key).serial_number(x509.random_serial_number())
                   .not_valid_before(now-dt.timedelta(minutes=1))
                   .not_valid_after(now+dt.timedelta(days=7))
                   .add_extension(x509.BasicConstraints(ca, 0 if ca else None), critical=True)
                   .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True))
        if not ca:
            builder = builder.add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), False)
        return builder.sign(self.key, None)

    def provision(self, path):
        owner = Identity(path)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, owner.id)])
        cert = self.issue(name, owner.key.public_key())
        (Path(path)/"root.pem").write_bytes(self.ca.public_bytes(PEM))
        (Path(path)/"cert.pem").write_bytes(cert.public_bytes(PEM))
        return owner


def context(owner, server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        # Идентификатор проверяем по ключу сертификата до отправки кадра.
        ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.load_verify_locations(cafile=str(owner.directory/"root.pem"))
    # Передать OpenSSL ключ в PEM только на время загрузки контекста.
    import tempfile
    with tempfile.TemporaryDirectory(dir=owner.directory) as tmp:
        path = Path(tmp)/"key.pem"
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
            file.write(owner.key.private_bytes(PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        ctx.load_cert_chain(str(owner.directory/"cert.pem"), str(path))
    return ctx


def remote(writer, expected=None):
    tls = writer.get_extra_info("ssl_object")
    return check_tls(tls, expected)


def check_tls(tls, expected):
    if not tls or tls.version() != "TLSv1.3" or tls.session_reused:
        raise ValueError("TLS policy")
    key = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True)).public_key()
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Certificate key type")
    raw = key.public_bytes_raw()
    if expected is not None and identifier(raw) != expected:
        raise ValueError("Certificate NodeID mismatch")
    return raw.hex()


async def connect(ctx, addr, expected):
    if not expected:
        raise ValueError("Expected NodeID required")
    async with asyncio.timeout(CFG["timeout"]):
        reader, writer = await asyncio.open_connection(*addr, ssl=ctx, server_hostname="",
                                                       ssl_handshake_timeout=CFG["timeout"])
        try:
            public = remote(writer, expected)
            sid = await reader.readexactly(32)
            return reader, writer, sid, public
        except BaseException:
            writer.close()
            raise


if __name__ == "__main__":
    import sys
    ca = Authority()
    for path in sys.argv[1:]:
        print(path, ca.provision(Path(path)).id)
