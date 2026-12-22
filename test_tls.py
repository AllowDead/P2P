"""Локальные тесты OpenSSL в памяти. Сетевые соединения здесь не открываются."""
import ssl
import unittest
import tempfile
from pathlib import Path
from secure import Authority, context


def trial(case):
    with tempfile.TemporaryDirectory() as folder:
        ca = Authority()
        a = ca.provision(Path(folder)/"a")
        b = ca.provision(Path(folder)/"b")
        client, server = context(a), context(b, True)
        if case == "foreign_ca":
            client = context(Authority().provision(Path(folder)/"c"))
        if case == "foreign_client":
            server = context(Authority().provision(Path(folder)/"d"), True)
            client.load_verify_locations(cafile=str(Path(folder)/"d"/"root.pem"))
        if case == "tls12":
            client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_2
        ci, co, si, so = [ssl.MemoryBIO() for _ in range(4)]
        left = client.wrap_bio(ci, co)
        right = server.wrap_bio(si, so, server_side=True)
        for turn in range(12):
            complete = True
            for endpoint, output, incoming in ((left, co, si), (right, so, ci)):
                try:
                    endpoint.do_handshake()
                except ssl.SSLWantReadError:
                    complete = False
                sample = bytearray(output.read())
                if turn == 0 and endpoint is left and case == "handshake":
                    sample[12] ^= 1  # изменение random в учебном ClientHello
                if sample:
                    incoming.write(sample)
            if complete:
                break
        if not complete:
            raise RuntimeError("Handshake incomplete")
        left.write(b"unit-test")
        message = bytearray(co.read())
        if case == "ciphertext":
            message[-1] ^= 1
        si.write(message)
        if right.read() != b"unit-test":
            raise RuntimeError("Wrong plaintext")
        if case == "tls_duplicate":
            si.write(message)
            right.read()
        return right.version()


def negative_tls():
    result = {}
    if trial("valid") != "TLSv1.3":
        raise RuntimeError("Positive TLS control failed")
    for case in ("handshake", "ciphertext", "foreign_ca", "foreign_client", "tls12", "tls_duplicate"):
        try:
            trial(case)
        except ssl.SSLError as exc:
            result[case] = exc.reason
        else:
            raise AssertionError(case)
    return result


class ChannelTests(unittest.TestCase):
    def test_control(self):
        self.assertEqual(trial("valid"), "TLSv1.3")

    def test_rejections(self):
        self.assertEqual(len(negative_tls()), 6)
