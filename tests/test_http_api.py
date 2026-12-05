"""
Tests for the JSON-over-HTTP front end. No MySQL or network needed: the
server's process() is replaced by a fake that answers from a dict.
"""

import json
import time
import asyncio
import binascii
import unittest
from ecdsa import VerifyingKey, SECP256k1
from aionetiface import IP4, IP6
from namebump.packet import Packet
from namebump.keypair import Keypair
from namebump.defs import OP_GET, OP_PUT, OP_DEL
from namebump.http_api import (
    HttpApi,
    HttpError,
    pkt_to_json,
    client_address,
    decode_packet_hex,
)


class FakeClock:
    def time(self):
        return time.time()


class FakeServ:
    """Stands in for Server.process: a dict store that checks signatures."""

    def __init__(self):
        self.sys_clock = FakeClock()
        self.store = {}
        self.calls = []

    async def process(self, pkt, client_ip, af):
        self.calls.append((pkt.op, client_ip, af))
        if pkt.op == OP_GET:
            if pkt.name in self.store:
                value, owner, updated = self.store[pkt.name]
                return Packet(OP_GET, pkt.name, value, vkc=owner, updated=updated, pkid=pkt.pkid)
            return Packet(OP_GET, pkt.name, b"", updated=0, pkid=pkt.pkid)
        vk = VerifyingKey.from_string(pkt.vkc, curve=SECP256k1)
        vk.verify(pkt.sig, pkt.get_msg_to_sign())  # raises BadSignatureError
        if pkt.op == OP_PUT:
            self.store[pkt.name] = (pkt.value, pkt.vkc, pkt.updated)
        if pkt.op == OP_DEL:
            self.store.pop(pkt.name, None)
        return pkt


def signed_hex(pkt, kp):
    msg = pkt.get_msg_to_sign()
    return binascii.hexlify(msg + kp.private.sign(msg)).decode("ascii")


async def http(port, method, path, body=None, headers=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    data = b"" if body is None else json.dumps(body).encode("utf-8")
    lines = ["{0} {1} HTTP/1.1".format(method, path), "Host: x"]
    for k, v in (headers or {}).items():
        lines.append("{0}: {1}".format(k, v))
    if body is not None:
        lines.append("Content-Type: application/json")
        lines.append("Content-Length: {0}".format(len(data)))
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + data)
    raw = await reader.read()
    writer.close()
    head, _, payload = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    return status, (json.loads(payload.decode("utf-8")) if payload else None), head


class TestHelpers(unittest.TestCase):
    def test_pkt_to_json_get_found(self):
        kp = Keypair.generate()
        out = pkt_to_json(Packet(OP_GET, b"n", b"hello", vkc=kp.vkc, updated=5.0))
        self.assertTrue(out["ok"])
        self.assertTrue(out["found"])
        self.assertEqual(out["value"], "hello")
        self.assertEqual(out["value_hex"], "68656c6c6f")
        self.assertEqual(out["owner"], binascii.hexlify(kp.vkc).decode())

    def test_pkt_to_json_get_missing_and_binary(self):
        out = pkt_to_json(Packet(OP_GET, b"n", b"", updated=0))
        self.assertFalse(out["found"])
        out = pkt_to_json(Packet(OP_GET, b"n", b"\xff\xfe", updated=1))
        self.assertIsNone(out["value"])
        self.assertEqual(out["value_hex"], "fffe")

    def test_pkt_to_json_put_rejected(self):
        out = pkt_to_json(Packet(OP_PUT, b"n", b"", updated=0))
        self.assertFalse(out["ok"])
        self.assertIn("limit", out["error"])

    def test_client_address_trusts_xff_only_from_loopback(self):
        hdr = {"x-forwarded-for": "6.6.6.6, 203.0.113.9"}
        self.assertEqual(client_address("127.0.0.1", hdr), ("203.0.113.9", IP4))
        self.assertEqual(client_address("198.51.100.1", hdr), ("198.51.100.1", IP4))
        self.assertEqual(client_address("127.0.0.1", hdr, trust_proxy=False), ("127.0.0.1", IP4))
        hdr6 = {"x-forwarded-for": "2001:db8::1"}
        self.assertEqual(client_address("::1", hdr6), ("2001:db8::1", IP6))
        self.assertEqual(client_address("::ffff:192.0.2.4", {}), ("192.0.2.4", IP4))
        with self.assertRaises(HttpError):
            client_address("127.0.0.1", {"x-forwarded-for": "nonsense"})

    def test_decode_packet_hex_rejects(self):
        for bad in (None, 5, "zz", "00" * 10):
            with self.assertRaises(HttpError):
                decode_packet_hex(bad)
        kp = Keypair.generate()
        pkt = Packet(OP_PUT, b"n", b"v", kp.vkc, updated=time.time())
        pkt.reply_pk = b"\x02" * 33
        with self.assertRaises(HttpError):
            decode_packet_hex(signed_hex(pkt, kp))


class TestHttpRoundTrip(unittest.TestCase):
    def run_async(self, coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    def test_put_get_delete(self):
        async def body():
            serv = FakeServ()
            api = await HttpApi(serv, port=0).start()
            port = api.server.sockets[0].getsockname()[1]
            kp = Keypair.generate()
            try:
                status, info, head = await http(port, "GET", "/namebump/api/")
                self.assertEqual(status, 200)
                self.assertEqual(info["service"], "namebump")
                self.assertIn(b"Access-Control-Allow-Origin: *", head)

                status, out, _ = await http(port, "GET", "/get?name=abc")
                self.assertEqual((status, out["found"]), (200, False))

                put = Packet(OP_PUT, b"abc", b"v1", kp.vkc, updated=time.time())
                status, out, _ = await http(
                    port, "POST", "/namebump/api/request",
                    {"packet": signed_hex(put, kp)},
                    {"X-Forwarded-For": "203.0.113.7"},
                )
                self.assertEqual((status, out["ok"], out["op"]), (200, True, "put"))
                self.assertEqual(serv.calls[-1], (OP_PUT, "203.0.113.7", IP4))

                status, out, _ = await http(port, "GET", "/get?name=abc")
                self.assertEqual((out["found"], out["value"]), (True, "v1"))

                # Tampered packet: value changed after signing.
                bad = signed_hex(Packet(OP_PUT, b"abc", b"v2", kp.vkc, updated=time.time()), kp)
                bad = bad.replace(binascii.hexlify(b"v2").decode(), binascii.hexlify(b"v3").decode(), 1)
                status, out, _ = await http(port, "POST", "/request", {"packet": bad})
                self.assertEqual((status, out["error"]), (400, "bad signature"))

                dele = Packet(OP_DEL, b"abc", vkc=kp.vkc, updated=time.time())
                status, out, _ = await http(port, "POST", "/request", {"packet": signed_hex(dele, kp)})
                self.assertEqual((status, out["op"]), (200, "del"))
                status, out, _ = await http(port, "GET", "/get?name=abc")
                self.assertFalse(out["found"])

                status, out, _ = await http(port, "OPTIONS", "/request")
                self.assertEqual(status, 204)
                status, out, _ = await http(port, "GET", "/nope")
                self.assertEqual(status, 404)
                status, out, _ = await http(port, "GET", "/request")
                self.assertEqual(status, 405)
                status, out, _ = await http(port, "POST", "/request", {"packet": "00"})
                self.assertEqual(status, 400)
            finally:
                await api.close()

        self.run_async(body())


if __name__ == "__main__":
    unittest.main()


class TestStaleReplies(unittest.TestCase):
    """Client.return_resp must skip replies meant for an earlier request."""

    def test_skips_other_pkids(self):
        from unittest import mock
        from aionetiface.vendor.ecies import encrypt
        from namebump.client import Client
        from namebump.client import PK

        client = Client(("127.0.0.1", 5300), PK)
        stale = Packet(OP_GET, b"n", b"", updated=0, pkid=111)          # old "not found"
        good = Packet(OP_GET, b"n", b"value", updated=5.0, pkid=222)
        frames = [encrypt(client.reply_pk, p.pack()) for p in (stale, good)]

        async def fake_recv(pipe):
            return frames.pop(0)

        async def body():
            with mock.patch("namebump.client.proto_recv", fake_recv):
                return await client.return_resp(object(), 222)

        loop = asyncio.new_event_loop()
        try:
            resp = loop.run_until_complete(body())
        finally:
            loop.close()
        self.assertEqual((resp.pkid, resp.value), (222, b"value"))
