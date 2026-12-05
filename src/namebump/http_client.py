"""
Small blocking client for the namebump JSON-over-HTTP API (http_api.py).

    api = HttpClient("https://www.warpgate.io/namebump/api")
    api.put("myname", b"value", keypair)
    api.get("myname")["value"]
    api.delete("myname", keypair)

Requests are the native packets (signed the same way), sent as hex; TLS
does the job the ECIES layer does in the native protocol. Standard
library only.
"""

import json
import time
import binascii
import urllib.error
import urllib.parse
import urllib.request
from .packet import Packet
from .defs import OP_PUT, OP_DEL, DO_BUMP

USER_AGENT = "namebump-http-client"


class HttpApiError(Exception):
    """The API answered with ok=false (or an HTTP error status)."""

    def __init__(self, msg, status=None, reply=None):
        super().__init__(msg)
        self.status = status
        self.reply = reply


class HttpClient:
    """Blocking client for one namebump HTTP API base URL."""

    def __init__(self, base_url, timeout=10):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.clock_offset = None

    def call(self, path, body=None):
        """GET (body None) or POST JSON to base_url/path; return the decoded reply."""
        url = self.base_url + "/" + path
        data = None
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                reply = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                reply = json.loads(exc.read().decode("utf-8"))
            except Exception:
                reply = {"ok": False, "error": "HTTP {0}".format(exc.code)}
            raise HttpApiError(reply.get("error") or str(exc), exc.code, reply)
        return reply

    def time(self):
        """Server time, corrected for the measured offset (fetched once)."""
        if self.clock_offset is None:
            start = time.time()
            server = float(self.call("time")["time"])
            rtt = time.time() - start
            self.clock_offset = server - (start + rtt / 2)
        return time.time() + self.clock_offset

    def get(self, name):
        """Look name up; return the reply dict (found / value / value_hex / updated)."""
        return self.call("get?name=" + urllib.parse.quote(name, safe=""))

    def signed(self, pkt, kp):
        """Sign pkt with kp, POST it, and return the reply (raises if ok is false)."""
        msg = pkt.get_msg_to_sign()
        sig = kp.private.sign(msg)
        packet_hex = binascii.hexlify(msg + sig).decode("ascii")
        reply = self.call("request", {"packet": packet_hex})
        if not reply.get("ok"):
            raise HttpApiError(reply.get("error") or "request failed", reply=reply)
        return reply

    def put(self, name, value, kp, behavior=DO_BUMP, ttl=None):
        """Store value under name, owned by kp."""
        pkt = Packet(OP_PUT, name, value, kp.vkc, None, self.time(), behavior, ttl=ttl)
        return self.signed(pkt, kp)

    def delete(self, name, kp, ttl=None):
        """Delete name (kp must be its owner)."""
        pkt = Packet(OP_DEL, name, vkc=kp.vkc, updated=self.time(), ttl=ttl)
        return self.signed(pkt, kp)
