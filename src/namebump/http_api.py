"""
JSON-over-HTTP front end for a namebump server.

Browsers can't open raw TCP / UDP sockets, so a web page can't speak the
native protocol. This listener exposes the same operations as small JSON
endpoints. It is meant to sit behind a TLS reverse proxy (Apache / nginx)
on localhost: TLS replaces the ECIES layer of the native protocol, so
request packets travel as plain hex inside HTTPS.

Endpoints (paths are relative to wherever the proxy mounts the API):

    GET  /            service info: version, server time, wire limits
    GET  /time        {"ok": true, "time": <server unix time>}
    GET  /get?name=N  look a name up (unsigned, like the native GET)
    POST /request     body {"packet": "<hex>"}: a signed PUT / DEL / USAGE
                      (or GET) packet, byte-for-byte what the native client
                      encrypts -- Packet.get_msg_to_sign() + signature --
                      with reply_pk left as zeros (there is no ECIES reply).

Every reply is JSON. Packet replies look like:

    {"ok": true, "op": "get", "name": "...", "found": true,
     "value": "<utf-8 text or null>", "value_hex": "...",
     "updated": 1789000000.0, "owner": "<33-byte pk hex or null>",
     "pkid": 123}

"ok" is false when a PUT was refused (per-IP name limit). Errors are
{"ok": false, "error": "..."} with a 4xx / 5xx status.

The per-IP name quota keys on the client's address. Behind a proxy that
is the last X-Forwarded-For entry, trusted only when the TCP peer is a
loopback address (i.e. the proxy itself).
"""

import json
import asyncio
import binascii
import ipaddress
from urllib.parse import urlsplit, parse_qs
from ecdsa import BadSignatureError
from aionetiface import IP4, IP6, log, log_exception, fstr
from .packet import Packet
from .defs import (
    OP_GET,
    OP_PUT,
    OP_DEL,
    OP_ERROR,
    OP_USAGE,
    NB_NAME_LEN,
    NB_VAL_LEN,
    MAX_REQUEST_TTL,
    DEFAULT_REQUEST_TTL,
    CLOCK_SKEW_SLACK,
)

API_VERSION = 1
MAX_HEADER_BYTES = 8192
MAX_BODY_BYTES = 16384
READ_TIMEOUT = 10
HEADER_LEN = 59  # Fixed Packet header size (see packet.py).

OP_NAMES = {
    OP_GET: "get",
    OP_PUT: "put",
    OP_DEL: "del",
    OP_ERROR: "error",
    OP_USAGE: "usage",
}

REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    500: "Internal Server Error",
}


class HttpError(Exception):
    """An error with an HTTP status, reported to the client as JSON."""

    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status
        self.msg = msg


def bytes_to_text(buf):
    """Return buf as text if it is valid UTF-8, else None."""
    if buf is None:
        return None
    try:
        return bytes(buf).decode("utf-8")
    except UnicodeDecodeError:
        return None


def pkt_to_json(pkt):
    """Describe a server reply packet as a JSON-friendly dict."""
    value = bytes(pkt.value or b"")
    updated = float(pkt.updated or 0)
    out = {
        "ok": True,
        "op": OP_NAMES.get(pkt.op, str(pkt.op)),
        "name": bytes(pkt.name or b"").decode("utf-8", "replace"),
        "value": bytes_to_text(value),
        "value_hex": binascii.hexlify(value).decode("ascii"),
        "updated": updated,
        "owner": binascii.hexlify(pkt.vkc).decode("ascii") if pkt.vkc else None,
        "pkid": int(pkt.pkid),
    }

    if pkt.op == OP_GET:
        out["found"] = updated != 0
    if pkt.op == OP_PUT:
        # The server zeroes updated when it refuses a put (name limit).
        out["ok"] = updated != 0
        if not out["ok"]:
            out["error"] = "put rejected (per-IP name limit)"
    if pkt.op == OP_USAGE:
        try:
            out["usage"] = json.loads(value.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            out["usage"] = None
    return out


def normalise_ip(ip_str):
    """Return (ip_text, af) for an address string, unwrapping v4-mapped v6."""
    ip = ipaddress.ip_address(ip_str.strip().split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.version == 6:
        return str(ip), IP6
    return str(ip), IP4


def client_address(peer_ip, headers, trust_proxy=True):
    """Work out the requester's address and AF.

    The X-Forwarded-For header is only believed when the connection comes
    from loopback (the local reverse proxy). The proxy appends the real
    peer, so the last entry is the one it vouches for -- anything before it
    came from the client and could be forged.
    """
    ip_text, af = normalise_ip(peer_ip)
    xff = headers.get("x-forwarded-for", "")
    if trust_proxy and xff and ipaddress.ip_address(ip_text).is_loopback:
        last = xff.split(",")[-1].strip()
        try:
            return normalise_ip(last)
        except ValueError:
            raise HttpError(400, "bad X-Forwarded-For")
    return ip_text, af


def decode_packet_hex(packet_hex):
    """Turn the hex in a POST body into a Packet, or raise HttpError(400)."""
    if not isinstance(packet_hex, str):
        raise HttpError(400, "packet must be a hex string")
    try:
        buf = binascii.unhexlify(packet_hex.strip())
    except (binascii.Error, ValueError):
        raise HttpError(400, "packet is not valid hex")
    if len(buf) < HEADER_LEN:
        raise HttpError(400, "packet too short")
    try:
        pkt = Packet.unpack(buf)
    except Exception:
        raise HttpError(400, "packet could not be decoded")
    if pkt.op not in (OP_GET, OP_PUT, OP_DEL, OP_USAGE):
        raise HttpError(400, "unsupported op")
    if pkt.reply_pk is not None:
        # The signature covers reply_pk. Over HTTP there is no encrypted
        # reply, so clients sign with it zeroed. Refusing anything else
        # also stops a captured native packet being replayed here.
        raise HttpError(400, "reply_pk must be zero over HTTP")
    return pkt


class HttpApi:
    """Minimal asyncio HTTP/1.1 server (one request per connection)."""

    def __init__(self, serv, host="127.0.0.1", port=5301, trust_proxy=True):
        self.serv = serv
        self.host = host
        self.port = port
        self.trust_proxy = trust_proxy
        self.server = None

    async def start(self):
        """Begin listening; return self."""
        self.server = await asyncio.start_server(
            self.handle_conn, self.host, self.port, limit=MAX_HEADER_BYTES
        )
        log(fstr("[http] listening on {0}:{1}", (self.host, self.port)))
        return self

    async def close(self):
        """Stop listening."""
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    def now(self):
        """Server time (the same clock signed requests are checked against)."""
        return float(self.serv.sys_clock.time())

    async def read_request(self, reader):
        """Read one request: return (method, target, headers, body) or None."""
        try:
            head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), READ_TIMEOUT
            )
        except (asyncio.LimitOverrunError, ValueError):
            raise HttpError(413, "headers too large")
        except asyncio.IncompleteReadError:
            return None

        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            raise HttpError(400, "bad request line")
        method, target, _ = parts

        headers = {}
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                raise HttpError(400, "bad header")
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

        body = b""
        if "transfer-encoding" in headers:
            raise HttpError(400, "chunked bodies are not supported")
        if "content-length" in headers:
            try:
                size = int(headers["content-length"])
            except ValueError:
                raise HttpError(400, "bad Content-Length")
            if size < 0 or size > MAX_BODY_BYTES:
                raise HttpError(413, "body too large")
            if size:
                body = await asyncio.wait_for(
                    reader.readexactly(size), READ_TIMEOUT
                )

        return method.upper(), target, headers, body

    def write_response(self, writer, status, payload, head_only=False):
        """Write a JSON (or empty, for 204) response."""
        body = b""
        if status != 204:
            body = json.dumps(payload).encode("utf-8")
        lines = [
            "HTTP/1.1 {0} {1}".format(status, REASONS.get(status, "Error")),
            "Content-Type: application/json; charset=utf-8",
            "Content-Length: {0}".format(len(body)),
            "Cache-Control: no-store",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Methods: GET, POST, OPTIONS",
            "Access-Control-Allow-Headers: Content-Type",
            "Access-Control-Max-Age: 86400",
            "Connection: close",
            "",
            "",
        ]
        writer.write("\r\n".join(lines).encode("latin-1"))
        if not head_only:
            writer.write(body)

    async def route(self, method, target, headers, body, peer_ip):
        """Dispatch one request; return (status, payload)."""
        url = urlsplit(target)
        path = url.path.rstrip("/") or "/"
        # Accept the API mounted under any prefix (/namebump/api/get ...).
        leaf = path.rsplit("/", 1)[-1] if path != "/" else ""

        if method == "OPTIONS":
            return 204, None

        if leaf in ("", "api", "status"):
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "use GET")
            return 200, {
                "ok": True,
                "service": "namebump",
                "api": API_VERSION,
                "time": self.now(),
                "limits": {
                    "name_len": NB_NAME_LEN,
                    "value_len": NB_VAL_LEN,
                    "default_ttl": DEFAULT_REQUEST_TTL,
                    "max_ttl": MAX_REQUEST_TTL,
                    "clock_skew_slack": CLOCK_SKEW_SLACK,
                },
            }

        if leaf == "time":
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "use GET")
            return 200, {"ok": True, "time": self.now()}

        if leaf == "get":
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "use GET")
            names = parse_qs(url.query).get("name")
            if not names or not names[0]:
                raise HttpError(400, "missing ?name=")
            name = names[0].encode("utf-8")
            if len(name) > NB_NAME_LEN:
                raise HttpError(400, "name longer than {0} bytes".format(NB_NAME_LEN))
            ip_text, af = client_address(peer_ip, headers, self.trust_proxy)
            pkt = Packet(OP_GET, name, updated=self.now())
            resp = await self.serv.process(pkt, ip_text, af)
            return 200, pkt_to_json(resp)

        if leaf == "request":
            if method != "POST":
                raise HttpError(405, "use POST")
            try:
                doc = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise HttpError(400, "body must be JSON")
            if not isinstance(doc, dict):
                raise HttpError(400, "body must be a JSON object")
            pkt = decode_packet_hex(doc.get("packet"))
            ip_text, af = client_address(peer_ip, headers, self.trust_proxy)
            resp = await self.serv.process(pkt, ip_text, af)
            return 200, pkt_to_json(resp)

        raise HttpError(404, "no such endpoint")

    async def handle_conn(self, reader, writer):
        """Serve one HTTP request on a fresh connection."""
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else "127.0.0.1"
        method = None
        try:
            try:
                req = await self.read_request(reader)
                if req is None:
                    return
                method, target, headers, body = req
                status, payload = await self.route(
                    method, target, headers, body, peer_ip
                )
            except HttpError as exc:
                status, payload = exc.status, {"ok": False, "error": exc.msg}
            except asyncio.TimeoutError:
                status, payload = 400, {"ok": False, "error": "request timed out"}
            except BadSignatureError:
                status, payload = 400, {"ok": False, "error": "bad signature"}
            except (ValueError, KeyError, PermissionError, AssertionError) as exc:
                # Request validation failures raised by Server.process
                # (expired, ttl out of range, missing signature...).
                status, payload = 400, {"ok": False, "error": str(exc) or "bad request"}
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log(fstr("[http] UNHANDLED EXC from {0}: {1}", (peer_ip, exc)))
                log_exception()
                status, payload = 500, {"ok": False, "error": "server error"}

            self.write_response(writer, status, payload, head_only=(method == "HEAD"))
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
