"""
End-to-end health check for a live namebump server.

Runs a full put -> get -> delete -> get cycle on every path a client can
take and writes the result as JSON (for a status page):

    ipv4/tcp, ipv4/udp, ipv6/tcp, ipv6/udp   native protocol, one path each
                                             (the normal client races them,
                                             which would hide a broken one)
    http                                     the JSON API (optional, --http-url)

It also keeps a "canary" name alive: a fixed name holding a fixed value
that a web page can fetch as an independent read check. The canary is
re-put when missing, wrong, or older than --canary-refresh seconds, so
the server's 30-day expiry never removes it.

Usage:
    python -m namebump.healthcheck --gen-key KEYFILE
    python -m namebump.healthcheck --key-file KEYFILE --out status.json \\
        [--http-url https://host/namebump/api] [--dest host:5300] [--pk HEX]

Test names are derived from the key, so nobody else can squat them and a
failed delete leaves at most one stale name per path (reused next run).
Exit status: 0 when every path passed, 1 otherwise.
"""

import os
import sys
import json
import time
import hashlib
import asyncio
import argparse
import binascii
from ecdsa import SECP256k1, SigningKey
from aionetiface import TCP, UDP, IP4, IP6, h_to_b, async_run
from .client import Client, DEST, PK
from .keypair import Keypair
from .http_client import HttpClient

STEP_TIMEOUT = 20
CANARY_VALUE = "warpgate netstats canary v1"
CANARY_REFRESH = 3 * 86400


class PathClient(Client):
    """A Client pinned to one address family and one transport.

    The stock Client races TCP against UDP (and v4 against v6 for GETs)
    and returns the first answer, which is right for users but would let
    a dead path hide behind a working one in a health check.
    """

    def __init__(self, dest, dest_pk, af, proto):
        super().__init__(dest, dest_pk, proto=proto)
        self.only_af = af

    async def start(self):
        await super().start()
        if self.only_af not in self.afs:
            raise ConnectionError("no route to the server on this address family")
        self.af = self.only_af
        self.afs = [self.only_af]
        return self

    async def race_request(self, build_attempt):
        return await build_attempt(self.proto)

    async def race_get_paths(self, build_attempt):
        return await build_attempt(self.af, self.proto)


def load_keypair(path):
    """Read a hex secp256k1 private key file into a Keypair."""
    with open(path, "r") as fp:
        sk = SigningKey.from_string(h_to_b(fp.read().strip()), curve=SECP256k1)
    return Keypair(sk)


def gen_key(path):
    """Write a new private key (mode 600) to path."""
    sk = SigningKey.generate(curve=SECP256k1)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fp:
        fp.write(binascii.hexlify(sk.to_string()).decode("ascii") + "\n")
    return Keypair(sk)


def key_tag(kp):
    """Short stable tag derived from the public key."""
    return hashlib.sha256(kp.vkc).hexdigest()[:10]


def canary_name(kp):
    """The canary name for this key."""
    return "canary-" + key_tag(kp)


def value_text(value):
    """Bytes / str / None -> str (or None)."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class Steps:
    """Times a sequence of steps; the first failure ends the sequence."""

    def __init__(self):
        self.steps = []
        self.error = None

    async def run(self, op, coro_factory, check=None):
        if self.error is not None:
            return None
        start = time.time()
        try:
            result = await asyncio.wait_for(coro_factory(), STEP_TIMEOUT)
            problem = check(result) if check else None
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            result, problem = None, "timed out after {0}s".format(STEP_TIMEOUT)
        except Exception as exc:
            result = None
            problem = "{0}: {1}".format(type(exc).__name__, str(exc) or "(no message)")
        ms = round((time.time() - start) * 1000, 1)
        self.steps.append({"op": op, "ok": problem is None, "ms": ms})
        if problem is not None:
            self.error = "{0}: {1}".format(op, problem)
        return result


def expect_value(want):
    """Check a reply carries value want."""
    def check(got):
        got = value_text(got)
        if got != want:
            return "expected {0!r}, got {1!r}".format(want, got)
        return None
    return check


def expect_gone(got):
    """Check a reply says the name no longer exists."""
    if value_text(got):
        return "name still present after delete ({0!r})".format(value_text(got))
    return None


async def native_path(dest, dest_pk, af, proto, kp, name):
    """put / get / delete / get over one (af, proto); return a path result."""
    label = "{0}/{1}".format("ipv4" if af == IP4 else "ipv6", "tcp" if proto == TCP else "udp")
    s = Steps()
    nonce = "hc {0:.0f} {1}".format(time.time(), binascii.hexlify(os.urandom(4)).decode())
    client = await s.run("connect", lambda: PathClient(dest, dest_pk, af, proto).start())
    if client is not None:
        await s.run("put", lambda: client.put(name, nonce, kp))
        await s.run("get", lambda: client.get(name), lambda r: expect_value(nonce)(r.value))
        await s.run("delete", lambda: client.delete(name, kp))
        await s.run("get_deleted", lambda: client.get(name), lambda r: expect_gone(r.value))
    return {"id": label, "ok": s.error is None, "error": s.error, "steps": s.steps}


async def http_path(url, kp, name):
    """The same cycle through the JSON API."""
    loop = asyncio.get_event_loop()
    api = HttpClient(url)

    def blocking(fn, *args):
        return lambda: loop.run_in_executor(None, fn, *args)

    s = Steps()
    nonce = "hc {0:.0f} {1}".format(time.time(), binascii.hexlify(os.urandom(4)).decode())
    await s.run("time", blocking(api.time))
    await s.run("put", blocking(api.put, name, nonce, kp))
    await s.run("get", blocking(api.get, name), lambda r: expect_value(nonce)(r.get("value")))
    await s.run("delete", blocking(api.delete, name, kp))
    await s.run(
        "get_deleted", blocking(api.get, name),
        lambda r: expect_gone(r.get("value") if r.get("found") else None),
    )
    return {"id": "http", "ok": s.error is None, "error": s.error, "steps": s.steps}


async def keep_canary(dest, dest_pk, kp, value, refresh):
    """Make sure the canary holds value and isn't close to expiring."""
    name = canary_name(kp)
    out = {"name": name, "value": value, "ok": False, "refreshed": False, "error": None}
    try:
        client = await Client(dest, dest_pk)
        got = await asyncio.wait_for(client.get(name), STEP_TIMEOUT)
        stale = (time.time() - float(got.updated or 0)) > refresh
        if value_text(got.value) != value or stale:
            await asyncio.wait_for(client.put(name, value, kp), STEP_TIMEOUT)
            got = await asyncio.wait_for(client.get(name), STEP_TIMEOUT)
            out["refreshed"] = True
        out["updated"] = float(got.updated or 0)
        out["ok"] = value_text(got.value) == value
        if not out["ok"]:
            out["error"] = "canary holds {0!r}".format(value_text(got.value))
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        out["error"] = "{0}: {1}".format(type(exc).__name__, str(exc) or "(no message)")
    return out


async def run_check(args):
    """Run every path and return the status document."""
    kp = load_keypair(args.key_file)
    host, port = args.dest.rsplit(":", 1)
    dest = (host, int(port))
    dest_pk = h_to_b(args.pk)
    tag = key_tag(kp)
    started = time.time()

    paths = []
    for af in (IP4, IP6):
        for proto in (TCP, UDP):
            suffix = ("4" if af == IP4 else "6") + ("t" if proto == TCP else "u")
            name = "hc-{0}-{1}".format(tag, suffix)
            paths.append(await native_path(dest, dest_pk, af, proto, kp, name))
    if args.http_url:
        paths.append(await http_path(args.http_url, kp, "hc-{0}-h".format(tag)))

    canary = await keep_canary(dest, dest_pk, kp, args.canary_value, args.canary_refresh)

    return {
        "schema": 1,
        "service": "namebump",
        "server": args.dest,
        "http_api": args.http_url or None,
        "checked_at": time.time(),
        "duration_ms": round((time.time() - started) * 1000, 1),
        "interval_s": args.interval,
        "ok": all(p["ok"] for p in paths),
        "paths": paths,
        "canary": canary,
    }


def write_atomic(path, doc):
    """Write JSON to path via a temp file + rename, readable by the web server."""
    tmp = path + ".tmp"
    with open(tmp, "w") as fp:
        json.dump(doc, fp, indent=1)
        fp.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="namebump end-to-end health check")
    ap.add_argument("--gen-key", metavar="KEYFILE", help="create a key file and exit")
    ap.add_argument("--key-file", help="hex private key used for the test names")
    ap.add_argument("--out", help="write the status JSON here (default: stdout)")
    ap.add_argument("--dest", default="{0}:{1}".format(*DEST), help="server host:port")
    ap.add_argument("--pk", default=binascii.hexlify(PK).decode(), help="server public key (hex)")
    ap.add_argument("--http-url", help="base URL of the server's JSON API to test too")
    ap.add_argument("--canary-value", default=CANARY_VALUE)
    ap.add_argument("--canary-refresh", type=float, default=CANARY_REFRESH)
    ap.add_argument("--interval", type=int, default=300, help="advertised check interval (s)")
    args = ap.parse_args(argv)

    if args.gen_key:
        kp = gen_key(args.gen_key)
        print(json.dumps({"key_file": args.gen_key, "canary_name": canary_name(kp)}))
        return 0
    if not args.key_file:
        ap.error("--key-file is required")

    doc = async_run(run_check(args))
    if args.out:
        write_atomic(args.out, doc)
    else:
        print(json.dumps(doc, indent=1))
    return 0 if doc["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
