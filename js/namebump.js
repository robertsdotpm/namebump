/*
 * namebump.js -- small browser / Node 18+ client for the namebump JSON API.
 *
 * Browsers can't open raw TCP / UDP sockets, so this talks to the HTTP
 * front end a namebump server can expose (src/namebump/http_api.py),
 * normally mounted behind HTTPS, e.g. https://www.warpgate.io/namebump/api.
 *
 *   const nb = new Namebump.Client('https://www.warpgate.io/namebump/api');
 *   const r = await nb.get('some-name');      // {found, value, value_hex, updated, owner}
 *
 *   const key = Namebump.generateKey();       // {priv: hex, pub: hex}
 *   await nb.put('my-name', 'hello', key.priv);
 *   await nb.delete('my-name', key.priv);
 *
 * Writes are the native namebump packets, signed exactly like the Python
 * client signs them (ECDSA secp256k1 over SHA-1 of the packet, r||s), and
 * sent as hex. HTTPS stands in for the native protocol's ECIES layer, so
 * not everything the Python client does is here: no encryption, no
 * TCP / UDP racing, no usage queries.
 *
 * No dependencies. Needs BigInt, fetch and WebCrypto (crypto.subtle for
 * SHA-1, crypto.getRandomValues for nonces).
 */
(function (root) {
  'use strict';

  var cryptoObj = (typeof globalThis !== 'undefined' && globalThis.crypto) ||
    (typeof require === 'function' ? require('crypto').webcrypto : null);

  // Wire constants (src/namebump/defs.py).
  var OP_GET = 0, OP_PUT = 1, OP_DEL = 2;
  var DO_BUMP = 1;
  var NAME_LEN = 50, VALUE_LEN = 1024;
  var DEFAULT_TTL = 10;

  /* ---------------- bytes ---------------- */

  function toBytes(v) {
    if (v instanceof Uint8Array) return v;
    return new TextEncoder().encode(String(v));
  }

  function hexToBytes(hex) {
    hex = String(hex).replace(/^0x/, '');
    if (hex.length % 2 || /[^0-9a-f]/i.test(hex)) throw new Error('bad hex');
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function bytesToHex(b) {
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }

  function concat(parts) {
    var len = 0, i;
    for (i = 0; i < parts.length; i++) len += parts[i].length;
    var out = new Uint8Array(len), p = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], p); p += parts[i].length; }
    return out;
  }

  function bigToBytes(n, len) {
    var out = new Uint8Array(len);
    for (var i = len - 1; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
    return out;
  }

  function bytesToBig(b) {
    return b.length ? BigInt('0x' + bytesToHex(b)) : 0n;
  }

  /* ---------------- secp256k1 ---------------- */

  var P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  var N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  var G = [
    0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
    0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n
  ];

  function mod(a, m) { var r = a % m; return r < 0n ? r + m : r; }

  function inv(a, m) {
    var lo = 1n, hi = 0n, low = mod(a, m), high = m;
    while (low > 1n) {
      var q = high / low;
      var t = hi - lo * q; hi = lo; lo = t;
      t = high - low * q; high = low; low = t;
    }
    return mod(lo, m);
  }

  // Affine points; null is the point at infinity.
  function add(a, b) {
    if (a === null) return b;
    if (b === null) return a;
    var l;
    if (a[0] === b[0]) {
      if (mod(a[1] + b[1], P) === 0n) return null;
      l = mod(3n * a[0] * a[0] * inv(2n * a[1], P), P);
    } else {
      l = mod((b[1] - a[1]) * inv(b[0] - a[0], P), P);
    }
    var x = mod(l * l - a[0] - b[0], P);
    return [x, mod(l * (a[0] - x) - a[1], P)];
  }

  function mul(k, pt) {
    var r = null;
    while (k > 0n) {
      if (k & 1n) r = add(r, pt);
      pt = add(pt, pt);
      k >>= 1n;
    }
    return r;
  }

  function randomScalar() {
    for (;;) {
      var k = bytesToBig(cryptoObj.getRandomValues(new Uint8Array(32)));
      if (k > 0n && k < N) return k;
    }
  }

  function privToBig(priv) {
    var d = typeof priv === 'bigint' ? priv : bytesToBig(hexToBytes(priv));
    if (d <= 0n || d >= N) throw new Error('private key out of range');
    return d;
  }

  // 33-byte compressed public key -- the owner id ("vkc") on the wire.
  function publicKey(priv) {
    var pt = mul(privToBig(priv), G);
    return concat([new Uint8Array([pt[1] & 1n ? 3 : 2]), bigToBytes(pt[0], 32)]);
  }

  function generateKey() {
    var d = randomScalar();
    return { priv: bytesToHex(bigToBytes(d, 32)), pub: bytesToHex(publicKey(d)) };
  }

  // ECDSA as python-ecdsa's SigningKey.sign() does it by default:
  // SHA-1 digest, random k, signature = r || s (32 bytes each).
  async function sign(msg, priv) {
    var d = privToBig(priv);
    var z = bytesToBig(new Uint8Array(await cryptoObj.subtle.digest('SHA-1', msg)));
    for (;;) {
      var k = randomScalar();
      var r = mod(mul(k, G)[0], N);
      if (r === 0n) continue;
      var s = mod(inv(k, N) * (z + r * d), N);
      if (s === 0n) continue;
      return concat([bigToBytes(r, 32), bigToBytes(s, 32)]);
    }
  }

  /* ---------------- packet (src/namebump/packet.py) ---------------- */

  // Fixed 59-byte header, then name, value, vkc. reply_pk stays zero over
  // HTTP (there is no encrypted reply), and the server insists on that.
  function packPacket(f) {
    var name = toBytes(f.name).slice(0, NAME_LEN);
    var value = toBytes(f.value || '').slice(0, VALUE_LEN);
    var head = new Uint8Array(59);
    var dv = new DataView(head.buffer);
    dv.setUint8(0, f.op);
    dv.setUint32(1, f.pkid >>> 0, true);
    // bytes 5..37: reply_pk, zeros
    dv.setUint8(38, f.behavior);
    dv.setFloat64(39, f.updated, true);
    dv.setFloat64(47, f.ttl, true);
    dv.setUint16(55, name.length, true);
    dv.setUint16(57, value.length, true);
    return concat([head, name, value, f.vkc || new Uint8Array(0)]);
  }

  /* ---------------- client ---------------- */

  function Client(baseUrl, opts) {
    opts = opts || {};
    this.base = String(baseUrl).replace(/\/+$/, '');
    this.timeout = opts.timeout || 10000;
    this.offset = null; // server clock - local clock, seconds
  }

  Client.prototype.call = async function (path, body) {
    var ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort(); }, this.timeout) : null;
    try {
      var init = { cache: 'no-store', signal: ctl ? ctl.signal : undefined };
      if (body !== undefined) {
        init.method = 'POST';
        init.headers = { 'Content-Type': 'application/json' };
        init.body = JSON.stringify(body);
      }
      var res = await fetch(this.base + '/' + path, init);
      var doc;
      try { doc = await res.json(); } catch (e) { doc = { ok: false, error: 'HTTP ' + res.status }; }
      if (!res.ok || doc.ok === false) {
        var err = new Error(doc.error || ('HTTP ' + res.status));
        err.status = res.status; err.reply = doc;
        throw err;
      }
      return doc;
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  Client.prototype.info = function () { return this.call(''); };

  // Server time. Signed requests are checked against the server's clock
  // (10 s window), so measure the offset once instead of trusting ours.
  Client.prototype.time = async function () {
    if (this.offset === null) {
      var t0 = Date.now() / 1000;
      var server = (await this.call('time')).time;
      var t1 = Date.now() / 1000;
      this.offset = server - (t0 + t1) / 2;
    }
    return Date.now() / 1000 + this.offset;
  };

  Client.prototype.get = function (name) {
    return this.call('get?name=' + encodeURIComponent(name));
  };

  Client.prototype.signed = async function (op, name, value, priv, opts) {
    opts = opts || {};
    var msg = packPacket({
      op: op,
      pkid: cryptoObj.getRandomValues(new Uint32Array(1))[0],
      behavior: opts.behavior === undefined ? DO_BUMP : opts.behavior,
      updated: await this.time(),
      ttl: opts.ttl || DEFAULT_TTL,
      name: name,
      value: value,
      vkc: publicKey(priv)
    });
    var sig = await sign(msg, priv);
    return this.call('request', { packet: bytesToHex(concat([msg, sig])) });
  };

  Client.prototype.put = function (name, value, priv, opts) {
    return this.signed(OP_PUT, name, value, priv, opts);
  };

  Client.prototype['delete'] = function (name, priv, opts) {
    return this.signed(OP_DEL, name, '', priv, opts);
  };

  var api = {
    Client: Client,
    generateKey: generateKey,
    publicKey: function (priv) { return bytesToHex(publicKey(priv)); },
    // exposed for tests
    _sign: sign, _packPacket: packPacket, _hexToBytes: hexToBytes, _bytesToHex: bytesToHex
  };

  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Namebump = api;
})(typeof self !== 'undefined' ? self : this);
