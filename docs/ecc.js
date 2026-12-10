/*
 * docs/ecc.js -- Port JavaScript (BigInt) dari paket Python ecc/:
 *   curves.py  -> Curve, P256          (add, double, mul double-and-add, mul_add trik Shamir)
 *   util.py    -> hex kanonik, _ser, hashToScalar
 *   ecdsa.py   -> sign (nonce deterministik HMAC), verify
 *   zkp.py     -> Schnorr, Chaum-Pedersen, bukti OR 0/1 (Fiat-Shamir bertag + konteks)
 *
 * Rumus dan urutan operasinya sama persis dengan versi Python, sehingga hash, tantangan
 * Fiat-Shamir, dan tanda tangan deterministik menghasilkan byte yang identik
 * (diuji di tests/test_crosslang.py). SHA-256 dan HMAC memakai WebCrypto (setara hashlib/hmac).
 *
 * Seperti versi Python: untuk BELAJAR, tidak constant-time.
 * Dipakai di browser (globalThis.ECC) dan di Node (require) untuk tes lintas bahasa.
 */
(function (root, factory) {
  const lib = factory(root);
  if (typeof module === "object" && module.exports) module.exports = lib;
  else root.ECC = lib;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const webcrypto = root.crypto;
  if (!webcrypto || !webcrypto.subtle) {
    throw new Error("WebCrypto tidak tersedia: buka halaman lewat https:// atau http://127.0.0.1");
  }
  const subtle = webcrypto.subtle;

  // ------------------------------------------------------------------ bilangan
  function mod(a, m) {
    const r = a % m;
    return r < 0n ? r + m : r;
  }

  /** Invers modulo m dengan algoritma Euclid diperluas (setara pow(a, -1, m) di Python). */
  function inv(a, m) {
    let [r0, r1] = [mod(a, m), m];
    let [s0, s1] = [1n, 0n];
    if (r0 === 0n) throw new RangeError("0 tidak punya invers");
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
    }
    if (r0 !== 1n) throw new RangeError("tidak ada invers (gcd != 1)");
    return mod(s0, m);
  }

  function bitLength(x) {
    return x === 0n ? 0 : x.toString(2).length;
  }

  // ------------------------------------------------------------------ byte
  const enc = new TextEncoder();

  function concat(...parts) {
    const total = parts.reduce((s, p) => s + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  function utf8(s) {
    return enc.encode(s);
  }

  function bytesToHex(b) {
    let s = "";
    for (const x of b) s += x.toString(16).padStart(2, "0");
    return s;
  }

  function hexToBytes(h) {
    if (typeof h !== "string" || h.length % 2 !== 0 || !/^[0-9a-f]*$/.test(h)) {
      throw new Error("hex tidak valid");
    }
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
    return out;
  }

  /** i2b(i, length): integer -> big-endian dengan panjang tetap. */
  function i2b(x, length) {
    if (x < 0n) throw new RangeError("bilangan negatif");
    const hex = x.toString(16).padStart(2 * length, "0");
    if (hex.length > 2 * length) throw new RangeError("bilangan terlalu besar");
    return hexToBytes(hex);
  }

  function b2i(b) {
    return b.length ? BigInt("0x" + bytesToHex(b)) : 0n;
  }

  function u32be(n) {
    return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  }

  async function sha256(bytes) {
    return new Uint8Array(await subtle.digest("SHA-256", bytes));
  }

  async function hmacSha256(key, data) {
    const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, data));
  }

  function randomBytes(n) {
    return webcrypto.getRandomValues(new Uint8Array(n));
  }

  // ------------------------------------------------------------------ kurva (curves.py)
  // Titik = [x, y] (BigInt); titik O (infinity) = null, sama seperti None di Python.
  class Curve {
    constructor(name, p, a, b, G, n, h = 1) {
      this.name = name;
      this.p = p;
      this.a = mod(a, p);
      this.b = mod(b, p);
      if (mod(4n * this.a ** 3n + 27n * this.b * this.b, p) === 0n) {
        throw new Error("kurva singular: 4a^3 + 27b^2 = 0 (mod p)");
      }
      this.nbytes = Math.ceil(bitLength(p) / 8);
      this.h = h;
      this.G = G;
      this.n = n;
      if (!this.isOnCurve(G)) throw new Error("titik basis G tidak berada pada kurva");
    }

    isOnCurve(P) {
      if (P === null) return true;
      const [x, y] = P;
      return mod(y * y - (x * x * x + this.a * x + this.b), this.p) === 0n;
    }

    neg(P) {
      return P === null ? null : [P[0], mod(-P[1], this.p)];
    }

    /** P + Q (slide 27): m = (yp - yq)/(xp - xq), xr = m^2 - xp - xq, yr = m(xp - xr) - yp */
    add(P, Q) {
      if (P === null) return Q;
      if (Q === null) return P;
      const p = this.p;
      const [xp, yp] = P;
      const [xq, yq] = Q;
      if (xp === xq) {
        if (mod(yp + yq, p) === 0n) return null; // P + (-P) = O
        return this.double(P);
      }
      const m = mod((yp - yq) * inv(xp - xq, p), p);
      const xr = mod(m * m - xp - xq, p);
      const yr = mod(m * (xp - xr) - yp, p);
      return [xr, yr];
    }

    /** 2P (slide 29): m = (3xp^2 + a)/(2yp), xr = m^2 - 2xp */
    double(P) {
      if (P === null) return null;
      const p = this.p;
      const [x, y] = P;
      if (y === 0n) return null;
      const m = mod((3n * x * x + this.a) * inv(2n * y, p), p);
      const xr = mod(m * m - 2n * x, p);
      const yr = mod(m * (x - xr) - y, p);
      return [xr, yr];
    }

    sub(P, Q) {
      return this.add(P, this.neg(Q));
    }

    /** kP dengan double-and-add, bit paling signifikan dulu (slide 19). */
    mul(k, P) {
      k = BigInt(k);
      if (P === null || k === 0n) return null;
      if (k < 0n) {
        k = -k;
        P = this.neg(P);
      }
      let R = null;
      for (const bit of k.toString(2)) {
        R = this.double(R);
        if (bit === "1") R = this.add(R, P);
      }
      return R;
    }

    /** k1*P1 + k2*P2 sekaligus (trik Shamir). */
    mulAdd(k1, P1, k2, P2) {
      k1 = BigInt(k1);
      k2 = BigInt(k2);
      if (k1 < 0n) {
        k1 = -k1;
        P1 = this.neg(P1);
      }
      if (k2 < 0n) {
        k2 = -k2;
        P2 = this.neg(P2);
      }
      const P12 = this.add(P1, P2);
      let R = null;
      for (let i = Math.max(bitLength(k1), bitLength(k2)) - 1; i >= 0; i -= 1) {
        R = this.double(R);
        const b1 = (k1 >> BigInt(i)) & 1n;
        const b2 = (k2 >> BigInt(i)) & 1n;
        if (b1 && b2) R = this.add(R, P12);
        else if (b1) R = this.add(R, P1);
        else if (b2) R = this.add(R, P2);
      }
      return R;
    }

    /** Skalar acak seragam di [1, n-1] (rejection sampling). */
    randomScalar() {
      for (;;) {
        const x = b2i(randomBytes(this.nbytes));
        if (x >= 1n && x < this.n) return x;
      }
    }

    encodePoint(P) {
      if (P === null) return new Uint8Array([0]);
      return concat([4], i2b(P[0], this.nbytes), i2b(P[1], this.nbytes));
    }

    decodePoint(data) {
      if (data.length === 1 && data[0] === 0) return null;
      if (data.length !== 1 + 2 * this.nbytes || data[0] !== 4) throw new Error("format titik tidak valid");
      const x = b2i(data.subarray(1, 1 + this.nbytes));
      const y = b2i(data.subarray(1 + this.nbytes));
      if (x >= this.p || y >= this.p) throw new Error("koordinat di luar medan");
      const P = [x, y];
      if (!this.isOnCurve(P)) throw new Error("titik tidak berada pada kurva");
      return P;
    }

    /** Validasi kunci publik: bukan O, koordinat sah, ada di kurva (anti invalid-curve attack). */
    isValidPublic(P) {
      if (!Array.isArray(P) || P.length !== 2) return false;
      const [x, y] = P;
      if (typeof x !== "bigint" || typeof y !== "bigint") return false;
      if (!(x >= 0n && x < this.p && y >= 0n && y < this.p)) return false;
      if (!this.isOnCurve(P)) return false;
      if (this.h !== 1 && this.mul(this.n, P) !== null) return false;
      return true;
    }
  }

  function pointEq(P, Q) {
    if (P === null || Q === null) return P === Q;
    return P[0] === Q[0] && P[1] === Q[1];
  }

  const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const P256 = new Curve(
    "P-256 (secp256r1)",
    P256_P,
    P256_P - 3n,
    0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    [
      0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
    ],
    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  );
  const CURVES = { "P-256": P256 };

  function getCurve(name) {
    if (!(name in CURVES)) throw new Error(`kurva tidak dikenal: ${name}`);
    return CURVES[name];
  }

  // ------------------------------------------------------------------ util.py
  /** Skalar -> hex kanonik lebar tetap (64 karakter untuk P-256). */
  function hx(x, nbytes = 32) {
    if (typeof x !== "bigint" || x < 0n || bitLength(x) > 8 * nbytes) {
      throw new RangeError("skalar tidak dapat diserialisasi");
    }
    return x.toString(16).padStart(2 * nbytes, "0");
  }

  /** Hex kanonik -> skalar. Tolak panjang lain, huruf besar/non-hex, dan nilai >= n. */
  function unhx(s, n = null, nbytes = 32) {
    if (typeof s !== "string" || s.length !== 2 * nbytes || !/^[0-9a-f]+$/.test(s)) {
      throw new Error(`skalar harus ${2 * nbytes} karakter hex huruf kecil`);
    }
    const v = BigInt("0x" + s);
    if (n !== null && v >= n) throw new Error("skalar di luar rentang [0, n)");
    return v;
  }

  /** Serialisasi tak-ambigu (tipe + panjang) untuk bahan hash; sama dengan util._ser. */
  function ser(curve, item) {
    let data;
    if (item === null || Array.isArray(item)) {
      data = concat([0x50], curve.encodePoint(item)); // 'P'
    } else if (typeof item === "bigint" || (typeof item === "number" && Number.isInteger(item))) {
      data = concat([0x49], i2b(BigInt(item), curve.nbytes)); // 'I'
    } else if (item instanceof Uint8Array) {
      data = concat([0x42], item); // 'B'
    } else if (typeof item === "string") {
      data = concat([0x53], utf8(item)); // 'S'
    } else {
      throw new TypeError(`tipe tidak didukung untuk hash: ${typeof item}`);
    }
    return concat(u32be(data.length), data);
  }

  /** Fiat-Shamir: H(domain, item...) -> skalar mod n. */
  async function hashToScalar(curve, domain, ...items) {
    const h = await sha256(concat(ser(curve, domain), ...items.map((it) => ser(curve, it))));
    return mod(b2i(h), curve.n);
  }

  async function messageToInt(curve, msg) {
    let e = b2i(await sha256(msg));
    const extra = 256 - bitLength(curve.n);
    if (extra > 0) e >>= BigInt(extra);
    return e;
  }

  // ------------------------------------------------------------------ ecdsa.py
  async function deterministicK(curve, d, z, counter) {
    const key = i2b(d, curve.nbytes);
    const base = concat(i2b(z, curve.nbytes), u32be(counter));
    const block = concat(
      await hmacSha256(key, concat(base, [1])),
      await hmacSha256(key, concat(base, [2])),
    );
    return mod(b2i(block), curve.n - 1n) + 1n;
  }

  /** Tanda tangan ECDSA: r = (kG).x mod n, s = k^-1 (z + r d) mod n. Kembalikan [r, s]. */
  async function ecdsaSign(curve, d, msg) {
    const n = curve.n;
    const z = await messageToInt(curve, msg);
    for (let counter = 0; ; counter += 1) {
      const k = await deterministicK(curve, d, z, counter);
      const R = curve.mul(k, curve.G);
      const r = mod(R[0], n);
      if (r !== 0n) {
        const s = mod(inv(k, n) * (z + r * d), n);
        if (s !== 0n) return [r, s];
      }
    }
  }

  async function ecdsaVerify(curve, Q, msg, sig) {
    const n = curve.n;
    if (!Array.isArray(sig) || sig.length !== 2) return false;
    const [r, s] = sig;
    if (!(r >= 1n && r < n && s >= 1n && s < n)) return false;
    if (!curve.isValidPublic(Q)) return false;
    const z = await messageToInt(curve, msg);
    const w = inv(s, n);
    const X = curve.mulAdd(mod(z * w, n), curve.G, mod(r * w, n), Q);
    return X !== null && mod(X[0], n) === r;
  }

  // ------------------------------------------------------------------ zkp.py
  const TAGS = ["schnorr", "bit", "sum", "pdec"];

  /** c = H(tag, ctx..., elemen...) mod n. ctx berupa string atau array string/integer. */
  async function challenge(curve, tag, ctx, ...elements) {
    if (!TAGS.includes(tag)) throw new Error(`tag bukti tidak dikenal: ${tag}`);
    const items = Array.isArray(ctx) ? ctx : [ctx];
    for (const it of items) {
      if (!(typeof it === "string" || typeof it === "bigint" || Number.isInteger(it))) {
        throw new TypeError("item konteks harus string atau integer");
      }
    }
    return hashToScalar(curve, tag, ...items, ...elements);
  }

  function inRange(curve, ...vals) {
    return vals.every((v) => typeof v === "bigint" && v >= 0n && v < curve.n);
  }

  async function schnorrProve(curve, x, X, ctx) {
    const w = curve.randomScalar();
    const A = curve.mul(w, curve.G);
    const c = await challenge(curve, "schnorr", ctx, X, A);
    return [c, mod(w + c * x, curve.n)];
  }

  async function schnorrVerify(curve, X, proof, ctx) {
    if (!Array.isArray(proof) || proof.length !== 2) return false;
    const [c, z] = proof;
    if (!inRange(curve, c, z) || !curve.isValidPublic(X)) return false;
    const A = curve.mulAdd(z, curve.G, -c, X); // zG - cX
    return c === (await challenge(curve, "schnorr", ctx, X, A));
  }

  /** Chaum-Pedersen: h1 = x g1 dan h2 = x g2 untuk x yang sama. tag "sum" atau "pdec". */
  async function cpProve(curve, g1, h1, g2, h2, x, tag, ctx) {
    const w = curve.randomScalar();
    const A1 = curve.mul(w, g1);
    const A2 = curve.mul(w, g2);
    const c = await challenge(curve, tag, ctx, g1, h1, g2, h2, A1, A2);
    return [c, mod(w + c * x, curve.n)];
  }

  async function cpVerify(curve, g1, h1, g2, h2, proof, tag, ctx) {
    if (!Array.isArray(proof) || proof.length !== 2) return false;
    const [c, z] = proof;
    if (!inRange(curve, c, z)) return false;
    const A1 = curve.mulAdd(z, g1, -c, h1);
    const A2 = curve.mulAdd(z, g2, -c, h2);
    return c === (await challenge(curve, tag, ctx, g1, h1, g2, h2, A1, A2));
  }

  function bitTargets(curve, ct) {
    const [, C2] = ct;
    return [C2, curve.sub(C2, curve.G)];
  }

  /** Bukti OR: ct = (rG, mG + rPK) dengan m di {0,1}. Kembalikan [c0, c1, z0, z1]. */
  async function bitProve(curve, PK, ct, m, r, ctx) {
    if (m !== 0 && m !== 1) throw new Error("bitProve hanya untuk m di {0,1}");
    const n = curve.n;
    const G = curve.G;
    const [C1, C2] = ct;
    const T = bitTargets(curve, ct);
    const s = 1 - m; // cabang palsu -> disimulasikan
    const cs = curve.randomScalar();
    const zs = curve.randomScalar();
    const A = [null, null];
    const B = [null, null];
    A[s] = curve.mulAdd(zs, G, -cs, C1);
    B[s] = curve.mulAdd(zs, PK, -cs, T[s]);
    const w = curve.randomScalar(); // cabang benar -> komitmen asli
    A[m] = curve.mul(w, G);
    B[m] = curve.mul(w, PK);
    const c = await challenge(curve, "bit", ctx, PK, C1, C2, A[0], B[0], A[1], B[1]);
    const cm = mod(c - cs, n);
    const zm = mod(w + cm * r, n);
    const cc = [0n, 0n];
    const zz = [0n, 0n];
    cc[s] = cs;
    cc[m] = cm;
    zz[s] = zs;
    zz[m] = zm;
    return [cc[0], cc[1], zz[0], zz[1]];
  }

  async function bitVerify(curve, PK, ct, proof, ctx) {
    if (!Array.isArray(proof) || proof.length !== 4) return false;
    const [c0, c1, z0, z1] = proof;
    if (!inRange(curve, c0, c1, z0, z1)) return false;
    const G = curve.G;
    const [C1, C2] = ct;
    const T = bitTargets(curve, ct);
    const A0 = curve.mulAdd(z0, G, -c0, C1);
    const B0 = curve.mulAdd(z0, PK, -c0, T[0]);
    const A1 = curve.mulAdd(z1, G, -c1, C1);
    const B1 = curve.mulAdd(z1, PK, -c1, T[1]);
    const c = await challenge(curve, "bit", ctx, PK, C1, C2, A0, B0, A1, B1);
    return mod(c0 + c1, curve.n) === c;
  }

  return {
    mod,
    inv,
    bitLength,
    concat,
    utf8,
    bytesToHex,
    hexToBytes,
    i2b,
    b2i,
    sha256,
    hmacSha256,
    randomBytes,
    Curve,
    P256,
    getCurve,
    pointEq,
    hx,
    unhx,
    ser,
    hashToScalar,
    messageToInt,
    ecdsa: { sign: ecdsaSign, verify: ecdsaVerify, deterministicK },
    zkp: {
      TAGS,
      challenge,
      schnorrProve,
      schnorrVerify,
      cpProve,
      cpVerify,
      bitProve,
      bitVerify,
    },
  };
});
