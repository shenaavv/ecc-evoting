"""
ecc/ecdsa.py -- Tanda tangan digital ECDSA dari nol.

Tanda tangan (d = kunci privat, Q = dG kunci publik):
    k  : nonce rahasia di [1, n-1]          R = kG,  r = R.x mod n
    s  = k^-1 (z + r d) mod n               z = hash(pesan)
Verifikasi:
    w = s^-1, u1 = z w, u2 = r w,  X = u1 G + u2 Q,  sah jika X.x mod n == r

Nonce k dibuat deterministik (HMAC dari kunci privat dan hash pesan) sehingga
tidak ada risiko RNG buruk. Parameter k= hanya untuk demo serangan nonce-reuse.
kG dihitung dengan Montgomery ladder: waktu double-and-add bergantung pada jumlah bit 1
nonce, dan bocoran sebagian nonce dari banyak tanda tangan cukup untuk memulihkan kunci
(serangan lattice).
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional, Tuple

from .util import i2b, message_to_int

Signature = Tuple[int, int]


def _deterministic_k(curve, d: int, z: int, counter: int) -> int:
    key = i2b(d, curve.nbytes)
    base = i2b(z, curve.nbytes) + counter.to_bytes(4, "big")
    block = (hmac.new(key, base + b"\x01", hashlib.sha256).digest()
             + hmac.new(key, base + b"\x02", hashlib.sha256).digest())  # 512 bit -> bias diabaikan
    return int.from_bytes(block, "big") % (curve.n - 1) + 1


def sign(curve, d: int, msg: bytes, k: Optional[int] = None) -> Signature:
    n = curve.n
    z = message_to_int(curve, msg)
    counter = 0
    while True:
        kk = k if k is not None else _deterministic_k(curve, d, z, counter)
        R = curve.mul_ladder(kk, curve.G)        # nonce rahasia: ladder, bukan double-and-add (F11)
        r = R[0] % n
        if r != 0:
            s = pow(kk, -1, n) * (z + r * d) % n
            if s != 0:
                return (r, s)
        if k is not None:
            raise ValueError("nonce k yang diberikan menghasilkan tanda tangan degenerat")
        counter += 1


def verify(curve, Q, msg: bytes, sig: Signature) -> bool:
    n = curve.n
    try:
        r, s = sig
    except (TypeError, ValueError):
        return False
    if not (1 <= r < n and 1 <= s < n):
        return False
    if not curve.is_valid_public(Q):
        return False
    z = message_to_int(curve, msg)
    w = pow(s, -1, n)
    X = curve.mul_add(z * w % n, curve.G, r * w % n, Q)
    return X is not None and X[0] % n == r
