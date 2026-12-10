"""
ecc/ecdh.py -- Elliptic Curve Diffie-Hellman + kanal aman sederhana.

ECDH (slide 37-39):
    Alice: privat a, publik A = aB        Bob: privat b, publik Bb = bB
    Alice hitung a(bB) , Bob hitung b(aB)  -> sama = abB   (karena ab = ba)
Koordinat-x dari abB lalu diturunkan menjadi kunci simetris dengan HKDF-SHA256.

SecureChannel hanya memakai pustaka standar: keystream HMAC-SHA256 mode counter
(HMAC adalah PRF) + tag HMAC-SHA256 (encrypt-then-MAC). Cukup untuk demo/edukasi;
di produksi pakailah AES-GCM atau ChaCha20-Poly1305 dari library yang teruji.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from typing import Tuple

from .util import i2b


def generate_keypair(curve):
    d = curve.random_scalar()
    return d, curve.mul(d, curve.G)


def shared_secret(curve, d: int, peer_pub) -> bytes:
    """Koordinat-x dari d * peer_pub. Kunci publik lawan WAJIB divalidasi dulu."""
    if not curve.is_valid_public(peer_pub):
        raise ValueError("kunci publik lawan tidak valid (bukan titik pada kurva)")
    S = curve.mul_ladder(d, peer_pub)          # kunci privat jangka panjang: ladder (F11)
    if S is None:
        raise ValueError("rahasia bersama = titik infinity")
    return i2b(S[0], curve.nbytes)


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869)."""
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def derive_session_keys(curve, d: int, my_pub, peer_pub, context: bytes = b"") -> Tuple[bytes, bytes]:
    """(kunci_enkripsi, kunci_mac) -- simetris: kedua pihak mendapat hasil yang sama."""
    secret = shared_secret(curve, d, peer_pub)
    pubs = sorted([curve.encode_point(my_pub), curve.encode_point(peer_pub)])
    okm = hkdf(secret, b"ECC-FP-ECDH-v1", b"|".join([context] + pubs), 64)
    return okm[:32], okm[32:]


class SecureChannel:
    def __init__(self, enc_key: bytes, mac_key: bytes):
        self.enc_key, self.mac_key = enc_key, mac_key

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        out, ctr = b"", 0
        while len(out) < length:
            out += hmac.new(self.enc_key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
            ctr += 1
        return out[:length]

    def seal(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(16)
        ks = self._keystream(nonce, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, ks))
        tag = hmac.new(self.mac_key, nonce + ct, hashlib.sha256).digest()
        return nonce + ct + tag

    def open(self, blob: bytes) -> bytes:
        if len(blob) < 48:
            raise ValueError("pesan terlalu pendek")
        nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
        expect = hmac.new(self.mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise ValueError("MAC tidak cocok: pesan diubah atau kunci salah")
        ks = self._keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks))
