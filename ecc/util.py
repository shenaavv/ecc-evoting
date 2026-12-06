"""ecc/util.py -- fungsi bantu: konversi bilangan, hash-ke-skalar, serialisasi."""
from __future__ import annotations

import hashlib


def i2b(i: int, length: int = None) -> bytes:
    if length is None:
        length = max(1, (i.bit_length() + 7) // 8)
    return i.to_bytes(length, "big")


def b2i(b: bytes) -> int:
    return int.from_bytes(b, "big")


def hx(i: int) -> str:
    """Integer -> string hex (dipakai di JSON agar tidak bergantung pada bigint)."""
    return format(i, "x")


def unhx(s: str) -> int:
    return int(s, 16)


def _ser(curve, item) -> bytes:
    """Serialisasi tak-ambigu (tipe + panjang) untuk bahan hash."""
    if item is None or isinstance(item, tuple):
        data = b"P" + curve.encode_point(item)
    elif isinstance(item, bool):
        raise TypeError("bool tidak didukung")
    elif isinstance(item, int):
        data = b"I" + i2b(item)
    elif isinstance(item, (bytes, bytearray)):
        data = b"B" + bytes(item)
    elif isinstance(item, str):
        data = b"S" + item.encode("utf-8")
    else:
        raise TypeError(f"tipe tidak didukung untuk hash: {type(item)}")
    return len(data).to_bytes(4, "big") + data


def hash_to_scalar(curve, domain: str, *items) -> int:
    """Fiat-Shamir: hash(domain, item...) -> skalar mod n."""
    h = hashlib.sha256()
    h.update(_ser(curve, domain))
    for it in items:
        h.update(_ser(curve, it))
    return int.from_bytes(h.digest(), "big") % curve.n


def message_to_int(curve, msg: bytes) -> int:
    """Hash SHA-256 pesan -> integer z (dipotong ke panjang bit n bila perlu)."""
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    extra = 256 - curve.n.bit_length()
    if extra > 0:
        e >>= extra
    return e
