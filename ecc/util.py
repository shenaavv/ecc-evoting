"""ecc/util.py -- fungsi bantu: konversi bilangan, hash-ke-skalar, serialisasi.

Encoding kanonik (dipakai bersama oleh Python dan port JavaScript di docs/ecc.js):
  skalar  -> hex huruf kecil, lebar tetap 2*nbytes karakter (64 untuk P-256)
  titik   -> 04 || x || y (lebar tetap), O -> 00
Satu nilai hanya punya satu representasi, sehingga tanda tangan, hash chain, dan
tantangan Fiat-Shamir menghasilkan byte yang identik di semua implementasi.
"""
from __future__ import annotations

import hashlib
import re

_HEX_RE = re.compile(r"[0-9a-f]+")


def i2b(i: int, length: int = None) -> bytes:
    if length is None:
        length = max(1, (i.bit_length() + 7) // 8)
    return i.to_bytes(length, "big")


def b2i(b: bytes) -> int:
    return int.from_bytes(b, "big")


def hx(i: int, nbytes: int = 32) -> str:
    """Skalar -> hex kanonik lebar tetap (64 karakter untuk P-256), huruf kecil."""
    if isinstance(i, bool) or not isinstance(i, int) or i < 0 or i.bit_length() > 8 * nbytes:
        raise ValueError("skalar tidak dapat diserialisasi")
    return format(i, f"0{2 * nbytes}x")


def unhx(s: str, n: int = None, nbytes: int = 32) -> int:
    """Hex kanonik -> skalar. Tolak panjang selain 2*nbytes, huruf besar/non-hex, dan nilai >= n."""
    if not isinstance(s, str) or len(s) != 2 * nbytes or not _HEX_RE.fullmatch(s):
        raise ValueError(f"skalar harus {2 * nbytes} karakter hex huruf kecil")
    v = int(s, 16)
    if n is not None and v >= n:
        raise ValueError("skalar di luar rentang [0, n)")
    return v


def _ser(curve, item) -> bytes:
    """Serialisasi tak-ambigu (tipe + panjang) untuk bahan hash."""
    if item is None or isinstance(item, tuple):
        data = b"P" + curve.encode_point(item)
    elif isinstance(item, bool):
        raise TypeError("bool tidak didukung")
    elif isinstance(item, int):
        data = b"I" + i2b(item, curve.nbytes)          # lebar tetap, sama seperti hx()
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
