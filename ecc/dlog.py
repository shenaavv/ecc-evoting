"""
ecc/dlog.py -- Penyelesaian ECDLP skala kecil: diberikan Q = kP, cari k.

ECDLP (slide 20): menghitung Q = kP mudah, menghitung k dari P dan Q sulit.
Dua metode di sini hanya praktis untuk k yang kecil / kunci yang lemah:
  * bruteforce : O(k) langkah
  * bsgs       : baby-step giant-step, O(sqrt(k)) langkah dan memori
Dipakai untuk (1) membaca hasil tally e-voting (jumlah suara kecil) dan
(2) simulasi serangan terhadap kunci yang terlalu pendek.
"""
from __future__ import annotations

from math import isqrt
from typing import Optional


def bruteforce(curve, Q, bound: Optional[int] = None) -> Optional[int]:
    """Coba k = 0, 1, 2, ... sampai kG == Q."""
    limit = curve.n if bound is None else bound
    P, k = None, 0
    while k <= limit:
        if P == Q:
            return k
        P = curve.add(P, curve.G)
        k += 1
    return None


def bsgs(curve, Q, bound: int) -> Optional[int]:
    """Cari k di [0, bound] dengan kG == Q (baby-step giant-step)."""
    m = isqrt(bound) + 1
    table = {None: 0}
    P = None
    for j in range(1, m):                      # baby steps: jG
        P = curve.add(P, curve.G)
        table.setdefault(P, j)
    step = curve.neg(curve.mul(m, curve.G))    # -mG
    gamma = Q
    for i in range(m + 1):                     # giant steps: Q - i*mG
        j = table.get(gamma)
        if j is not None:
            return i * m + j
        gamma = curve.add(gamma, step)
    return None
