"""
ecc/curves.py -- Aritmetika kurva eliptik atas GF(p), ditulis dari nol.

Mengikuti slide "ECC Bagian 2" (Rinaldi Munir):
  kurva      : y^2 = x^3 + ax + b (mod p), syarat 4a^3 + 27b^2 != 0   (slide 2, 22)
  P + Q = R  : m = (yp - yq)/(xp - xq)
               xr = m^2 - xp - xq ; yr = m(xp - xr) - yp               (slide 27)
  2P = R     : m = (3xp^2 + a)/(2yp)
               xr = m^2 - 2xp     ; yr = m(xp - xr) - yp               (slide 29)
  P + (-P)=O : O = titik di infinity, di kode ini dilambangkan None     (slide 12)
  kP         : perkalian titik = double-and-add                         (slide 19)
               atau Montgomery ladder (mul_ladder) untuk skalar rahasia

Catatan: implementasi ini untuk BELAJAR. double-and-add membocorkan jumlah bit 1
skalar lewat waktu. Nonce ECDSA, ECDH, dan dekripsi
parsial trustee memakai mul_ladder, yang menghapus korelasi itu, tetapi aritmetika
bigint Python tetap bukan constant-time; produksi memakai library yang teruji.
"""
from __future__ import annotations

import secrets
from typing import Optional, Tuple, List

Point = Optional[Tuple[int, int]]  # None == titik O (infinity)


def sqrt_mod(a: int, p: int) -> Optional[int]:
    """Akar kuadrat modulo prima ganjil p (Tonelli-Shanks). None jika tidak ada."""
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None  # bukan residu kuadratik
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 1, t * t % p
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, b * b % p
        t, r = t * c % p, r * b % p
    return r


class Curve:
    def __init__(self, name: str, p: int, a: int, b: int, G: Tuple[int, int],
                 n: Optional[int] = None, h: int = 1):
        self.name = name
        self.p = p
        self.a = a % p
        self.b = b % p
        if (4 * pow(self.a, 3, p) + 27 * self.b * self.b) % p == 0:
            raise ValueError("kurva singular: 4a^3 + 27b^2 = 0 (mod p)")
        self.nbytes = (p.bit_length() + 7) // 8
        self.h = h
        self.G = G
        if not self.is_on_curve(G):
            raise ValueError("titik basis G tidak berada pada kurva")
        # n = orde titik basis. Untuk kurva mainan dihitung dengan brute force.
        self.n = n if n is not None else self.point_order(G)

    def __repr__(self):
        return f"<Curve {self.name}: y^2 = x^3 + {self.a}x + {self.b} mod p, p~2^{self.p.bit_length()}>"

    # ------------------------------------------------------------------ dasar
    def is_on_curve(self, P: Point) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, P: Point) -> Point:
        if P is None:
            return None
        return (P[0], (-P[1]) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        """Penjumlahan titik P + Q (termasuk kasus P = Q dan P = -Q)."""
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        xp, yp = P
        xq, yq = Q
        if xp == xq:
            if (yp + yq) % p == 0:
                return None  # P + (-P) = O  (juga kasus yp = 0)
            return self.double(P)
        m = (yp - yq) * pow(xp - xq, -1, p) % p
        xr = (m * m - xp - xq) % p
        yr = (m * (xp - xr) - yp) % p
        return (xr, yr)

    def double(self, P: Point) -> Point:
        """Penggandaan titik 2P (garis singgung)."""
        if P is None:
            return None
        p = self.p
        x, y = P
        if y == 0:
            return None  # tangen vertikal -> 2P = O
        m = (3 * x * x + self.a) * pow(2 * y, -1, p) % p
        xr = (m * m - 2 * x) % p
        yr = (m * (x - xr) - y) % p
        return (xr, yr)

    def sub(self, P: Point, Q: Point) -> Point:
        return self.add(P, self.neg(Q))

    def mul(self, k: int, P: Point) -> Point:
        """Perkalian titik kP dengan double-and-add (MSB dulu)."""
        if P is None or k == 0:
            return None
        if k < 0:
            k, P = -k, self.neg(P)
        R: Point = None
        for bit in bin(k)[2:]:
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def mul_ladder(self, k: int, P: Point) -> Point:
        """kP dengan Montgomery ladder (F11): setiap bit SELALU satu add + satu double.

        Double-and-add (mul) melakukan add hanya untuk bit 1, sehingga waktunya naik seiring
        Hamming weight k dan membocorkan informasi kunci.
        Ladder menyamakan urutan operasi dan memakai jumlah iterasi tetap (panjang bit n),
        dengan invarian R1 - R0 = P. Catatan: di Python ini tetap bukan constant-time sejati
        (bigint dan cabang `if` bergantung pada bit), dan bit 0 di depan masih lebih cepat
        karena R0 = O, sehingga panjang bit k ikut bocor (inilah celah serangan Minerva).
        Library produksi menutupnya dengan menambahkan n atau 2n ke k dan memakai tukar
        bersyarat (conditional swap) tanpa cabang.
        """
        if P is None:
            return None
        if k < 0:
            k, P = -k, self.neg(P)
        R0, R1 = None, P
        for i in range(max(self.n.bit_length(), k.bit_length()) - 1, -1, -1):
            if (k >> i) & 1:
                R0, R1 = self.add(R0, R1), self.double(R1)
            else:
                R0, R1 = self.double(R0), self.add(R0, R1)
        return R0

    def mul_add(self, k1: int, P1: Point, k2: int, P2: Point) -> Point:
        """k1*P1 + k2*P2 sekaligus (trik Shamir) -- lebih cepat dari dua mul()."""
        if k1 < 0:
            k1, P1 = -k1, self.neg(P1)
        if k2 < 0:
            k2, P2 = -k2, self.neg(P2)
        P12 = self.add(P1, P2)
        R: Point = None
        for i in range(max(k1.bit_length(), k2.bit_length()) - 1, -1, -1):
            R = self.double(R)
            b1, b2 = (k1 >> i) & 1, (k2 >> i) & 1
            if b1 and b2:
                R = self.add(R, P12)
            elif b1:
                R = self.add(R, P1)
            elif b2:
                R = self.add(R, P2)
        return R

    # --------------------------------------------------------------- utilitas
    def lift_x(self, x: int) -> Optional[int]:
        """Cari y (yang terkecil) sehingga (x, y) ada di kurva; None jika tidak ada."""
        y = sqrt_mod(x * x * x + self.a * x + self.b, self.p)
        if y is None:
            return None
        return min(y, self.p - y)

    def all_points(self) -> List[Tuple[int, int]]:
        """Semua titik affine (tanpa O). Hanya untuk p kecil (kurva mainan)."""
        pts = []
        for x in range(self.p):
            y = self.lift_x(x)
            if y is None:
                continue
            pts.append((x, y))
            if y != 0:
                pts.append((x, self.p - y))
        return pts

    def point_order(self, P: Point) -> int:
        """Orde titik secara brute force (p kecil saja)."""
        k, Q = 1, P
        limit = 2 * self.p + 4  # batas Hasse: p + 1 + 2*sqrt(p)
        while Q is not None:
            Q = self.add(Q, P)
            k += 1
            if k > limit:
                raise ValueError("orde tidak ditemukan (p terlalu besar untuk brute force)")
        return k

    def random_scalar(self) -> int:
        """Skalar acak di [1, n-1] (kunci privat yang benar adalah di [1, n-1])."""
        return secrets.randbelow(self.n - 1) + 1

    def encode_point(self, P: Point) -> bytes:
        if P is None:
            return b"\x00"
        return b"\x04" + P[0].to_bytes(self.nbytes, "big") + P[1].to_bytes(self.nbytes, "big")

    def decode_point(self, data: bytes) -> Point:
        if data == b"\x00":
            return None
        if len(data) != 1 + 2 * self.nbytes or data[0] != 4:
            raise ValueError("format titik tidak valid")
        x = int.from_bytes(data[1:1 + self.nbytes], "big")
        y = int.from_bytes(data[1 + self.nbytes:], "big")
        if x >= self.p or y >= self.p:
            raise ValueError("koordinat di luar medan")
        P = (x, y)
        if not self.is_on_curve(P):
            raise ValueError("titik tidak berada pada kurva")
        return P

    def is_valid_public(self, P: Point) -> bool:
        """Validasi kunci publik: bukan O, koordinat sah, ada di kurva (anti invalid-curve attack)."""
        if P is None or not isinstance(P, tuple) or len(P) != 2:
            return False
        x, y = P
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        if not self.is_on_curve(P):
            return False
        if self.h != 1 and self.mul(self.n, P) is not None:
            return False
        return True


# ---------------------------------------------------------------- kurva standar
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256 = Curve(
    "P-256 (secp256r1)",
    p=_P256_P,
    a=_P256_P - 3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
       0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)


# ------------------------------------------------------- kurva mainan dari slide
def toy_curve_11() -> Curve:
    """y^2 = x^3 + x + 6 mod 11 (slide 23-24, 30-32): 12 titik + O = 13, G=(2,4)."""
    return Curve("toy y^2=x^3+x+6 mod 11", 11, 1, 6, (2, 4))


def toy_curve_5() -> Curve:
    """y^2 = x^3 + 2x + 1 mod 5, basis B=(0,1) (contoh ECDH slide 39)."""
    return Curve("toy y^2=x^3+2x+1 mod 5", 5, 2, 1, (0, 1))


def koblitz_curve_751() -> Curve:
    """y^2 = x^3 - x + 188 mod 751 (contoh encoding Koblitz slide 45, N = 727 titik)."""
    p, a, b = 751, -1, 188
    for x in range(p):
        y = sqrt_mod(x ** 3 + a * x + b, p)
        if y not in (None, 0):
            return Curve("toy y^2=x^3-x+188 mod 751", p, a, b, (x, min(y, p - y)))
    raise RuntimeError("tidak ada titik basis")


CURVES = {"P-256": P256}


def get_curve(name: str) -> Curve:
    if name not in CURVES:
        raise ValueError(f"kurva tidak dikenal: {name}")
    return CURVES[name]
