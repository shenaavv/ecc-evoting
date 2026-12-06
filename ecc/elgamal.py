"""
ecc/elgamal.py -- Elliptic Curve ElGamal (EC-ElGamal), dua varian.

Varian A "klasik" (slide 40-42): pesan di-encode menjadi titik P_M.
    kunci privat b, publik P_B = bB
    cipherteks  C = ( kB , P_M + k P_B )                k acak
    dekripsi    P_M = (P_M + k P_B) - b(kB)
  Pesan teks diubah menjadi titik dengan metode Koblitz (slide 44-45).

Varian B "lifted / exponential": pesan integer m dienkripsi sebagai mB.
    C = ( rB , mB + r P_B )
  Keuntungan: HOMOMORFIK ADITIF.  Enc(m1) + Enc(m2) = Enc(m1 + m2)
  (jumlahkan kedua komponen titik). Dipakai untuk e-voting: suara dijumlahkan
  dalam keadaan terenkripsi, hanya totalnya yang didekripsi. Setelah dekripsi
  kita memperoleh mB, lalu m (kecil) dicari dengan ECDLP skala kecil (dlog.bsgs).
"""
from __future__ import annotations

from typing import List, Sequence, Tuple

from . import dlog

Ciphertext = Tuple[object, object]  # (C1, C2), masing-masing titik


class ECElGamal:
    def __init__(self, curve):
        self.curve = curve

    def keygen(self):
        d = self.curve.random_scalar()
        return d, self.curve.mul(d, self.curve.G)

    # ---- varian A: pesan = titik
    def encrypt_point(self, pub, PM, k: int = None) -> Ciphertext:
        c = self.curve
        k = k or c.random_scalar()
        return c.mul(k, c.G), c.add(PM, c.mul(k, pub))

    def decrypt_point(self, d: int, ct: Ciphertext):
        c = self.curve
        C1, C2 = ct
        return c.sub(C2, c.mul(d, C1))

    # ---- varian B: pesan = integer kecil (lifted)
    def encrypt_int(self, pub, m: int, r: int = None):
        """Kembalikan (ciphertext, r). r dibutuhkan untuk membuat bukti zero-knowledge."""
        c = self.curve
        r = r or c.random_scalar()
        C1 = c.mul(r, c.G)
        C2 = c.add(c.mul(m, c.G), c.mul(r, pub))
        return (C1, C2), r

    def add(self, ct1: Ciphertext, ct2: Ciphertext) -> Ciphertext:
        c = self.curve
        return c.add(ct1[0], ct2[0]), c.add(ct1[1], ct2[1])

    def decrypt_int(self, d: int, ct: Ciphertext, bound: int):
        M = self.decrypt_point(d, ct)
        return dlog.bsgs(self.curve, M, bound)


# ------------------------------------------------------------- encoding Koblitz
ALPHABET_36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"   # 0-9 -> 0..9, A-Z -> 10..35 (slide 44)


def koblitz_encode(curve, m: int, kappa: int):
    """Simbol m -> titik (x, y) dengan x = m*kappa + j, j = 1..kappa (slide 44, langkah 5-6)."""
    for j in range(1, kappa + 1):
        x = m * kappa + j
        if x >= curve.p:
            break
        y = curve.lift_x(x)
        if y is not None:
            return (x, y)
    raise ValueError("gagal meng-encode simbol (coba kappa lebih besar)")


def koblitz_decode(point, kappa: int) -> int:
    """m = floor((x - 1) / kappa)  (slide 44, langkah 7)."""
    return (point[0] - 1) // kappa


def encrypt_symbols(eg: ECElGamal, pub, symbols: Sequence[int], kappa: int) -> List[Ciphertext]:
    return [eg.encrypt_point(pub, koblitz_encode(eg.curve, m, kappa)) for m in symbols]


def decrypt_symbols(eg: ECElGamal, d: int, cts: Sequence[Ciphertext], kappa: int) -> List[int]:
    return [koblitz_decode(eg.decrypt_point(d, ct), kappa) for ct in cts]


def text_to_symbols(text: str, alphabet: str = ALPHABET_36) -> List[int]:
    return [alphabet.index(ch) for ch in text.upper()]


def symbols_to_text(symbols: Sequence[int], alphabet: str = ALPHABET_36) -> str:
    return "".join(alphabet[s] for s in symbols)
