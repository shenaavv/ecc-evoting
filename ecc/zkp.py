"""
ecc/zkp.py -- Bukti zero-knowledge (Fiat-Shamir) di atas kurva eliptik.

Dipakai e-voting supaya server/auditor bisa memastikan suara sah TANPA melihat isinya:

  schnorr_*  : bukti pemilik kunci privat d dari publik X = dG
               (mencegah "rogue key" saat trustee menggabungkan kunci)
  cp_*       : Chaum-Pedersen -- membuktikan log_g1(h1) = log_g2(h2) (= x)
               (dipakai untuk bukti dekripsi parsial dan bukti "tepat 1 suara")
  bit_*      : bukti OR (disjunctive Chaum-Pedersen) bahwa ciphertext ElGamal
               (C1,C2) = (rG, mG + rPK) berisi m = 0 ATAU m = 1.

Semua tantangan (Fiat-Shamir) berbentuk
    c = H(tag || ctx_1 || ... || ctx_k || pernyataan || komitmen) mod n
  tag  : jenis bukti -- "schnorr", "bit", "sum", "pdec" (domain separation: bukti satu
         jenis tidak bisa dipakai ulang sebagai bukti jenis lain)
  ctx  : tuple konteks, mis. (id_pemilihan, id_pemilih). Bukti yang disalin ke surat
         suara pemilih lain gagal diverifikasi karena id_pemilihnya berbeda (anti
         ballot copying, lihat Cortier & Smyth 2011; Bernhard dkk. 2012).
Tiap item di-hash dengan prefiks tipe + panjang (ecc.util._ser), jadi tidak ada dua
tuple berbeda yang menghasilkan masukan hash yang sama.
"""
from __future__ import annotations

from typing import Sequence, Union

from .util import hash_to_scalar

Ctx = Union[str, Sequence[Union[str, int]]]
TAGS = ("schnorr", "bit", "sum", "pdec")


def challenge(curve, tag: str, ctx: Ctx, *elements) -> int:
    """c = H(tag, ctx..., elemen...) mod n. ctx berupa string tunggal atau tuple str/int."""
    if tag not in TAGS:
        raise ValueError(f"tag bukti tidak dikenal: {tag}")
    if isinstance(ctx, (str, int)):
        ctx = (ctx,)
    for item in ctx:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            raise TypeError("item konteks harus str atau int")
    return hash_to_scalar(curve, tag, *ctx, *elements)


def _in_range(curve, *vals) -> bool:
    return all(isinstance(v, int) and 0 <= v < curve.n for v in vals)


# ---------------------------------------------------------------- Schnorr
def schnorr_prove(curve, x: int, X, ctx: Ctx):
    n, G = curve.n, curve.G
    w = curve.random_scalar()
    A = curve.mul(w, G)
    c = challenge(curve, "schnorr", ctx, X, A)
    return c, (w + c * x) % n


def schnorr_verify(curve, X, proof, ctx: Ctx) -> bool:
    try:
        c, z = proof
    except (TypeError, ValueError):
        return False
    if not _in_range(curve, c, z) or not curve.is_valid_public(X):
        return False
    A = curve.mul_add(z, curve.G, -c, X)            # zG - cX
    return c == challenge(curve, "schnorr", ctx, X, A)


# --------------------------------------------------------- Chaum-Pedersen
def cp_prove(curve, g1, h1, g2, h2, x: int, tag: str, ctx: Ctx):
    """Bukti bahwa h1 = x g1 dan h2 = x g2 untuk x yang sama.

    tag "sum"  : surat suara berisi tepat 1 suara  (g1, h1, g2, h2) = (G, ΣC1, PK, ΣC2 - G)
    tag "pdec" : dekripsi parsial trustee benar   (g1, h1, g2, h2) = (G, PK_i, T1, D_i)
    """
    n = curve.n
    w = curve.random_scalar()
    A1, A2 = curve.mul(w, g1), curve.mul(w, g2)
    c = challenge(curve, tag, ctx, g1, h1, g2, h2, A1, A2)
    return c, (w + c * x) % n


def cp_verify(curve, g1, h1, g2, h2, proof, tag: str, ctx: Ctx) -> bool:
    try:
        c, z = proof
    except (TypeError, ValueError):
        return False
    if not _in_range(curve, c, z):
        return False
    A1 = curve.mul_add(z, g1, -c, h1)
    A2 = curve.mul_add(z, g2, -c, h2)
    return c == challenge(curve, tag, ctx, g1, h1, g2, h2, A1, A2)


# ------------------------------------------------- bukti OR: m dalam {0, 1}
def _bit_targets(curve, ct):
    C1, C2 = ct
    return [C2, curve.sub(C2, curve.G)]   # pernyataan j: (G, PK, C1, C2 - jG) tuple Diffie-Hellman


def bit_prove(curve, PK, ct, m: int, r: int, ctx: Ctx):
    """Pembukti tahu r dan m in {0,1} dengan ct = (rG, mG + rPK). Kembalikan (c0, c1, z0, z1)."""
    if m not in (0, 1):
        raise ValueError("bit_prove hanya untuk m in {0,1}")
    n, G = curve.n, curve.G
    C1, C2 = ct
    T = _bit_targets(curve, ct)
    s = 1 - m                                   # cabang palsu -> disimulasikan
    cs, zs = curve.random_scalar(), curve.random_scalar()
    A, B = [None, None], [None, None]
    A[s] = curve.mul_add(zs, G, -cs, C1)
    B[s] = curve.mul_add(zs, PK, -cs, T[s])
    w = curve.random_scalar()                   # cabang benar -> komitmen asli
    A[m], B[m] = curve.mul(w, G), curve.mul(w, PK)
    c = challenge(curve, "bit", ctx, PK, C1, C2, A[0], B[0], A[1], B[1])
    cm = (c - cs) % n
    zm = (w + cm * r) % n
    cc, zz = [0, 0], [0, 0]
    cc[s], cc[m] = cs, cm
    zz[s], zz[m] = zs, zm
    return cc[0], cc[1], zz[0], zz[1]


def bit_verify(curve, PK, ct, proof, ctx: Ctx) -> bool:
    try:
        c0, c1, z0, z1 = proof
    except (TypeError, ValueError):
        return False
    if not _in_range(curve, c0, c1, z0, z1):
        return False
    G = curve.G
    C1, C2 = ct
    T = _bit_targets(curve, ct)
    A0 = curve.mul_add(z0, G, -c0, C1)
    B0 = curve.mul_add(z0, PK, -c0, T[0])
    A1 = curve.mul_add(z1, G, -c1, C1)
    B1 = curve.mul_add(z1, PK, -c1, T[1])
    c = challenge(curve, "bit", ctx, PK, C1, C2, A0, B0, A1, B1)
    return (c0 + c1) % curve.n == c
