"""
evoting/benaloh.py -- Benaloh challenge (cast-as-intended, F8): pemeriksa independen.

Masalah: pemilih tidak bisa melihat isi ciphertext, jadi perangkat yang curang bisa saja
mengenkripsi kandidat lain. Benaloh (2006): setelah perangkat membuat ballot dan menampilkan
sidik jarinya, pemilih memilih KIRIM atau AUDIT. Bila AUDIT, perangkat harus membuka keacakan
r_j dan nilai m_j; siapa pun lalu menghitung ulang C_j = (r_j·G, m_j·G + r_j·PK) dan
mencocokkannya. Ballot yang dibuka dibuang (keacakannya sudah publik) dan dibuat ulang.
Karena perangkat tidak tahu ballot mana yang akan diaudit, kecurangan tertangkap dengan
peluang yang naik setiap kali pemilih mengaudit.

Data pembukaan dibuat docs/evoting.js (openBallot) dan bisa diperiksa dengan:
    python3 main.py benaloh pembukaan.json --board board.json
--board boleh berupa board.json atau keluaran /api/params: PK resmi dihitung dari kunci
trustee yang buktinya diverifikasi, bukan dipercaya dari data pembukaan.
"""
from __future__ import annotations

import hashlib
from typing import Optional, Tuple

from ecc.util import hx

from .election import canon, pt_hex, sc_from_hex, verify_trustees


def fingerprint(ballot: dict) -> str:
    """Sidik jari yang ditampilkan ke pemilih: SHA256(canon{cts, bit_proofs, sum_proof})."""
    return hashlib.sha256(canon({k: ballot[k] for k in ("cts", "bit_proofs", "sum_proof")})).hexdigest()


def open_ballot(curve, PK, body: dict, secret: dict) -> dict:
    """Data pembukaan (format sama dengan openBallot di docs/evoting.js)."""
    return {
        "election_id": body["election_id"],
        "voter_id": body["voter_id"],
        "pk": pt_hex(curve, PK),
        "ballot": {k: body[k] for k in ("cts", "bit_proofs", "sum_proof")},
        "votes": list(secret["votes"]),
        "rs": [hx(r, curve.nbytes) for r in secret["rs"]],
    }


def official_pk(curve, official: dict):
    """PK resmi dari board.json atau /api/params: jumlah kunci trustee yang bukti Schnorr-nya sah."""
    _, PK = verify_trustees(curve, official["election_id"], official["trustees"])
    return PK


def verify_opening(curve, PK, opening: dict) -> Tuple[bool, Optional[int], str]:
    """Kembalikan (ok, indeks pilihan, alasan)."""
    try:
        if opening["pk"] != pt_hex(curve, PK):
            return False, None, "PK di data pembukaan berbeda dari kunci pemilihan resmi"
        cts, votes, rs = opening["ballot"]["cts"], opening["votes"], opening["rs"]
        if not (isinstance(cts, list) and isinstance(votes, list) and isinstance(rs, list)
                and len(cts) == len(votes) == len(rs)):
            return False, None, "panjang data pembukaan tidak cocok"
        for j, (ct, m, rh) in enumerate(zip(cts, votes, rs)):
            if isinstance(m, bool) or m not in (0, 1):
                return False, None, f"nilai suara #{j + 1} bukan 0/1"
            r = sc_from_hex(curve, rh)
            C1 = curve.mul(r, curve.G)
            C2 = curve.add(curve.mul(m, curve.G), curve.mul(r, PK))
            if pt_hex(curve, C1) != ct["c1"] or pt_hex(curve, C2) != ct["c2"]:
                return False, None, f"ciphertext kandidat #{j + 1} tidak cocok dengan (rG, mG + r·PK)"
        if sum(votes) != 1:
            return False, None, "jumlah suara bukan 1"
        return True, votes.index(1), "semua ciphertext cocok dengan pilihan yang dibuka"
    except (KeyError, TypeError, ValueError) as e:
        return False, None, f"data pembukaan rusak ({e})"
