"""
evoting/audit.py -- Audit publik (universal verifiability).

Siapa pun yang memegang file papan pengumuman (board.json) dapat memeriksa ulang
SEMUA langkah tanpa kunci rahasia apa pun:
  1. bukti kepemilikan kunci tiap trustee
  2. rantai hash papan tidak terputus / tidak diubah, dimulai dari genesis yang
     dihitung ulang, dan kepala rantai bertanda tangan server (F5)
  3. setiap surat suara: pemilih terdaftar, tidak ganda, tanda tangan ECDSA sah,
     bukti ZK 0/1 sah, bukti "tepat satu suara" sah
  4. penjumlahan homomorfik dihitung ulang
  5. bukti dekripsi parsial tiap trustee sah dan hasil akhir sama dengan yang diumumkan
  6. (opsional) receipt yang ditunjukkan pemilih masih ada di papan (individual verifiability)
"""
from __future__ import annotations

import json
from typing import List, Sequence, Tuple

from ecc import get_curve
from .election import (BallotRejected, _pt_nonzero, aggregate, check_receipt, combine_tally, duplicate_c1,
                       entry_hash, genesis_hash, pt_from_hex, verify_ballot, verify_head, verify_trustees)


class Report:
    def __init__(self):
        self.checks: List[Tuple[bool, str]] = []
        self.counts = None
        self.candidates = None

    def add(self, ok: bool, label: str):
        self.checks.append((ok, label))

    @property
    def ok(self) -> bool:
        return all(ok for ok, _ in self.checks) and bool(self.checks)


def audit(data: dict, receipts: Sequence[dict] = (), require_result: bool = True) -> Report:
    """require_result=False: periksa papan yang belum ditally (dipakai trustee sebelum mendekripsi)."""
    rep = Report()
    try:
        curve = get_curve(data["curve"])
        eid = data["election_id"]
        cands = data["candidates"]
        rep.candidates = cands
    except (KeyError, ValueError) as e:
        rep.add(False, f"format berkas tidak valid ({e})")
        return rep

    # 1. trustee
    try:
        trustee_pks, PK = verify_trustees(curve, eid, data["trustees"])
        rep.add(True, f"{len(trustee_pks)} trustee: bukti kepemilikan kunci (Schnorr) sah")
    except Exception as e:
        rep.add(False, f"trustee: {e}")
        return rep

    # 2 & 3. rantai hash + tiap surat suara
    try:
        registry = {vid: pt_from_hex(curve, h) for vid, h in data["voters"].items()}
        server_pub = _pt_nonzero(curve, data["server_pub"])
        prev = genesis_hash(curve, eid, PK, cands, server_pub)
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        rep.add(False, f"registry/kunci server tidak valid ({e})")
        return rep
    if data.get("genesis") not in (None, prev):
        rep.add(False, "genesis yang tercantum berbeda dari hasil hitung ulang")
    seen, seen_c1, cts_lists, chain_ok, ballots_ok = set(), set(), [], True, True
    for i, entry in enumerate(data["board"]):
        ballot = entry["ballot"]
        try:
            ok = entry["prev"] == prev and entry["hash"] == entry_hash(prev, ballot)
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            chain_ok = False
            rep.add(False, f"rantai hash putus pada entri #{i + 1}")
        prev = entry.get("hash", "")
        vid = ballot.get("voter_id") if isinstance(ballot, dict) else None
        try:
            if not isinstance(vid, str) or vid not in registry:
                raise BallotRejected("pemilih tidak terdaftar")
            if vid in seen:
                raise BallotRejected("pemilih ganda")
            seen.add(vid)
            cts_lists.append(verify_ballot(curve, PK, eid, len(cands), registry[vid], ballot))
            if duplicate_c1(ballot, seen_c1):
                raise BallotRejected("ciphertext ganda (salinan surat suara lain)")
            seen_c1.update(x["c1"] for x in ballot["cts"])
        except BallotRejected as e:
            ballots_ok = False
            rep.add(False, f"surat suara #{i + 1} ({vid}): {e}")
    n = len(data["board"])
    if chain_ok:
        rep.add(True, f"rantai hash {n} entri papan pengumuman utuh (dimulai dari genesis)")
    head = data.get("head")
    head_ok = (isinstance(head, dict) and verify_head(curve, server_pub, eid, head)
               and head.get("size") == n and head.get("hash") == prev)
    if head_ok:
        rep.add(True, f"kepala rantai ({n} entri) bertanda tangan server")
    else:
        rep.add(False, "tanda tangan kepala rantai tidak cocok dengan papan (entri dihapus/ditambah/diubah?)")
    for rc in receipts:
        ok, why = check_receipt(curve, server_pub, eid, data["board"], rc)
        rep.add(ok, "receipt: " + why)
    if ballots_ok:
        rep.add(True, f"{n} surat suara: tanda tangan ECDSA + bukti zero-knowledge semuanya sah, "
                      "tidak ada pemilih ganda maupun ciphertext ganda")

    # 4 & 5. tally
    res = data.get("result")
    if not res:
        if require_result:
            rep.add(False, "hasil belum dipublikasikan")
        return rep
    try:
        T = aggregate(curve, cts_lists, len(cands)) if ballots_ok and chain_ok else None
        if T is None:
            raise ValueError("tally dilewati karena ada surat suara/rantai yang cacat")
        counts = combine_tally(curve, T, trustee_pks, res["partials"], eid, n)
        rep.add(True, "penjumlahan homomorfik + bukti dekripsi parsial semua trustee sah")
        rep.add(counts == res["counts"], "hasil hitung ulang " + ("sama dengan" if counts == res["counts"] else "BERBEDA dari") + " hasil yang diumumkan")
        rep.add(sum(counts) == n, f"total suara ({sum(counts)}) = jumlah surat suara ({n})")
        rep.counts = counts
    except (ValueError, KeyError, IndexError, TypeError) as e:
        rep.add(False, f"tally: {e}")
    return rep


def load_receipts(path: str) -> List[dict]:
    """Berkas receipt: satu objek receipt atau daftar receipt."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else [data]


def audit_file(path: str, receipts: Sequence[dict] = ()) -> Report:
    with open(path, "r", encoding="utf-8") as f:
        return audit(json.load(f), receipts)
