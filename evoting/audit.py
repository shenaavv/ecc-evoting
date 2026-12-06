"""
evoting/audit.py -- Audit publik (universal verifiability).

Siapa pun yang memegang file papan pengumuman (board.json) dapat memeriksa ulang
SEMUA langkah tanpa kunci rahasia apa pun:
  1. bukti kepemilikan kunci tiap trustee
  2. rantai hash papan tidak terputus / tidak diubah
  3. setiap surat suara: pemilih terdaftar, tidak ganda, tanda tangan ECDSA sah,
     bukti ZK 0/1 sah, bukti "tepat satu suara" sah
  4. penjumlahan homomorfik dihitung ulang
  5. bukti dekripsi parsial tiap trustee sah dan hasil akhir sama dengan yang diumumkan
"""
from __future__ import annotations

import hashlib
import json
from typing import List, Tuple

from ecc import get_curve
from .election import (BallotRejected, aggregate, canon, combine_tally, pt_from_hex, verify_ballot,
                       verify_trustees, _pt_nonzero)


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


def audit(data: dict) -> Report:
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
    registry = {vid: pt_from_hex(curve, h) for vid, h in data["voters"].items()}
    prev = hashlib.sha256(eid.encode()).hexdigest()
    seen, cts_lists, chain_ok, ballots_ok = set(), [], True, True
    for i, entry in enumerate(data["board"]):
        ballot = entry["ballot"]
        if entry["prev"] != prev or entry["hash"] != hashlib.sha256(bytes.fromhex(prev) + canon(ballot)).hexdigest():
            chain_ok = False
            rep.add(False, f"rantai hash putus pada entri #{i + 1}")
        prev = entry["hash"]
        vid = ballot.get("voter_id")
        try:
            if vid not in registry:
                raise BallotRejected("pemilih tidak terdaftar")
            if vid in seen:
                raise BallotRejected("pemilih ganda")
            seen.add(vid)
            cts_lists.append(verify_ballot(curve, PK, eid, len(cands), registry[vid], ballot))
        except BallotRejected as e:
            ballots_ok = False
            rep.add(False, f"surat suara #{i + 1} ({vid}): {e}")
    n = len(data["board"])
    if chain_ok:
        rep.add(True, f"rantai hash {n} entri papan pengumuman utuh")
    if ballots_ok:
        rep.add(True, f"{n} surat suara: tanda tangan ECDSA + bukti zero-knowledge semuanya sah, tidak ada pemilih ganda")

    # 4 & 5. tally
    res = data.get("result")
    if not res:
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


def audit_file(path: str) -> Report:
    with open(path, "r", encoding="utf-8") as f:
        return audit(json.load(f))
