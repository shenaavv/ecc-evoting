#!/usr/bin/env python3
"""
trustee.py -- trustee sebagai program terpisah (F1b).

Tiap trustee menjalankan skrip ini di mesinnya sendiri dengan berkas kuncinya sendiri;
kunci privat d_i tidak pernah keluar dari berkas itu. Alur:

  1. keygen   : buat d_i, PK_i = d_i·G, dan bukti Schnorr. Berkas .key.json (RAHASIA) dan
                .pub.json (publik, diserahkan ke panitia).
                  python3 trustee.py keygen --election FP-KRIPTO-2026 --id trustee-1
  2. (panitia membuat pemilihan dengan semua .pub.json, pemilih memberi suara)
                  python3 main.py vote --trustee-pub trustee-1.pub.json trustee-2.pub.json ...
  3. decrypt  : trustee MENGAUDIT papan dulu (tanda tangan, bukti ZK, rantai hash, kepala bertanda
                tangan, jumlah suara minimal), lalu mengeluarkan D_i = d_i·T1 + bukti Chaum-Pedersen.
                  python3 trustee.py decrypt --key trustee-1.key.json --board board.json
  4. combine  : siapa pun menggabungkan semua dekripsi parsial (bukti diverifikasi) -> hasil di papan.
                  python3 trustee.py combine --board board.json --partials trustee-*.partial.json

Pengaman di langkah 3:
  * papan yang cacat atau di bawah ambang MIN_BALLOTS_FOR_TALLY ditolak. Tanpa ini, server curang
    bisa menyodorkan "papan" berisi satu suara korban untuk didekripsi sendirian.
  * trustee mencatat kepala papan yang sudah didekripsi di berkas kuncinya dan menolak papan lain
    untuk pemilihan yang sama (mencegah serangan selisih: tally papan A vs papan A tanpa korban).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from ecc import P256  # noqa: E402
from evoting.audit import audit  # noqa: E402
from evoting.election import (MIN_BALLOTS_FOR_TALLY, Trustee, aggregate, board_ciphertexts,  # noqa: E402
                              combine_tally, verify_trustees)


class TrusteeRefused(Exception):
    """Trustee menolak mendekripsi papan ini."""


def _load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save(path: str, data: dict, secret: bool = False):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    if secret:
        os.chmod(path, 0o600)


def keygen(election_id: str, tid: str) -> tuple[dict, dict]:
    """Kembalikan (isi berkas kunci rahasia, isi berkas publik)."""
    t = Trustee(P256, election_id, tid)
    return t.secret(), t.public()


def partial_decrypt(key: dict, board: dict, min_ballots: int = MIN_BALLOTS_FOR_TALLY) -> tuple[dict, dict]:
    """Audit papan lalu buat dekripsi parsial. Kembalikan (partial, key yang diperbarui)."""
    trustee = Trustee.from_secret(P256, key)
    if board.get("election_id") != trustee.election_id:
        raise TrusteeRefused("papan untuk pemilihan lain")
    mine = [t for t in board.get("trustees", []) if t.get("id") == trustee.id]
    if len(mine) != 1 or mine[0] != trustee.public():
        raise TrusteeRefused("kunci publik trustee ini tidak tercantum (persis) di papan")
    rep = audit(board, require_result=False)
    if not rep.ok:
        failed = "; ".join(label for ok, label in rep.checks if not ok)
        raise TrusteeRefused(f"audit papan gagal: {failed}")
    n = len(board["board"])
    if n < min_ballots:
        raise TrusteeRefused(f"baru {n} surat suara, minimal {min_ballots} agar pilihan individu tidak terbuka")
    head = board["head"]["hash"]
    done = key.get("decrypted_head")
    if done is not None and done != head:
        raise TrusteeRefused("trustee ini sudah mendekripsi papan lain untuk pemilihan yang sama")
    T = aggregate(P256, board_ciphertexts(P256, board["board"]), len(board["candidates"]))
    partial = {"trustee": trustee.id, "head": head, "items": trustee.partial_decrypt(T)}
    return partial, dict(key, decrypted_head=head)


def combine(board: dict, partials: list) -> dict:
    """Verifikasi semua dekripsi parsial dan tulis hasil ke papan."""
    rep = audit(board, require_result=False)
    if not rep.ok:
        raise ValueError("audit papan gagal: " + "; ".join(label for ok, label in rep.checks if not ok))
    head = board["head"]["hash"]
    for p in partials:
        if p.get("head") != head:
            raise ValueError(f"dekripsi parsial {p.get('trustee')} dibuat untuk papan lain")
    pks, _ = verify_trustees(P256, board["election_id"], board["trustees"])
    T = aggregate(P256, board_ciphertexts(P256, board["board"]), len(board["candidates"]))
    items = [{"trustee": p["trustee"], "items": p["items"]} for p in partials]
    counts = combine_tally(P256, T, pks, items, board["election_id"], len(board["board"]))
    return dict(board, result={"counts": counts, "partials": items})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Trustee terpisah: buat kunci, dekripsi parsial, gabungkan hasil")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="buat kunci trustee")
    k.add_argument("--election", required=True, help="id pemilihan, mis. FP-KRIPTO-2026")
    k.add_argument("--id", required=True, help="id trustee, mis. trustee-1")
    k.add_argument("--dir", default=".", help="folder keluaran")
    d = sub.add_parser("decrypt", help="audit papan lalu buat dekripsi parsial")
    d.add_argument("--key", required=True, help="berkas kunci rahasia trustee (.key.json)")
    d.add_argument("--board", default="board.json")
    d.add_argument("--out", help="berkas keluaran (default <id>.partial.json)")
    d.add_argument("--min-ballots", type=int, default=MIN_BALLOTS_FOR_TALLY)
    c = sub.add_parser("combine", help="gabungkan dekripsi parsial semua trustee ke papan")
    c.add_argument("--board", default="board.json")
    c.add_argument("--partials", nargs="+", required=True)
    c.add_argument("--out", help="berkas papan keluaran (default menimpa --board)")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "keygen":
            secret, public = keygen(args.election, args.id)
            kpath = os.path.join(args.dir, f"{args.id}.key.json")
            ppath = os.path.join(args.dir, f"{args.id}.pub.json")
            _save(kpath, secret, secret=True)
            _save(ppath, public)
            print(f"Kunci rahasia : {kpath}  (jangan dibagikan)")
            print(f"Kunci publik  : {ppath}  (serahkan ke panitia)")
        elif args.cmd == "decrypt":
            key = _load(args.key)
            partial, key = partial_decrypt(key, _load(args.board), args.min_ballots)
            out = args.out or f"{partial['trustee']}.partial.json"
            _save(out, partial)
            _save(args.key, key, secret=True)              # catat papan yang sudah didekripsi
            print(f"Papan lolos audit; dekripsi parsial {partial['trustee']} ditulis ke {out}")
        elif args.cmd == "combine":
            board = combine(_load(args.board), [_load(p) for p in args.partials])
            out = args.out or args.board
            _save(out, board)
            print("Hasil: " + ", ".join(f"{n}={c}" for n, c in zip(board["candidates"], board["result"]["counts"])))
            print(f"Papan dengan hasil ditulis ke {out}. Audit: python3 main.py audit {out}")
    except (TrusteeRefused, ValueError, KeyError, OSError) as e:
        print(f"DITOLAK: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
