#!/usr/bin/env python3
"""
FP Kriptografi -- Elliptic Curve Cryptography (ECC)
Sistem e-voting terenkripsi: EC-ElGamal (homomorfik) + ECDSA + ECDH + bukti zero-knowledge.

Jalankan:  python main.py            (menampilkan bantuan)
           python main.py all        (semua demo berurutan)
"""
import argparse
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import demos  # noqa: E402
from evoting.election import MIN_BALLOTS_FOR_TALLY  # noqa: E402


def run_tests() -> bool:
    suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"), top_level_dir=ROOT)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return result.wasSuccessful()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FP Kriptografi: e-voting terenkripsi berbasis ECC (P-256)")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("toy", help="ECC dari nol pada kurva mainan + contoh slide (ECDH, Koblitz, EC-ElGamal teks)")
    sub.add_parser("ecdh", help="ECDH P-256 + chat terenkripsi")
    sub.add_parser("sign", help="ECDSA: tanda tangan dokumen & login tanpa password")
    v = sub.add_parser("vote", help="e-voting terenkripsi (EC-ElGamal + ECDSA + ZK) -> board.json")
    v.add_argument("--voters", type=int, default=6, help="jumlah pemilih (default 6)")
    v.add_argument("--candidates", default="Andi,Budi,Citra", help='daftar kandidat, pisah koma')
    v.add_argument("--trustees", type=int, default=3, help="jumlah trustee (default 3)")
    v.add_argument("--trustee-pub", nargs="+", metavar="FILE",
                   help="kunci publik trustee eksternal (trustee.py keygen); tally lalu dijalankan lewat trustee.py")
    v.add_argument("--min-ballots", type=int, default=None,
                   help="jumlah suara minimal sebelum tally (default MIN_BALLOTS_FOR_TALLY = 3)")
    v.add_argument("--interactive", action="store_true", help="tiap pemilih memilih lewat keyboard")
    v.add_argument("--no-attacks", action="store_true", help="lewati uji kecurangan")
    v.add_argument("--out", default="board.json", help="berkas papan pengumuman")
    a = sub.add_parser("audit", help="audit publik berkas papan pengumuman")
    a.add_argument("file", nargs="?", default="board.json")
    a.add_argument("--receipts", help="berkas receipt pemilih (satu objek atau daftar) untuk dicek ada di papan")
    b = sub.add_parser("benaloh", help="periksa data pembukaan Benaloh challenge (cast-as-intended) dari browser")
    b.add_argument("file", help="berkas pembukaan yang diunduh dari website")
    b.add_argument("--board", help="board.json atau keluaran /api/params: sumber PK resmi (disarankan)")
    t = sub.add_parser("attack", help="simulasi serangan ECDLP (BSGS) & nonce-reuse ECDSA")
    t.add_argument("--max-bits", type=int, default=28, help="ukuran kunci lemah terbesar (default 28, maks disarankan 36)")
    sub.add_parser("all", help="jalankan semua demo berurutan")
    sub.add_parser("test", help="jalankan seluruh unit test")
    args = ap.parse_args(argv)

    if args.cmd is None:
        ap.print_help()
        print("\nCepat mulai:  python main.py all")
        return 0
    if args.cmd == "toy":
        demos.demo_toy()
    elif args.cmd == "ecdh":
        demos.demo_ecdh()
    elif args.cmd == "sign":
        demos.demo_sign()
    elif args.cmd == "vote":
        cands = [c.strip() for c in args.candidates.split(",") if c.strip()]
        min_ballots = MIN_BALLOTS_FOR_TALLY if args.min_ballots is None else args.min_ballots
        if len(cands) < 2 or args.voters < 1 or args.trustees < 1 or min_ballots < 0:
            ap.error("minimal 2 kandidat, 1 pemilih, 1 trustee")
        if args.voters < min_ballots:
            ap.error(f"--voters ({args.voters}) di bawah ambang tally {min_ballots}; "
                     "tambah pemilih atau turunkan --min-ballots")
        publics = None
        if args.trustee_pub:
            import json
            publics = []
            for path in args.trustee_pub:
                with open(path, "r", encoding="utf-8") as f:
                    publics.append(json.load(f))
        demos.demo_vote(args.voters, cands, args.interactive, args.out, not args.no_attacks, args.trustees,
                        min_ballots=min_ballots, trustee_publics=publics)
    elif args.cmd == "audit":
        return 0 if demos.demo_audit(args.file, args.receipts) else 1
    elif args.cmd == "benaloh":
        return 0 if demos.demo_benaloh(args.file, args.board) else 1
    elif args.cmd == "attack":
        demos.demo_attack(args.max_bits)
    elif args.cmd == "all":
        demos.demo_toy()
        demos.demo_ecdh()
        demos.demo_sign()
        out = demos.demo_vote(4, ["Andi", "Budi", "Citra"], False, "board.json", True, 3)
        demos.demo_audit(out, demos.receipts_path(out))
        demos.demo_attack(24)
    elif args.cmd == "test":
        return 0 if run_tests() else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
