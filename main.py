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
    v.add_argument("--interactive", action="store_true", help="tiap pemilih memilih lewat keyboard")
    v.add_argument("--no-attacks", action="store_true", help="lewati uji kecurangan")
    v.add_argument("--out", default="board.json", help="berkas papan pengumuman")
    a = sub.add_parser("audit", help="audit publik berkas papan pengumuman")
    a.add_argument("file", nargs="?", default="board.json")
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
        if len(cands) < 2 or args.voters < 1 or args.trustees < 1:
            ap.error("minimal 2 kandidat, 1 pemilih, 1 trustee")
        demos.demo_vote(args.voters, cands, args.interactive, args.out, not args.no_attacks, args.trustees)
    elif args.cmd == "audit":
        return 0 if demos.demo_audit(args.file) else 1
    elif args.cmd == "attack":
        demos.demo_attack(args.max_bits)
    elif args.cmd == "all":
        demos.demo_toy()
        demos.demo_ecdh()
        demos.demo_sign()
        out = demos.demo_vote(4, ["Andi", "Budi", "Citra"], False, "board.json", True, 3)
        demos.demo_audit(out)
        demos.demo_attack(24)
    elif args.cmd == "test":
        return 0 if run_tests() else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
