#!/usr/bin/env python3
"""
FP Kriptografi -- Elliptic Curve Cryptography (ECC)
Sistem e-voting terenkripsi: EC-ElGamal (homomorfik) + ECDSA + ECDH + bukti zero-knowledge.

python3 main.py --help; python3 main.py vote --help
python3 main.py vote; python3 main.py audit; python3 webapp.py
"""
import argparse  # Membaca subperintah dan opsi command line.
import os  # Membantu membentuk path secara portabel.
import sys  # Mengakses path import, output terminal, dan exit code.
import unittest  # Menjalankan unit test proyek.

ROOT = os.path.dirname(os.path.abspath(__file__))  # Menentukan folder tempat main.py berada.
sys.path.insert(0, ROOT)  # Memastikan modul lokal proyek dapat di-import.

if hasattr(sys.stdout, "reconfigure"):  # Periksa dukungan konfigurasi encoding terminal.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Tampilkan teks dengan aman di terminal.

import demos  # noqa: E402  # Demo functions called by the CLI.
from evoting.election import MIN_BALLOTS_FOR_TALLY  # noqa: E402  # Default ballot threshold.


def run_tests() -> bool:  # Jalankan semua unit test dan kembalikan status berhasil/gagal.
    suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"), top_level_dir=ROOT)  # Temukan tes.
    result = unittest.TextTestRunner(verbosity=2).run(suite)  # Jalankan tes dengan output detail.
    return result.wasSuccessful()  # True hanya jika seluruh tes berhasil.


def main(argv=None) -> int:  # Fungsi utama; argv opsional untuk pemanggilan terprogram/test.
    ap = argparse.ArgumentParser(description="FP Kriptografi: e-voting terenkripsi berbasis ECC (P-256)")  # CLI.
    sub = ap.add_subparsers(dest="cmd")  # Simpan nama subperintah terpilih ke args.cmd.
    sub.add_parser("toy", help="ECC dari nol pada kurva mainan + contoh slide (ECDH, Koblitz, EC-ElGamal teks)")
    sub.add_parser("ecdh", help="ECDH P-256 + chat terenkripsi")  # Daftarkan demo pertukaran kunci.
    sub.add_parser("sign", help="ECDSA: tanda tangan dokumen & login tanpa password")  # Demo ECDSA.
    v = sub.add_parser("vote", help="e-voting terenkripsi (EC-ElGamal + ECDSA + ZK) -> board.json")  # Opsi vote.
    v.add_argument("--voters", type=int, default=6, help="jumlah pemilih (default 6)")  # Atur jumlah pemilih.
    v.add_argument("--candidates", default="Andi,Budi,Citra", help='daftar kandidat, pisah koma')  # Atur kandidat.
    v.add_argument("--trustees", type=int, default=3, help="jumlah trustee (default 3)")  # Atur jumlah trustee.
    v.add_argument("--trustee-pub", nargs="+", metavar="FILE",  # Terima file kunci publik trustee.
                   help="kunci publik trustee eksternal (trustee.py keygen); tally lalu dijalankan lewat trustee.py")
    v.add_argument("--min-ballots", type=int, default=None,  # Izinkan pengaturan ambang minimum tally.
                   help="jumlah suara minimal sebelum tally (default MIN_BALLOTS_FOR_TALLY = 3)")  # Help ambang.
    v.add_argument("--interactive", action="store_true", help="tiap pemilih memilih lewat keyboard")  # Input manual.
    v.add_argument("--no-attacks", action="store_true", help="lewati uji kecurangan")  # Lewati serangan.
    v.add_argument("--out", default="board.json", help="berkas papan pengumuman")  # Tentukan file papan output.
    a = sub.add_parser("audit", help="audit publik berkas papan pengumuman")  # Buat parser perintah audit.
    a.add_argument("file", nargs="?", default="board.json")  # Tentukan papan yang diperiksa.
    a.add_argument("--receipts", help="berkas receipt pemilih (satu objek atau daftar) untuk dicek ada di papan")
    b = sub.add_parser("benaloh", help="periksa data pembukaan Benaloh challenge (cast-as-intended) dari browser")
    b.add_argument("file", help="berkas pembukaan yang diunduh dari website")  # Minta file pembukaan.
    b.add_argument("--board", help="board.json atau keluaran /api/params: sumber PK resmi (disarankan)")  # Sumber PK.
    t = sub.add_parser("attack", help="simulasi serangan ECDLP (BSGS) & nonce-reuse ECDSA")  # Daftarkan demo serangan.
    t.add_argument("--max-bits", type=int, default=28, help="batas bit lemah (default 28; disarankan maks. 36)")
    sub.add_parser("all", help="jalankan semua demo berurutan")  # Daftarkan perintah gabungan demo.
    sub.add_parser("test", help="jalankan seluruh unit test")  # Daftarkan perintah tes.
    args = ap.parse_args(argv)  # Baca dan validasi argumen dari terminal.

    if args.cmd is None:  # Tidak ada perintah: tampilkan panduan penggunaan.
        ap.print_help()  # Cetak daftar perintah dan opsi.
        print("\nCepat mulai:  python main.py all")  # Tampilkan saran demo cepat.
        return 0  # Akhiri dengan status sukses.
    if args.cmd == "toy":  # Pilih cabang demo kurva mainan.
        demos.demo_toy()  # Jalankan demo ECC dasar.
    elif args.cmd == "ecdh":  # Pilih cabang demo ECDH.
        demos.demo_ecdh()  # Jalankan demo kanal terenkripsi.
    elif args.cmd == "sign":  # Pilih cabang demo ECDSA.
        demos.demo_sign()  # Jalankan demo tanda tangan.
    elif args.cmd == "vote":  # Pilih cabang e-voting.
        cands = [c.strip() for c in args.candidates.split(",") if c.strip()]  # Bersihkan daftar nama kandidat.
        min_ballots = MIN_BALLOTS_FOR_TALLY if args.min_ballots is None else args.min_ballots  # Pilih ambang tally.
        if len(cands) < 2 or args.voters < 1 or args.trustees < 1 or min_ballots < 0:  # Validasi jumlah dan parameter.
            ap.error("minimal 2 kandidat, 1 pemilih, 1 trustee")  # Tolak konfigurasi yang tidak valid.
        if args.voters < min_ballots:  # Pastikan suara cukup untuk tally.
            ap.error(f"--voters ({args.voters}) di bawah ambang tally {min_ballots}; "  # Jelaskan nilai yang kurang.
                     "tambah pemilih atau turunkan --min-ballots")  # Beri langkah perbaikan.
        publics = None  # None berarti demo membuat trustee lokal.
        if args.trustee_pub:  # Muat kunci eksternal jika diberikan.
            import json  # JSON hanya diperlukan pada cabang ini.
            publics = []  # Siapkan daftar kunci publik.
            for path in args.trustee_pub:  # Baca setiap file kunci.
                with open(path, "r", encoding="utf-8") as f:  # Buka file JSON UTF-8.
                    publics.append(json.load(f))  # Parse dan simpan objek kunci.
        demos.demo_vote(args.voters, cands, args.interactive, args.out, not args.no_attacks, args.trustees,  # Voting.
                        min_ballots=min_ballots, trustee_publics=publics)  # Teruskan ambang dan trustee eksternal.
    elif args.cmd == "audit":  # Pilih cabang audit papan.
        return 0 if demos.demo_audit(args.file, args.receipts) else 1  # Exit 0 jika lolos, 1 jika audit gagal.
    elif args.cmd == "benaloh":  # Pilih cabang pemeriksaan Benaloh.
        return 0 if demos.demo_benaloh(args.file, args.board) else 1  # Exit code mengikuti hasil verifikasi.
    elif args.cmd == "attack":  # Pilih cabang simulasi serangan.
        demos.demo_attack(args.max_bits)  # Jalankan demo dengan batas bit yang diminta.
    elif args.cmd == "all":  # Pilih rangkaian semua demo.
        demos.demo_toy()  # Jalankan contoh ECC kurva kecil.
        demos.demo_ecdh()  # Jalankan pertukaran kunci.
        demos.demo_sign()  # Jalankan demo tanda tangan.
        out = demos.demo_vote(4, ["Andi", "Budi", "Citra"], False, "board.json", True, 3)  # Demo voting.
        demos.demo_audit(out, demos.receipts_path(out))  # Audit papan dan receipt hasilnya.
        demos.demo_attack(24)  # Jalankan simulasi serangan 24-bit.
    elif args.cmd == "test":  # Pilih cabang unit test.
        return 0 if run_tests() else 1  # Kembalikan status tes sebagai exit code.
    return 0  # Akhiri perintah demo yang selesai normal.


if __name__ == "__main__":  # Hindari menjalankan CLI saat modul hanya di-import.
    sys.exit(main())  # Jalankan entry point dan kirim exit code ke sistem operasi.
