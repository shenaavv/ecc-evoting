"""
demos.py -- Demo terpandu (keluaran berbahasa Indonesia) untuk tiap bagian proyek.
Teks sengaja ASCII saja supaya aman dijalankan di terminal Windows.
"""
from __future__ import annotations

import json
import os
import random
import secrets
import time
from math import log2

from ecc import P256, toy_curve_11, toy_curve_5, koblitz_curve_751
from ecc import dlog, ecdh, ecdsa
from ecc.elgamal import (ECElGamal, ALPHABET_36, encrypt_symbols, decrypt_symbols, koblitz_encode,
                         koblitz_decode, text_to_symbols, symbols_to_text)
from evoting.audit import audit, audit_file, load_receipts
from evoting.election import entry_hash, sign_head
from evoting.election import BallotRejected, Election, Trustee, Voter, sign_ballot


def section(title: str):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def short(h: str, n: int = 16) -> str:
    return h[:n] + "..."


# ----------------------------------------------------------------------------- toy
def demo_toy():
    section("DEMO 1: ECC pada kurva mainan -- mereplikasi contoh di slide")
    c = toy_curve_11()
    pts = c.all_points()
    print(f"Kurva y^2 = x^3 + x + 6 mod 11 (slide 23-24)")
    print(f"Titik: {sorted(pts)}")
    print(f"Jumlah titik = {len(pts)} + titik O (infinity) = {len(pts) + 1}  (slide: 13)")
    G = (2, 4)
    print(f"\nTabel kP untuk P = {G} (slide 32):")
    for k in range(1, 14):
        print(f"  {k:2d}P = {c.mul(k, G)}")
    P, Q = (2, 4), (5, 9)
    print(f"\nPenjumlahan P+Q dengan P={P}, Q={Q}: {c.add(P, Q)}   (slide 30: R(8,8))")
    print(f"Penggandaan 2P dengan P={P}       : {c.double(P)}   (slide 31: R(5,9))")
    k_true = 4
    Qk = c.mul(k_true, G)
    print(f"\nECDLP kecil: diberikan P={G}, Q={Qk}, cari k  ->  k = {dlog.bruteforce(c, Qk)}  (mudah karena n hanya 13)")

    section("DEMO 1b: ECDH pada kurva mainan (slide 39)")
    c5 = toy_curve_5()
    B = (0, 1)
    a, b = 2, 3
    PA, PB = c5.mul(a, B), c5.mul(b, B)
    print(f"Kurva y^2 = x^3 + 2x + 1 mod 5, basis B = {B}, orde {c5.n}")
    print(f"Alice: a={a} -> PA = aB = {PA}")
    print(f"Bob  : b={b} -> PB = bB = {PB}")
    print(f"Alice hitung a*PB = {c5.mul(a, PB)}")
    print(f"Bob   hitung b*PA = {c5.mul(b, PA)}   (harus sama; slide: (0,4))")

    section("DEMO 1c: EC-ElGamal untuk teks dengan encoding Koblitz (slide 41-45)")
    ck = koblitz_curve_751()
    print(f"Kurva y^2 = x^3 - x + 188 mod 751, N = {ck.n} titik (slide 45), basis B = {ck.G}")
    kappa = 20
    m = ALPHABET_36.index("B")
    pt = koblitz_encode(ck, m, kappa)
    print(f"Huruf 'B' -> m = {m}, kappa = {kappa} -> titik {pt}   (slide: (224, 248))")
    print(f"Decode titik {pt} -> m = floor((x-1)/kappa) = {koblitz_decode(pt, kappa)} -> '{ALPHABET_36[koblitz_decode(pt, kappa)]}'")
    eg = ECElGamal(ck)
    b_priv, b_pub = eg.keygen()
    text = "KRIPTOGRAFI2026"
    syms = text_to_symbols(text)
    cts = encrypt_symbols(eg, b_pub, syms, kappa)
    print(f"\nBob: kunci privat b = {b_priv}, kunci publik PB = bB = {b_pub}")
    print(f"Alice mengenkripsi '{text}' per huruf; C = (kB, PM + k*PB). 3 cipherteks pertama:")
    for ch, ct in zip(text, cts[:3]):
        print(f"  '{ch}' -> {ct}")
    out = symbols_to_text(decrypt_symbols(eg, b_priv, cts, kappa))
    print(f"Bob dekripsi: PM = (PM + k*PB) - b(kB)  -> '{out}'   {'[OK]' if out == text else '[GAGAL]'}")
    print("(Di praktik, pesan panjang memakai skema hibrida ECDH/ECIES + cipher simetris, bukan per huruf.)")


# ----------------------------------------------------------------------------- ECDH
def demo_ecdh():
    section("DEMO 2: ECDH P-256 + kanal pesan terenkripsi (chat Alice <-> Bob)")
    c = P256
    t = time.perf_counter()
    a, A = ecdh.generate_keypair(c)
    b, B = ecdh.generate_keypair(c)
    print(f"Alice publik: {short(c.encode_point(A).hex(), 24)}")
    print(f"Bob   publik: {short(c.encode_point(B).hex(), 24)}")
    sa = ecdh.shared_secret(c, a, B)
    sb = ecdh.shared_secret(c, b, A)
    print(f"Rahasia bersama Alice = {short(sa.hex(), 24)}")
    print(f"Rahasia bersama Bob   = {short(sb.hex(), 24)}  {'[SAMA]' if sa == sb else '[BEDA]'}   ({time.perf_counter() - t:.2f}s)")
    ea, ma = ecdh.derive_session_keys(c, a, A, B, b"chat-demo")
    eb, mb = ecdh.derive_session_keys(c, b, B, A, b"chat-demo")
    ca, cb = ecdh.SecureChannel(ea, ma), ecdh.SecureChannel(eb, mb)
    print("\nKunci sesi diturunkan dengan HKDF-SHA256 dari koordinat-x abB.")
    for sender, rcv, who, text in ((ca, cb, "Alice", "Halo Bob, ini pesan rahasia FP Kriptografi."),
                                   (cb, ca, "Bob", "Halo Alice, pesanmu sampai dengan aman.")):
        blob = sender.seal(text.encode())
        print(f"\n{who} kirim (di jaringan): {short(blob.hex(), 40)}")
        print(f"   diterima & didekripsi : {rcv.open(blob).decode()}")
    blob = bytearray(ca.seal(b"transfer 100 juta"))
    blob[20] ^= 1
    try:
        cb.open(bytes(blob))
    except ValueError as e:
        print(f"\nMitm mengubah 1 bit pesan -> ditolak: {e}")
    try:
        ecdh.shared_secret(c, a, (1, 1))
    except ValueError as e:
        print(f"Kunci publik palsu (1,1)  -> ditolak: {e}")


# ----------------------------------------------------------------------------- ECDSA
def demo_sign():
    section("DEMO 3: ECDSA -- tanda tangan dokumen dan login tanpa password")
    c = P256
    d, Q = ecdh.generate_keypair(c)
    doc = b"Surat Keputusan No. 123: Final Project Kriptografi disetujui."
    sig = ecdsa.sign(c, d, doc)
    print(f"Dokumen   : {doc.decode()}")
    print(f"Tanda tangan r = {short(format(sig[0], 'x'), 16)}  s = {short(format(sig[1], 'x'), 16)}")
    print(f"Verifikasi dokumen asli     : {ecdsa.verify(c, Q, doc, sig)}")
    print(f"Verifikasi dokumen diubah   : {ecdsa.verify(c, Q, doc + b'!', sig)}")
    _, Q2 = ecdh.generate_keypair(c)
    print(f"Verifikasi dengan kunci lain: {ecdsa.verify(c, Q2, doc, sig)}")
    print("\nLogin tanpa password (challenge-response):")
    server_db = {"alice": Q}
    challenge = secrets.token_bytes(16)
    print(f"  Server kirim tantangan acak : {challenge.hex()}")
    response = ecdsa.sign(c, d, b"LOGIN|alice|" + challenge)
    ok = ecdsa.verify(c, server_db["alice"], b"LOGIN|alice|" + challenge, response)
    print(f"  Client menandatangani; server verifikasi -> {'LOGIN BERHASIL' if ok else 'DITOLAK'} (tidak ada password dikirim)")


# ----------------------------------------------------------------------------- e-voting
def _bar(n, total, width=30):
    return "#" * (round(width * n / total) if total else 0)


def demo_vote(n_voters=6, candidates=("Andi", "Budi", "Citra"), interactive=False,
              out="board.json", attacks=True, n_trustees=3, min_ballots=None, trustee_publics=None):
    """trustee_publics: kunci publik trustee eksternal (trustee.py keygen). Bila diberikan, tally TIDAK
    dijalankan di sini; papan disimpan tanpa hasil untuk didekripsi tiap trustee secara terpisah."""
    candidates = list(candidates)
    c = P256
    eid = "FP-KRIPTO-2026"
    section("DEMO 4: E-voting terenkripsi (EC-ElGamal + ECDSA + bukti zero-knowledge)")
    print("1) SETUP: kunci pemilihan dipecah ke trustee; PK = PK_1 + ... + PK_t")
    if trustee_publics:
        trustees = None
        publics = list(trustee_publics)
        n_trustees = len(publics)
    else:
        trustees = [Trustee(c, eid, f"trustee-{i + 1}") for i in range(n_trustees)]
        publics = [t.public() for t in trustees]
    voters = [Voter(c, f"pemilih-{i + 1:02d}") for i in range(n_voters)]
    extra = Voter(c, "pemilih-extra")            # terdaftar, dipakai untuk uji serangan
    registry = {v.id: v.pub for v in voters + [extra]}
    kw = {} if min_ballots is None else {"min_ballots": min_ballots}
    election = Election(c, eid, candidates, publics, registry, **kw)
    print(f"   {n_trustees} trustee{' eksternal' if trustees is None else ''}, "
          "bukti kepemilikan kunci (Schnorr) terverifikasi.")
    print(f"   Kunci publik pemilihan PK = {short(c.encode_point(election.PK).hex(), 24)}")
    print(f"   {n_voters} pemilih terdaftar (+1 akun 'pemilih-extra' khusus uji kecurangan); tiap pemilih punya kunci ECDSA.")
    print(f"   Kandidat: {', '.join(candidates)}")
    print(f"   Tally hanya boleh dijalankan bila ada minimal {election.min_ballots} surat suara.")

    print("\n2) VOTING: tiap pemilih mengenkripsi vektor one-hot, melampirkan bukti ZK + tanda tangan ECDSA")
    truth = [0] * len(candidates)
    receipts = []                                 # tiap pemilih menyimpan receipt bertanda tangan server
    rng = random.Random(2026)
    for v in voters:
        if interactive:
            while True:
                raw = input(f"   {v.id}, pilih kandidat {', '.join(f'{i + 1}={n}' for i, n in enumerate(candidates))}: ").strip()
                if raw.isdigit() and 1 <= int(raw) <= len(candidates):
                    choice = int(raw) - 1
                    break
                print("   masukan tidak valid")
        else:
            choice = rng.choices(range(len(candidates)), weights=[4, 3, 2][:len(candidates)] + [1] * max(0, len(candidates) - 3))[0]
        t0 = time.perf_counter()
        ballot = v.cast(election, choice)
        t1 = time.perf_counter()
        receipt = election.submit(ballot)
        t2 = time.perf_counter()
        truth[choice] += 1
        receipts.append(receipt)
        print(f"   [OK] {v.id}: surat suara terenkripsi diterima (receipt #{receipt['size']} {short(receipt['hash'], 12)}) "
              f"buat {t1 - t0:.2f}s, verifikasi server {t2 - t1:.2f}s")
    one = election.board[0]["ballot"]["cts"][0]
    print(f"   Isi ballot di papan (contoh, kandidat 1): C1={short(one['c1'], 20)} C2={short(one['c2'], 20)} -> tidak terbaca")

    if attacks:
        print("\n3) UJI KECURANGAN (semua harus ditolak):")

        def attempt(label, ballot):
            try:
                election.submit(ballot)
                print(f"   [!!] {label}: DITERIMA (seharusnya ditolak)")
            except BallotRejected as e:
                print(f"   [DITOLAK] {label}: {e}")

        attempt("pemilih-01 memilih dua kali", voters[0].cast(election, 0))
        attempt("penyusup tak terdaftar", Voter(c, "penyusup").cast(election, 0))
        tampered = extra.cast(election, 0)
        tampered["cts"][0], tampered["cts"][1] = tampered["cts"][1], tampered["cts"][0]
        attempt("surat suara diubah setelah ditandatangani", tampered)
        attempt("ballot stuffing: 5 suara untuk kandidat 1 ([5,0,0]) dengan tanda tangan sah",
                extra.cast(election, votes=[5] + [0] * (len(candidates) - 1)))
        attempt("memilih 2 kandidat sekaligus ([1,1,0])",
                extra.cast(election, votes=[1, 1] + [0] * (len(candidates) - 2)))
        victim = election.board[0]["ballot"]
        copied = {k: v for k, v in json.loads(json.dumps(victim)).items() if k != "sig"}
        copied["voter_id"] = extra.id
        attempt(f"penyalinan surat suara {victim['voter_id']} oleh {extra.id} (ditandatangani ulang)",
                sign_ballot(c, extra.d, copied))
        print("   (Tanpa bukti zero-knowledge, ElGamal homomorfik akan menerima suara '5' tanpa sadar.)")
        print("   (Bukti ZK mengikat voter_id di hash Fiat-Shamir, jadi salinan ballot tidak sah untuk pemilih lain;"
              " server juga menolak C1 yang sudah ada di papan.)")

    if trustees is None:
        data = election.export()
        with open(out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        rpath = receipts_path(out)
        with open(rpath, "w", encoding="utf-8") as f:
            json.dump(receipts, f, indent=1)
        print(f"\n4) Papan TANPA hasil disimpan ke '{out}' (receipt: '{rpath}'). Trustee eksternal melanjutkan:")
        for t in publics:
            print(f"   python3 trustee.py decrypt --key {t['id']}.key.json --board {out}")
        print(f"   python3 trustee.py combine --board {out} --partials "
              + " ".join(f"{t['id']}.partial.json" for t in publics))
        print(f"   python3 main.py audit {out} --receipts {rpath}")
        return out

    print("\n4) TALLY: ciphertext dijumlahkan TERENKRIPSI; hanya total yang didekripsi bersama oleh semua trustee")
    t0 = time.perf_counter()
    counts = election.finish(trustees)
    print(f"   Dekripsi parsial + bukti Chaum-Pedersen tiap trustee terverifikasi ({time.perf_counter() - t0:.2f}s)")
    total = sum(counts)
    print("\n   HASIL:")
    for name, cnt in zip(candidates, counts):
        print(f"   {name:<10} {cnt:3d}  {_bar(cnt, total)}")
    print(f"   Hasil dekripsi == hitungan sebenarnya (ground truth demo)? {'YA [OK]' if counts == truth else 'TIDAK [GAGAL]'}")

    data = election.export()
    with open(out, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    rpath = receipts_path(out)
    with open(rpath, "w", encoding="utf-8") as f:
        json.dump(receipts, f, indent=1)
    print(f"\n5) PUBLIKASI: papan pengumuman disimpan ke '{out}', receipt pemilih ke '{rpath}'.")
    print(f"   Audit: python main.py audit {out} --receipts {rpath}")

    if attacks and len(data["board"]) >= 2:
        print("\n6) SERVER CURANG: menghapus satu suara lalu membangun ulang rantai hash dari genesis")
        bad = json.loads(json.dumps(data))
        victim = bad["board"].pop(1)
        prev = bad["genesis"]
        for e in bad["board"]:
            e["prev"], e["hash"] = prev, entry_hash(prev, e["ballot"])
            prev = e["hash"]
        print(f"   Suara {victim['ballot']['voter_id']} dihapus; rantai baru konsisten secara internal.")
        rep = audit(bad)
        why = [label for ok, label in rep.checks if not ok][:1]
        print(f"   Audit tanpa receipt   : {'lolos' if rep.ok else 'GAGAL'} -> {why[0] if why else '-'}")
        bad["head"] = sign_head(c, election.server_d, eid, len(bad["board"]), prev)   # server menandatangani ulang
        rep = audit(bad)
        chain = all(ok for ok, label in rep.checks if "rantai" in label or "kepala" in label)
        print(f"   Server menandatangani ulang kepala rantai -> cek rantai & kepala: {'lolos' if chain else 'GAGAL'}"
              " (tally pun bisa dihitung ulang bila trustee ikut curang)")
        rep = audit(bad, receipts)
        why = [label for ok, label in rep.checks if not ok and label.startswith("receipt")]
        print(f"   Audit dengan receipt pemilih: {'lolos' if rep.ok else 'GAGAL'} -> {why[0] if why else '-'}")
        print("   Receipt bertanda tangan server adalah bukti yang bisa ditunjukkan pemilih ke pihak ketiga.")
    return out


def receipts_path(board_path: str) -> str:
    stem = board_path[:-5] if board_path.endswith(".json") else board_path
    return stem + ".receipts.json"


def demo_audit(path="board.json", receipts_file=None):
    section(f"DEMO 5: Audit publik terhadap '{path}' (tanpa kunci rahasia)")
    if not os.path.exists(path):
        print(f"Berkas '{path}' tidak ditemukan. Jalankan dulu: python main.py vote")
        return False
    receipts = load_receipts(receipts_file) if receipts_file else []
    t0 = time.perf_counter()
    rep = audit_file(path, receipts)
    for ok, label in rep.checks:
        print(f"  [{'OK' if ok else 'GAGAL'}] {label}")
    print(f"\nHasil audit: {'SEMUA VALID' if rep.ok else 'ADA MASALAH -- PEMILIHAN TIDAK DAPAT DIPERCAYA'} ({time.perf_counter() - t0:.2f}s)")
    if rep.ok and rep.counts is not None:
        print("Hasil yang diverifikasi: " + ", ".join(f"{n}={c}" for n, c in zip(rep.candidates, rep.counts)))
    return rep.ok


def demo_benaloh(path, official_path=None):
    """Pemeriksa independen Benaloh challenge (F8)."""
    from ecc.curves import P256 as c
    from evoting import benaloh
    from evoting.election import pt_from_hex
    section(f"Benaloh challenge: memeriksa pembukaan '{path}'")
    with open(path, "r", encoding="utf-8") as f:
        opening = json.load(f)
    if official_path:
        with open(official_path, "r", encoding="utf-8") as f:
            official = json.load(f)
        PK = benaloh.official_pk(c, official)
        print(f"PK resmi dihitung dari {len(official['trustees'])} kunci trustee di '{official_path}'.")
    else:
        PK = pt_from_hex(c, opening["pk"])
        print("PERINGATAN: PK diambil dari data pembukaan itu sendiri. Bandingkan dengan board.json/params resmi "
              "(--board) agar perangkat curang tidak bisa memakai PK palsu.")
    ok, choice, why = benaloh.verify_opening(c, PK, opening)
    print(f"Pemilih     : {opening.get('voter_id')}  pemilihan {opening.get('election_id')}")
    print(f"Sidik jari  : {benaloh.fingerprint(opening['ballot'])}  (cocokkan dengan yang ditampilkan browser)")
    if ok:
        cands = official.get("candidates") if official_path else None
        label = cands[choice] if cands else f"kandidat #{choice + 1}"
        print(f"[OK] {why}: surat suara berisi pilihan {label}.")
    else:
        print(f"[GAGAL] {why}. Perangkat TIDAK mengenkripsi pilihan yang diklaim.")
    return ok


# ----------------------------------------------------------------------------- serangan
def _fmt_time(sec: float) -> str:
    if sec < 1:
        return f"{sec * 1000:.0f} ms"
    if sec < 120:
        return f"{sec:.1f} s"
    if sec < 86400 * 2:
        return f"{sec / 3600:.1f} jam"
    if sec < 86400 * 365 * 2:
        return f"{sec / 86400:.1f} hari"
    return f"{sec / (86400 * 365):.2e} tahun"


def demo_attack(max_bits=28):
    section("DEMO 6: Simulasi serangan -- kenapa ECDLP aman hanya jika kuncinya besar")
    c = P256
    print("Skenario: kunci privat k yang pendek (hanya b bit) pada P-256. Penyerang hanya tahu Q = kG.")
    print(f"{'bit':>4} {'ruang kunci':>12} {'brute force':>13} {'BSGS (akar)':>13}  hasil")
    ops_per_sec = None
    for bits in range(12, max_bits + 1, 4):
        k = secrets.randbits(bits) | (1 << (bits - 1))
        Q = c.mul(k, c.G)
        bf = "-"
        if bits <= 16:
            t0 = time.perf_counter()
            kb = dlog.bruteforce(c, Q, 1 << bits)
            dt = time.perf_counter() - t0
            bf = _fmt_time(dt)
            assert kb == k
        t0 = time.perf_counter()
        kk = dlog.bsgs(c, Q, 1 << bits)
        dt = time.perf_counter() - t0
        ops_per_sec = (2 * (int((1 << bits) ** 0.5) + 1)) / dt if dt > 0 else ops_per_sec
        print(f"{bits:>4} {'2^' + str(bits):>12} {bf:>13} {_fmt_time(dt):>13}  k {'ditemukan' if kk == k else 'GAGAL'}")
    if ops_per_sec:
        for bits in (64, 128, 256):
            steps = 2.0 ** (bits / 2)          # BSGS / Pollard-rho ~ sqrt(ruang kunci)
            print(f"\nKunci {bits} bit: ~2^{bits // 2} langkah. Pada laju laptop ini ({ops_per_sec:,.0f} langkah/s) "
                  f"~ {_fmt_time(steps / ops_per_sec)}" + ("  <- inilah mengapa P-256 dianggap aman" if bits == 256 else ""))
        print("(Serangan terbaik yang diketahui untuk kurva standar tetap eksponensial: ~sqrt(n) langkah, "
              "karena itu ECC 256-bit ~ RSA 3072-bit, slide 46.)")

    section("DEMO 6b: ECDSA nonce reuse -- kesalahan implementasi yang membocorkan kunci privat")
    d, Q = ecdh.generate_keypair(c)
    k = secrets.randbelow(c.n - 1) + 1
    m1, m2 = b"bayar Rp 1.000.000 ke Andi", b"bayar Rp 9.000.000 ke Budi"
    s1, s2 = ecdsa.sign(c, d, m1, k=k), ecdsa.sign(c, d, m2, k=k)     # BUG: nonce sama dipakai dua kali
    print("Perangkat yang salah memakai nonce k yang SAMA untuk dua pesan -> r sama:", s1[0] == s2[0])
    n = c.n
    z1, z2 = ecdsa.message_to_int(c, m1), ecdsa.message_to_int(c, m2)
    k_rec = (z1 - z2) * pow(s1[1] - s2[1], -1, n) % n          # k = (z1 - z2)/(s1 - s2)
    d_rec = (s1[1] * k_rec - z1) * pow(s1[0], -1, n) % n         # d = (s*k - z)/r
    print(f"Penyerang menghitung k = (z1-z2)/(s1-s2) dan d = (s*k - z)/r")
    print(f"Kunci privat korban pulih? {d_rec == d}  -> penyerang kini dapat memalsukan tanda tangan apa pun")
    print("Itulah sebabnya nonce di proyek ini dibuat deterministik dari (kunci privat, pesan) via HMAC.")
    forged = ecdsa.sign(c, d_rec, b"bayar Rp 999.000.000 ke Penyerang")
    print(f"Tanda tangan palsu diterima verifier? {ecdsa.verify(c, Q, b'bayar Rp 999.000.000 ke Penyerang', forged)}")
