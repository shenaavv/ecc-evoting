# ECC E-Voting: Sistem Pemungutan Suara Terenkripsi Berbasis Elliptic Curve Cryptography

Final Project mata kuliah Kriptografi dengan topik Elliptic Curve Cryptography (ECC).
Proyek ini adalah prototipe e-voting di mana suara dienkripsi, dijumlahkan dalam keadaan terenkripsi,
dan hasilnya dapat diaudit publik tanpa membuka suara individu. Inti solusinya adalah
**aritmetika kurva eliptik yang ditulis dari nol** (sesuai slide ECC Bagian 1 & 2) di atas kurva P-256,
dengan EC-ElGamal homomorfik, ECDSA, ECDH, dan bukti zero-knowledge.

## Anggota Kelompok

| Nama | NRP |
|---|---|
| Kanafira Vanesha Putri | 5027241010 |
| Fika Arka Nuriyah | 5027241071 |
| S. Farhan Baig | 5027241097 |

## Komponen

Proyek ini membangun:

| Komponen | Dipakai untuk | File |
|---|---|---|
| Kurva eliptik atas GF(p) (add, double, kP: double-and-add + Montgomery ladder) | fondasi semua skema | `ecc/curves.py` |
| **EC-ElGamal** (klasik + Koblitz, dan *lifted* homomorfik) | enkripsi suara, penjumlahan suara terenkripsi | `ecc/elgamal.py` |
| **ECDSA** | tanda tangan surat suara, login tanpa password | `ecc/ecdsa.py` |
| **ECDH** + HKDF + kanal terenkripsi | pertukaran kunci, demo chat | `ecc/ecdh.py` |
| Bukti zero-knowledge (Schnorr, Chaum-Pedersen, bukti OR) | membuktikan suara sah tanpa membukanya | `ecc/zkp.py` |
| BSGS / brute force untuk **ECDLP** | membaca hasil tally, simulasi serangan | `ecc/dlog.py` |
| Sistem e-voting + audit publik | aplikasi utama | `evoting/` |

Hanya memakai **pustaka standar Python** (tanpa `pip install`). Butuh Python 3.9+. Library `cryptography`
opsional: dipakai tes interoperabilitas dengan OpenSSL dan pembanding RSA di `bench.py`.

## Cara menjalankan

```bash
cd ecc-evoting
python3 main.py all         # semua demo berurutan (~10 detik)
```

### Website e-voting (demo lokal)

Jalankan server dengan Python 3.9+ (tanpa dependensi tambahan), lalu buka
`http://127.0.0.1:8000` di browser:

```bash
python3 webapp.py
```

Masuk sebagai pemilih dengan `pemilih-01` … `pemilih-08` / `suara2026`, atau pilih **Buat akun** untuk mendaftarkan
pemilih baru sebelum suara pertama masuk. Saat pemilih pertama kali masuk (atau mendaftar), **browser membuat pasangan
kunci ECDSA**. Hanya kunci publiknya yang dikirim ke server, dan kunci itu terikat ke akun satu kali saja. Pilihan
dienkripsi (EC-ElGamal), dibuktikan (zero-knowledge), dan ditandatangani **di browser** oleh `docs/ecc.js` dan
`docs/evoting.js`, yaitu port JavaScript dari `ecc/` dan `evoting/`. Server hanya menerima surat suara terenkripsi lalu
mengembalikan receipt bertanda tangan.

Sebelum mengirim, pemilih bisa menjalankan **Benaloh challenge** (cast-as-intended). Browser menampilkan sidik jari
surat suara terenkripsi, lalu pemilih memilih **Kirim** atau **Audit**. Audit membuka keacakan `r` dan pilihan,
menghitung ulang `(rG, mG + r·PK)`, lalu membuang surat suara itu; surat suara yang sudah dibuka tidak bisa dikirim.
Data pembukaan bisa diunduh dan diperiksa secara independen dengan
`python3 main.py benaloh benaloh-pembukaan.json --board board.json`.

Masuk sebagai panitia dengan `panitia` / `panitia2026` untuk menutup pemilihan (minimal 3 suara), menghitung tally,
dan menjalankan audit publik. Setelah tally, tombol **Audit ulang di browser** mengulang seluruh audit di JavaScript
dan memeriksa receipt pemilih yang sedang masuk. Berkas audit dapat diunduh lalu diperiksa dengan
`python3 main.py audit`. Status pemilihan, akun baru, dan sesi disimpan di memori, lalu kembali ke awal saat server
dihentikan.

Website ini hanya prototipe edukasi lokal. Registrasi terbuka tidak memverifikasi
identitas pemilih, akun panitia memakai kata sandi demo tetap, data tidak
persisten, dan aritmetika ECC bukan constant-time. Jangan gunakan untuk pemilu
sungguhan.

### GitHub Pages (simulasi penuh di browser)

`https://shenaavv.github.io/ecc-evoting/docs/index.html` **tidak membutuhkan server**. GitHub Pages hanya
menyajikan file statis, jadi `webapp.py` tidak berjalan di sana. Ketika API tidak ditemukan, halaman beralih ke
simulasi penuh (`docs/simulation.js`): server, ketiga trustee, tally, dan audit dijalankan JavaScript di browser
dengan kriptografi yang sama dengan versi Python (P-256, EC-ElGamal, bukti ZK, ECDSA, papan bertanda tangan).
Akun demonya sama dengan versi lokal. Data disimpan di `localStorage` dan bisa dihapus dengan tombol
**Reset simulasi**. Papan yang diunduh setelah tally lolos `python3 main.py audit`.

Bedanya dengan demo lokal: semua peran berada di satu browser, termasuk kunci privat trustee dan kunci tanda tangan
server. Simulasi ini memperlihatkan protokolnya, bukan pemisahan kepercayaan antarpihak.

Perintah CLI lainnya:

```bash
python3 main.py toy         # ECC pada kurva mainan + contoh-contoh persis dari slide
python3 main.py ecdh        # ECDH P-256 + chat terenkripsi + serangan MITM ditolak
python3 main.py sign        # ECDSA: tanda tangan dokumen, login tanpa password
python3 main.py vote        # e-voting terenkripsi -> menulis board.json
python3 main.py vote --voters 10 --candidates "Andi,Budi,Citra,Dewi"
python3 main.py vote --interactive     # pemilih memilih lewat keyboard
python3 main.py audit board.json       # audit publik hasil pemilihan
python3 main.py audit board.json --receipts board.receipts.json   # + cek receipt pemilih ada di papan
python3 main.py benaloh pembukaan.json --board board.json   # cek Benaloh challenge dari browser
python3 main.py attack --max-bits 32   # simulasi serangan ECDLP + nonce-reuse ECDSA
python3 main.py test        # seluruh unit test
python3 bench.py            # analisis kinerja -> docs/bench/ (lihat bagian Analisis kinerja)
```

### Trustee terpisah (`trustee.py`)

Di demo biasa ketiga trustee berjalan di satu proses. `trustee.py` memisahkannya: tiap trustee memegang berkas
kuncinya sendiri dan hanya mengeluarkan dekripsi parsial + bukti Chaum-Pedersen.

```bash
python3 trustee.py keygen --election FP-KRIPTO-2026 --id trustee-1     # tiap trustee, di mesinnya sendiri
python3 trustee.py keygen --election FP-KRIPTO-2026 --id trustee-2
python3 main.py vote --voters 6 --trustee-pub trustee-1.pub.json trustee-2.pub.json   # papan tanpa hasil
python3 trustee.py decrypt --key trustee-1.key.json --board board.json  # trustee mengaudit papan dulu
python3 trustee.py decrypt --key trustee-2.key.json --board board.json
python3 trustee.py combine --board board.json --partials trustee-1.partial.json trustee-2.partial.json
python3 main.py audit board.json --receipts board.receipts.json
```

Sebelum mendekripsi, trustee mengaudit papan dan menolak bila ada yang cacat atau suara di bawah ambang minimal.
Tanpa pengecekan ini, server bisa menyodorkan papan berisi satu suara korban saja. Trustee juga mencatat kepala papan
yang sudah didekripsinya dan menolak papan lain untuk pemilihan yang sama, supaya tidak ada serangan selisih
(tally papan A dibandingkan tally papan A tanpa korban).

## Cara kerja e-voting (ringkas)

1. **Setup.** Ada *t* trustee. Tiap trustee membuat kunci privat `d_i` dan publik `PK_i = d_i·G` plus bukti Schnorr
   (mencegah *rogue key*). Kunci pemilihan `PK = PK_1 + ... + PK_t`. Tidak ada satu pihak pun yang tahu kunci privat total.
2. **Voting.** Pemilih membuat vektor one-hot (mis. `[0,1,0]`) lalu mengenkripsi tiap elemen dengan EC-ElGamal lifted:
   `C = (rG, mG + r·PK)`. Ia melampirkan (a) bukti ZK tiap elemen adalah 0 atau 1, (b) bukti total tepat 1, dan
   (c) tanda tangan ECDSA atas seluruh surat suara.
3. **Server** memeriksa: pemilih terdaftar, belum memilih, tanda tangan sah, semua bukti ZK sah, dan `C1` belum pernah
   muncul di papan. Surat suara yang lolos masuk papan pengumuman berantai hash:
   - `genesis = SHA256("EVOTE-GENESIS-V1|" || canon{election_id, pk, candidates, server_pub})`
   - `hash_i = SHA256(hash_{i-1} || canon(ballot_i))`, dengan `hash_{-1} = genesis`
   - setiap kali entri ditambahkan, server menandatangani (ECDSA) `(election_id, size, head)`. Tanda tangan itu
     menjadi **receipt** pemilih. Rantai hash saja hanya membuktikan urutan internal, karena server bisa membangun ulang
     seluruh rantai dari genesis. Dengan receipt bertanda tangan, pemilih bisa membuktikan ke pihak ketiga bahwa
     suaranya pernah diterima jika suaranya kemudian hilang dari papan.
4. **Tally.** Ciphertext dijumlahkan per kandidat (sifat homomorfik: `Enc(a)+Enc(b)=Enc(a+b)`), tanpa mendekripsi suara
   individu. Setiap trustee memberi dekripsi parsial `D_i = d_i·T1` beserta bukti Chaum-Pedersen. Hasil `T2 - ΣD_i = (jumlah suara)·G`,
   lalu jumlah suara (kecil) dicari dengan ECDLP skala kecil (BSGS).
5. **Audit.** Siapa pun dengan `board.json` dapat memverifikasi ulang semuanya (`python3 main.py audit`), termasuk
   tanda tangan kepala rantai. Pemilih dapat menambahkan receipt-nya (`--receipts`) untuk memastikan suaranya masih ada.

### Flowchart

**Alur pemilihan dari setup sampai audit**

```mermaid
flowchart TD
    subgraph S["1. Setup"]
        T1["Trustee i: kunci d_i, PK_i = d_i·G"] --> T2["Bukti Schnorr kepemilikan d_i"]
        T2 --> T3["PK = PK_1 + ... + PK_t"]
        R["Pemilih: pasangan kunci ECDSA dibuat di perangkatnya<br/>hanya kunci publik masuk registry"]
    end

    subgraph V["2. Voting di perangkat pemilih (browser / CLI)"]
        V1["Pilihan → vektor one-hot, mis. [0,1,0]"] --> V2["Enkripsi tiap elemen:<br/>C = (rG, mG + r·PK)"]
        V2 --> V3["Bukti OR: tiap C berisi 0 atau 1"]
        V3 --> V4["Bukti jumlah: ΣC berisi tepat 1"]
        V4 --> V5["Tanda tangan ECDSA atas seluruh ballot"]
    end

    subgraph B["3. Server & papan"]
        B1{"Ballot lolos<br/>validasi?"} -- ya --> B2["Masuk papan berantai hash<br/>receipt bertanda tangan server"]
        B1 -- tidak --> B3["Ditolak: BallotRejected"]
    end

    subgraph TL["4. Tally"]
        L0{"Surat suara ≥<br/>MIN_BALLOTS_FOR_TALLY?"} -- ya --> L1["Jumlahkan ciphertext per kandidat:<br/>T1 = ΣC1, T2 = ΣC2"]
        L0 -- tidak --> LX["Ditolak: TallyRefused"]
        L1 --> L2["Tiap trustee: D_i = d_i·T1<br/>+ bukti Chaum-Pedersen"]
        L2 --> L3["T2 − ΣD_i = jumlah·G"]
        L3 --> L4["Jumlah suara dicari dengan BSGS"]
    end

    subgraph A["5. Audit publik"]
        A1["board.json (+ receipt pemilih)"] --> A2["Cek ulang tanda tangan, bukti ZK, C1 ganda,<br/>hash chain + kepala bertanda tangan,<br/>dekripsi parsial, hasil"]
    end

    T3 --> V2
    R --> V5
    V5 --> B1
    B2 --> L0
    L4 --> A1
```

**Validasi ballot di server** (fungsi `Election.submit`)

```mermaid
flowchart TD
    IN["Ballot masuk"] --> C1{"voter_id terdaftar<br/>di registry?"}
    C1 -- tidak --> X1["Tolak: tidak terdaftar"]
    C1 -- ya --> C2{"Belum pernah<br/>memilih?"}
    C2 -- tidak --> X2["Tolak: memilih dua kali"]
    C2 -- ya --> C3{"Tanda tangan ECDSA sah<br/>atas isi ballot?"}
    C3 -- tidak --> X3["Tolak: ballot diubah / tanda tangan palsu"]
    C3 -- ya --> C4{"Semua bukti OR 0/1 sah?<br/>(hash memuat voter_id)"}
    C4 -- tidak --> X4["Tolak: isi bukan 0/1, mis. Enc(5),<br/>atau bukti disalin dari pemilih lain"]
    C4 -- ya --> C5{"Bukti jumlah = 1 sah?"}
    C5 -- tidak --> X5["Tolak: lebih dari satu kandidat"]
    C5 -- ya --> C6{"C1 belum ada<br/>di papan?"}
    C6 -- tidak --> X6["Tolak: ciphertext ganda (salinan)"]
    C6 -- ya --> OK["Tambahkan ke papan:<br/>prev = hash entri sebelumnya<br/>server menandatangani kepala rantai<br/>kembalikan receipt"]
```

**Tally terenkripsi dan dekripsi bersama**

```mermaid
flowchart LR
    subgraph Papan
        b1["Ballot 1: C(1)"]
        b2["Ballot 2: C(2)"]
        bn["Ballot n: C(n)"]
    end
    b1 --> SUM
    b2 --> SUM
    bn --> SUM
    SUM["Penjumlahan homomorfik<br/>T = ΣC = Enc(Σm)"] --> P1["Trustee 1: D_1 = d_1·T1"]
    SUM --> P2["Trustee 2: D_2 = d_2·T1"]
    SUM --> P3["Trustee t: D_t = d_t·T1"]
    P1 --> CP{"Bukti Chaum-Pedersen<br/>tiap D_i sah?"}
    P2 --> CP
    P3 --> CP
    CP -- ya --> M["T2 − ΣD_i = jumlah·G"]
    CP -- tidak --> F["Ditolak: dekripsi parsial<br/>trustee tidak sah"]
    M --> BS["BSGS → jumlah suara"]
```

**Demo web: siapa memegang apa**

```mermaid
sequenceDiagram
    participant B as Browser pemilih (ecc.js, evoting.js)
    participant S as Server (webapp.py)
    participant T as Trustee
    B->>S: GET /api/params
    S-->>B: election_id, kandidat, PK, kunci trustee + bukti Schnorr, server_pub
    Note over B: verifikasi bukti Schnorr trustee, cek PK = ΣPK_i
    Note over B: login pertama: buat kunci ECDSA (d, Q), d tetap di browser
    B->>S: POST /api/voter-key {Q}
    Note over B: pilihan → one-hot → EC-ElGamal + bukti 0/1 + bukti jumlah + tanda tangan
    B->>S: POST /api/vote {ballot}
    Note over S: Election.submit: registry, suara ganda, tanda tangan, bukti ZK, C1 ganda
    S-->>B: receipt {size, hash, tanda tangan server}
    Note over B: verifikasi tanda tangan receipt, simpan di browser
    S->>T: penutupan: T = ΣC per kandidat
    T-->>S: D_i + bukti Chaum-Pedersen
    B->>S: GET /api/board
    Note over B: audit ulang di browser + cek receipt sendiri
```

Diagram 1–3 berlaku untuk CLI maupun web. Di web, langkah 2 (Voting) berjalan di browser pemilih: server tidak pernah
menerima pilihan polos atau kunci privat pemilih (`POST /api/vote` dengan `{"choice": ...}` ditolak 400).

Penjelasan matematika dan hubungannya dengan slide ada di **`PENJELASAN.md`**.

## Analisis kinerja (bahan presentasi)

`bench.py` mengukur kinerja sistem dengan minimal 30 ulangan per titik. Setiap angka adalah median, dan
rentang min-maks ditampilkan sebagai garis tipis di grafik. Hasilnya berupa grafik SVG (bisa langsung ditempel
ke slide), `docs/bench/results.json` (data mentah), dan laporan `docs/bench/index.html` yang berisi spesifikasi
mesin, versi Python dan library, semua grafik, serta tabel data di bawah tiap grafik.

```bash
python3 bench.py                    # pengukuran penuh, 30 ulangan (~20 menit)
python3 bench.py --reps 5           # cepat, untuk mencoba
python3 bench.py --render-only      # gambar ulang grafik dari results.json tanpa mengukur
```

Diukur di Intel Core Ultra 7 155H, RAM 7,5 GB, WSL2, CPython 3.12.3, `cryptography` 41.0.7 (OpenSSL 3.0.13).

**Surat suara.** Waktu membuat dan memverifikasi tumbuh linear terhadap jumlah kandidat, karena tiap kandidat
punya satu ciphertext dan satu bukti OR. Tambahannya sekitar 57 ms per kandidat saat membuat dan 45 ms saat
verifikasi. Ukurannya sekitar 568 byte per kandidat ditambah sekitar 378 byte tetap (bukti jumlah, tanda tangan,
identitas).

![Waktu membuat dan memverifikasi surat suara](docs/bench/ballot_time.svg)

![Ukuran surat suara](docs/bench/ballot_size.svg)

**Audit publik penuh.** Waktu audit tumbuh linear, sekitar 0,19 detik per surat suara (1,8 s untuk 10 pemilih,
8,0 s untuk 50, 18,8 s untuk 100), karena setiap tanda tangan dan bukti diverifikasi ulang.

![Waktu audit penuh](docs/bench/audit_time.svg)

**ECC P-256 vs RSA-3072.** Keduanya diukur lewat library `cryptography` (OpenSSL) agar adil, pada tingkat
keamanan setara (~128 bit, slide 46). ECC jauh lebih cepat untuk membuat kunci (~8700×) dan menandatangani
(~70×). Untuk verifikasi, RSA sedikit lebih cepat (0,081 vs 0,099 ms) karena eksponen publiknya kecil
(e = 65537). Kunci publik ECC 65 byte vs 384 byte, tanda tangan 64 byte vs 384 byte.

![ECC P-256 vs RSA-3072](docs/bench/ecc_vs_rsa.svg)

**Implementasi from-scratch.** ECDSA buatan sendiri di `ecc/` dilaporkan terpisah: sekitar 13 ms untuk keygen
dan verifikasi, 16 ms untuk tanda tangan, atau 130-420× lebih lambat dari OpenSSL. Penyebabnya aritmetika
affine di Python murni dengan satu invers modular per operasi titik, sementara OpenSSL memakai C/assembly yang
dioptimalkan.

![ECDSA from-scratch vs OpenSSL](docs/bench/scratch.svg)

## Struktur proyek

```
ecc-evoting/
  main.py            CLI (titik masuk)
  trustee.py         trustee sebagai program terpisah: keygen, decrypt (setelah audit), combine
  webapp.py          server website demo lokal (stdlib Python)
  demos.py           demo terpandu
  bench.py           analisis kinerja: surat suara, audit, ECC vs RSA-3072 -> docs/bench/
  charts.py          grafik SVG tanpa dependensi untuk bench.py
  docs/              UI responsif dan pratinjau statis GitHub Pages
    ecc.js           port JavaScript (BigInt) dari ecc/: kurva, ECDSA, bukti ZK
    evoting.js       port JavaScript dari evoting/: ballot, trustee, papan, audit
    simulation.js    pengganti webapp.py + trustee di GitHub Pages (simulasi penuh di browser)
    app.js           antarmuka; memanggil ecc.js + evoting.js di browser
    bench/           hasil bench.py: grafik SVG, results.json, laporan index.html
  ecc/               ECC dari nol: curves, ecdh, ecdsa, elgamal, zkp, dlog, util
  evoting/           election.py (sistem), audit.py (audit publik), benaloh.py (cek cast-as-intended)
  tests/             unit test ECC, e-voting, website, dan lintas bahasa Python <-> JS
    js/cli.js        jembatan Node untuk tes lintas bahasa (dilewati bila Node tidak ada)
    fixtures/        ballot buatan JS yang harus lolos verifikasi Python
```

## Verifikasi kebenaran

- Hasil pada kurva mainan cocok dengan slide: tabel `kP` mod 11 (slide 32), `P+Q=(8,8)` dan `2P=(5,9)` (slide 30-31),
  ECDH `(0,4)` (slide 39), encoding Koblitz huruf 'B' -> `(224, 248)` (slide 45).
- P-256: `n·G = O`, nilai `2G` cocok dengan nilai standar, dan tanda tangan ECDSA kita diverifikasi oleh OpenSSL
  (dan sebaliknya) lewat library `cryptography` (tes ini dilewati otomatis jika library tidak terpasang).

## Properti keamanan

Status setelah perbaikan F1-F13. Kolom terakhir menunjuk tes atau demo yang membuktikannya.

| Properti | Arti | Mekanisme | Status sekarang | Diuji / didemokan |
| --- | --- | --- | --- | --- |
| Eligibility | Hanya pemilih terdaftar yang bisa memilih | Registry kunci publik + tanda tangan ECDSA atas surat suara; di web kunci dibuat di browser dan diikat sekali ke akun | Ada. Akun demo web memakai kata sandi bersama: yang masuk lebih dulu mengikat kuncinya | `test_01_attacks_are_rejected`, `test_key_binding_once_and_validated` |
| Uniqueness | Satu pemilih satu suara | `election.voted` + tolak `C1` duplikat + bukti ZK terikat ke `(election_id, voter_id)` | Ada; penyalinan dan replay surat suara diuji (F2) | `TestBallotCopying`, `test_rejects_duplicate_votes`, serangan #6 di `main.py vote` |
| Ballot validity | Isi suara 0/1 dan total 1 | Bukti OR per kandidat + bukti jumlah Chaum-Pedersen | Ada | `test_01_attacks_are_rejected` (isi 5, dua pilihan, kosong) |
| Ballot privacy | Tidak ada pihak yang melihat pilihan individu | EC-ElGamal di perangkat pemilih + kunci terbagi ke trustee + ambang tally (F3) | CLI: ya, dengan `trustee.py` terpisah. Web: server hanya menerima ciphertext (F1), tetapi ketiga trustee masih berjalan di proses server. Pages: simulasi, tanpa pemisahan | `test_browser_ballot_hides_choice_until_tally`, `test_plain_choice_and_foreign_ballots_rejected`, `TestSeparateTrustees` |
| Integrity | Papan tidak bisa diubah diam-diam | Hash chain dari genesis + kepala rantai bertanda tangan server | Ada (F5). Server yang menulis ulang rantai lalu menandatangani ulang hanya ketahuan lewat receipt | `TestSignedHead`, bagian "server curang" di `main.py vote` |
| Individual verifiability | Pemilih bisa cek suaranya tercatat | Receipt bertanda tangan server + `audit --receipts` | Ada (F5); di web receipt diverifikasi dan disimpan browser | `test_deleted_entry_detected`, `test_forged_receipt_and_wrong_genesis` |
| Cast-as-intended | Pemilih bisa cek enkripsi sesuai pilihan | Benaloh challenge: buka surat suara, periksa di perangkat lain (`main.py benaloh`) | Ada (F8) di web dan Pages; hanya menangkap perangkat curang bila pemilih mau mengaudit | `TestBenaloh`, tes lintas bahasa Benaloh |
| Universal verifiability | Siapa pun bisa cek tally | `audit.py` (Python) dan audit di browser (JS) + bukti Chaum-Pedersen dekripsi parsial | Ada | `test_02_tally_and_audit`, `test_03_audit_detects_tampering`, `test_js_election_audited_by_python` |
| Receipt-freeness / coercion resistance | Pemilih tidak bisa membuktikan pilihannya ke pihak lain | Re-voting, mix-net | Di luar cakupan. Pemilih yang menyimpan nonce enkripsinya bisa membuktikan pilihan | - |
| Robustness | Tally tetap jalan bila trustee offline | Threshold t-of-n | Belum (n-of-n): satu trustee offline menggagalkan tally | `test_04_missing_trustee_cannot_decrypt` |

Properti di tingkat implementasi:

| Properti | Mekanisme | Status | Diuji / didemokan |
| --- | --- | --- | --- |
| Encoding kanonik | Skalar 64 hex, titik `04‖x‖y`, JSON terurut; Python dan JS menghasilkan byte yang sama | Ada (F6) | `TestCanonicalScalars`, `test_deterministic_primitives_match` |
| Pemisahan domain Fiat-Shamir | Tag per jenis bukti + konteks `(election_id, voter_id/trustee_id)` | Ada (F2) | `TestBallotCopying`, tes tag di `test_ecc.py` |
| Validasi titik (invalid-curve) | `is_valid_public` / `decode_point` menolak titik di luar kurva | Ada | `test_point_encoding_and_validation`, `test_rejects_invalid_public_key` |
| Ketahanan timing | Montgomery ladder untuk nonce ECDSA, ECDH, dekripsi parsial | Sebagian: jumlah operasi tidak lagi bergantung pada bit kunci, tetapi Python dan JS tetap bukan constant-time | `test_montgomery_ladder_matches_double_and_add` |

## Batasan (penting untuk dijelaskan saat presentasi)

Ini prototipe edukasi, **bukan sistem pemilu produksi**.

- Aritmetika **tidak constant-time** -> rentan side-channel (double-and-add hanya melakukan *add* untuk bit 1,
  jadi waktunya bergantung pada kunci). Operasi dengan skalar rahasia memakai Montgomery ladder, tetapi bigint Python tetap tidak
  constant-time, begitu pula port JavaScript-nya di browser. Di produksi pakai library teruji (OpenSSL, libsodium).
- `SecureChannel` memakai HMAC-SHA256 (mode counter + encrypt-then-MAC) dari stdlib untuk demo; produksi sebaiknya AES-GCM / ChaCha20-Poly1305.
- Tally baru boleh dijalankan setelah ada minimal `MIN_BALLOTS_FOR_TALLY` (default 3) surat suara, karena tally
  satu suara sama dengan pilihan orang itu. Ambang ini hanya mengurangi kebocoran: total yang kecil tetap memberi
  informasi ke sesama pemilih (mis. jika hasilnya 3-0, semua pemilih tahu pilihan satu sama lain).
- **Demo web:** kunci privat pemilih disimpan di `localStorage` browser. Kunci itu bisa dibaca skrip lain di origin
  yang sama atau oleh ekstensi, dan hilang bila data situs dihapus (pemilih tidak bisa memilih dari browser lain).
  Server juga yang menyajikan file JavaScript-nya, jadi pemilih tetap harus memercayai kode yang dikirim server.
  Ini masalah umum kriptografi di web. Benaloh challenge mengurangi risiko itu: perangkat yang mengenkripsi pilihan
  yang salah akan tertangkap bila pemilih mengaudit. Namun ini tidak mencegah kode jahat membocorkan pilihan
  lewat jalur lain.
- **Demo web:** akun `pemilih-01..08` memakai kata sandi bersama; siapa pun yang masuk lebih dulu mengikat kuncinya
  ke akun itu. Ketiga trustee masih berjalan di proses server yang sama (dekripsi tetap butuh semua bagian kunci,
  tetapi bukan pihak yang benar-benar terpisah). Untuk CLI, trustee yang benar-benar terpisah tersedia di `trustee.py`.
- **GitHub Pages:** server dan trustee disimulasikan di browser yang sama dengan pemilih, jadi tidak ada pemisahan
  kepercayaan (siapa pun yang memegang browser itu bisa mendekripsi suara individu). Kriptografi dan formatnya sama
  dengan versi Python.
- Server melihat *siapa* yang sudah memilih (bukan pilihannya). Tidak ada anonimitas penuh (butuh mix-net / blind signature).
- Tidak ada ketahanan terhadap pemaksaan/jual-beli suara (*coercion resistance*) dan tidak ada otoritas registrasi terpisah.
- Dekripsi butuh **semua** trustee (*n-of-n*); satu trustee offline menggagalkan tally. Skema *t-of-n* (Shamir) belum diimplementasi.
- Koreksi slide: kunci privat (slide 35) dan nonce `k` EC-ElGamal (slide 41) ditulis dipilih dari `[1, p-1]`;
  yang benar adalah `[1, n-1]` dengan `n` = orde titik basis. Kode ini memakai `n` untuk keduanya
  (`Curve.random_scalar`).

## Ide pengembangan

- Threshold t-of-n dengan Shamir secret sharing, atau DKG tanpa dealer.
- Pollard-rho untuk serangan ECDLP (memori O(1)).
- Koordinat proyektif/Jacobian untuk menghindari satu invers modular per operasi titik (lihat `bench.py`).
- Backend website produksi dengan basis data persisten dan layanan identitas terverifikasi.
- Kurva Edwards (Ed25519/EdDSA) sebagai pembanding.
