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
| Kurva eliptik atas GF(p) (add, double, kP) | fondasi semua skema | `ecc/curves.py` |
| **EC-ElGamal** (klasik + Koblitz, dan *lifted* homomorfik) | enkripsi suara, penjumlahan suara terenkripsi | `ecc/elgamal.py` |
| **ECDSA** | tanda tangan surat suara, login tanpa password | `ecc/ecdsa.py` |
| **ECDH** + HKDF + kanal terenkripsi | pertukaran kunci, demo chat | `ecc/ecdh.py` |
| Bukti zero-knowledge (Schnorr, Chaum-Pedersen, bukti OR) | membuktikan suara sah tanpa membukanya | `ecc/zkp.py` |
| BSGS / brute force untuk **ECDLP** | membaca hasil tally, simulasi serangan | `ecc/dlog.py` |
| Sistem e-voting + audit publik | aplikasi utama | `evoting/` |

Hanya memakai **pustaka standar Python** (tanpa `pip install`). Butuh Python 3.9+.

## Cara menjalankan

```bash
cd ecc-evoting
python3 main.py all         # semua demo berurutan (~5 detik)
```

### Website e-voting (demo lokal)

Jalankan server dengan Python 3.9+ (tanpa dependensi tambahan), lalu buka
`http://127.0.0.1:8000` di browser:

```bash
python3 webapp.py
```

### Website deploy

Setelah menjalankan server, buka link berikut ini 
`https://shenaavv.github.io/ecc-evoting/docs/index.html`

Masuk sebagai pemilih dengan `pemilih-01` / `suara2026` untuk memberikan satu
suara, atau pilih **Buat akun** untuk mendaftarkan pemilih demo baru sebelum
suara pertama masuk. Masuk sebagai panitia dengan `panitia` / `panitia2026`
untuk menutup pemilihan, menghitung tally, dan menjalankan audit publik.
Berkas audit dapat diunduh setelah tally. Status pemilihan, akun baru, dan sesi
disimpan di memori, lalu kembali ke awal saat server dihentikan.

Website ini hanya prototipe edukasi lokal. Registrasi terbuka tidak memverifikasi
identitas pemilih, akun panitia memakai kata sandi demo tetap, data tidak
persisten, dan aritmetika ECC bukan constant-time. Jangan gunakan untuk pemilu
sungguhan.

Perintah CLI lainnya:

```bash
python3 main.py toy         # ECC pada kurva mainan + contoh-contoh persis dari slide
python3 main.py ecdh        # ECDH P-256 + chat terenkripsi + serangan MITM ditolak
python3 main.py sign        # ECDSA: tanda tangan dokumen, login tanpa password
python3 main.py vote        # e-voting terenkripsi -> menulis board.json
python3 main.py vote --voters 10 --candidates "Andi,Budi,Citra,Dewi"
python3 main.py vote --interactive     # pemilih memilih lewat keyboard
python3 main.py audit board.json       # audit publik hasil pemilihan
python3 main.py attack --max-bits 32   # simulasi serangan ECDLP + nonce-reuse ECDSA
python3 main.py test        # seluruh unit test
```

## Cara kerja e-voting (ringkas)

1. **Setup.** Ada *t* trustee. Tiap trustee membuat kunci privat `d_i` dan publik `PK_i = d_i·G` plus bukti Schnorr
   (mencegah *rogue key*). Kunci pemilihan `PK = PK_1 + ... + PK_t`. Tidak ada satu pihak pun yang tahu kunci privat total.
2. **Voting.** Pemilih membuat vektor one-hot (mis. `[0,1,0]`) lalu mengenkripsi tiap elemen dengan EC-ElGamal lifted:
   `C = (rG, mG + r·PK)`. Ia melampirkan (a) bukti ZK tiap elemen adalah 0 atau 1, (b) bukti total tepat 1, dan
   (c) tanda tangan ECDSA atas seluruh surat suara.
3. **Server** memeriksa: pemilih terdaftar, belum memilih, tanda tangan sah, semua bukti ZK sah. Surat suara yang lolos
   masuk papan pengumuman berantai hash.
4. **Tally.** Ciphertext dijumlahkan per kandidat (sifat homomorfik: `Enc(a)+Enc(b)=Enc(a+b)`), tanpa mendekripsi suara
   individu. Setiap trustee memberi dekripsi parsial `D_i = d_i·T1` beserta bukti Chaum-Pedersen. Hasil `T2 - ΣD_i = (jumlah suara)·G`,
   lalu jumlah suara (kecil) dicari dengan ECDLP skala kecil (BSGS).
5. **Audit.** Siapa pun dengan `board.json` dapat memverifikasi ulang semuanya (`python3 main.py audit`).

Penjelasan matematika dan hubungannya dengan slide ada di **`PENJELASAN.md`**.

## Struktur proyek

```
ecc-evoting/
  main.py            CLI (titik masuk)
  webapp.py          server website demo lokal (stdlib Python)
  demos.py           demo terpandu
  docs/              UI responsif dan pratinjau statis GitHub Pages
  ecc/               ECC dari nol: curves, ecdh, ecdsa, elgamal, zkp, dlog, util
  evoting/           election.py (sistem), audit.py (audit publik)
  tests/             unit test ECC, e-voting, dan website
```

## Verifikasi kebenaran

- Hasil pada kurva mainan cocok dengan slide: tabel `kP` mod 11 (slide 32), `P+Q=(8,8)` dan `2P=(5,9)` (slide 30-31),
  ECDH `(0,4)` (slide 39), encoding Koblitz huruf 'B' -> `(224, 248)` (slide 45).
- P-256: `n·G = O`, nilai `2G` cocok dengan nilai standar, dan tanda tangan ECDSA kita diverifikasi oleh OpenSSL
  (dan sebaliknya) lewat library `cryptography` (tes ini dilewati otomatis jika library tidak terpasang).

## Batasan (penting untuk dijelaskan saat presentasi)

Ini prototipe edukasi, **bukan sistem pemilu produksi**.

- Aritmetika **tidak constant-time** -> rentan side-channel. Di produksi pakai library teruji (OpenSSL, libsodium).
- `SecureChannel` memakai HMAC-SHA256 (mode counter + encrypt-then-MAC) dari stdlib untuk demo; produksi sebaiknya AES-GCM / ChaCha20-Poly1305.
- Server melihat *siapa* yang sudah memilih (bukan pilihannya). Tidak ada anonimitas penuh (butuh mix-net / blind signature).
- Tidak ada ketahanan terhadap pemaksaan/jual-beli suara (*coercion resistance*) dan tidak ada otoritas registrasi terpisah.
- Dekripsi butuh **semua** trustee (*n-of-n*); satu trustee offline menggagalkan tally. Skema *t-of-n* (Shamir) belum diimplementasi.
- Slide menyebut kunci privat dipilih dari `[1, p-1]`; yang benar adalah `[1, n-1]` dengan `n` = orde titik basis (kode ini memakai `n`).

## Ide pengembangan

- Threshold t-of-n dengan Shamir secret sharing, atau DKG tanpa dealer.
- Pollard-rho untuk serangan ECDLP (memori O(1)), dan perbandingan kinerja ECC vs RSA.
- Backend website produksi dengan basis data persisten dan layanan identitas terverifikasi.
- Kurva Edwards (Ed25519/EdDSA) sebagai pembanding.
