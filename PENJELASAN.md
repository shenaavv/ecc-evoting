# Penjelasan Cara Kerja (bahan presentasi & tanya-jawab)

Nomor slide merujuk ke "ECC Bagian 1" (aljabar abstrak) dan "ECC Bagian 2" (kurva eliptik).

## 1. Fondasi matematika

**Grup & medan (Bagian 1).** Titik-titik kurva eliptik + operasi `+` membentuk grup abelian. Koordinatnya dihitung di medan
berhingga GF(p) (slide 12-14) agar semua operasi berupa bilangan bulat tanpa pembulatan (slide 21).

**Kurva.** `y^2 = x^3 + ax + b (mod p)`, syarat `4a^3 + 27b^2 != 0` (slide 2, 22). Kode: `Curve.__init__` memeriksa syarat ini.

**Penjumlahan titik** `P+Q=R` (slide 8-10, 27): tarik garis lewat P dan Q, titik potong ketiga dicerminkan.
`m = (yp-yq)/(xp-xq)`, `xr = m^2-xp-xq`, `yr = m(xp-xr)-yp`. Pembagian = perkalian dengan invers modulo p
(`pow(x, -1, p)`). Kode: `Curve.add`.

**Penggandaan** `2P` (slide 13-15, 29): garis singgung. `m = (3xp^2+a)/(2yp)`, `xr = m^2-2xp`. Jika `yp=0` maka `2P=O`. Kode: `Curve.double`.

**Perkalian titik** `kP` (slide 19): double-and-add, contoh `23P = 2(2(2(2P)+P)+P)+P`. Kode: `Curve.mul`
(O(log k) operasi, jadi `kP` mudah). Kelemahannya: *add* hanya dilakukan untuk bit 1, sehingga waktu `kP` naik
seiring jumlah bit 1 di `k` dan membocorkan informasi kunci. Montgomery ladder (`Curve.mul_ladder`) selalu melakukan satu *add* dan satu *double*
per bit, sehingga korelasi itu hilang; ladder dipakai untuk nonce ECDSA, ECDH, dan dekripsi parsial trustee.

**ECDLP** (slide 20): diberikan `P` dan `Q=kP`, mencari `k` sulit. Ini satu-satunya "pintu satu arah" yang menjadi dasar
keamanan semua skema di proyek ini. Kode: `ecc/dlog.py` (hanya praktis untuk `k` kecil) dan demo serangan.

## 2. Skema yang dipakai

**ECDH** (slide 37-39). `A=aB`, `Bb=bB`, rahasia bersama `abB`. Penyadap hanya melihat `aB` dan `bB`; menghitung `abB`
dari keduanya adalah masalah Diffie-Hellman eliptik. Koordinat-x diturunkan jadi kunci simetris dengan HKDF.
Kunci publik lawan selalu divalidasi (`is_valid_public`) untuk mencegah *invalid-curve attack*: rumus add/double
tidak memakai `b`, jadi tanpa validasi titik dari kurva lain yang berorde kecil bisa membocorkan sebagian kunci.

**EC-ElGamal klasik** (slide 40-42). Pesan -> titik `PM` (Koblitz, slide 44-45). `C = (kB, PM + k·PB)` dengan nonce
`k` acak di `[1, n-1]` (slide 41 menulis `[1, p-1]`; lihat koreksi di bagian 4);
dekripsi `PM = C2 - b·C1` karena `k·PB = k·b·B = b·(kB)`. Demo teks: `python main.py toy`.

**EC-ElGamal lifted** (dipakai e-voting). Pesan `m` (integer kecil) dienkripsi sebagai `mG`: `C = (rG, mG + r·PK)`.
Karena `(m1+m2)G = m1G + m2G`, penjumlahan dua ciphertext komponen-demi-komponen = ciphertext dari `m1+m2`
(**homomorfik aditif**). Setelah total didekripsi diperoleh `T·G`; `T` (jumlah suara) kecil sehingga mudah dicari
dengan BSGS. Kelemahan: hanya cocok untuk pesan bilangan kecil, justru cocok untuk menghitung suara.

**ECDSA.** `r = (kG).x`, `s = k^-1 (z + r·d)`. Verifikasi: `X = (z/s)G + (r/s)Q`, sah jika `X.x = r`.
Nonce `k` dibuat deterministik dari HMAC(kunci privat, hash pesan). Demo `attack` menunjukkan bila `k` dipakai ulang,
kunci privat langsung bocor: `k = (z1-z2)/(s1-s2)`, `d = (s·k - z)/r`.

## 3. Bukti zero-knowledge (kenapa perlu)

ElGamal homomorfik tidak tahu isi suara, jadi pemilih curang bisa mengirim `Enc(5)` untuk satu kandidat, atau `Enc(-3)` untuk
lawannya, dan server tidak akan sadar. Solusinya, pemilih membuktikan tanpa membuka isinya:

1. **Bukti OR (0/1)** per ciphertext: "(C1,C2) berisi 0 ATAU 1". Dibangun dari dua pernyataan Chaum-Pedersen,
   satu benar (dibuktikan sungguhan) dan satu disimulasikan; tantangan keduanya dijumlah = hash (Fiat-Shamir).
2. **Bukti jumlah = 1**: jumlah semua ciphertext berisi tepat 1 (Chaum-Pedersen atas `ΣC1`, `ΣC2 - G`).
3. **Bukti dekripsi parsial** trustee: `log_G(PK_i) = log_{T1}(D_i)` (Chaum-Pedersen), supaya trustee tidak bisa curang saat dekripsi.
4. **Schnorr** kunci trustee: mencegah trustee terakhir memilih `PK_t` yang membatalkan kunci lain (*rogue-key*).

## 4. Pertanyaan yang mungkin ditanyakan dosen

- **Kenapa ECC, bukan RSA?** Keamanan setara dengan kunci jauh lebih pendek: 256-bit ECC ~ 3072-bit RSA (slide 46); cocok untuk perangkat terbatas (slide 47-48).
  Hasil ukur `bench.py` (keduanya lewat OpenSSL): membuat kunci ECC ~8700× lebih cepat dan menandatangani ~70× lebih
  cepat; tanda tangan 64 byte vs 384 byte. Verifikasi RSA justru sedikit lebih cepat (0,08 vs 0,10 ms) karena
  eksponen publiknya kecil (e = 65537), jadi jawaban jujurnya: ECC unggul di ukuran, keygen, dan sign.
- **Mengapa kunci privat dipilih di `[1, n-1]`, bukan `[1, p-1]`?** `n` = orde titik basis, jadi `kG = (k mod n)G`:
  kunci di atas `n` ekuivalen dengan `k mod n`, dan memilih dari `[1, p-1]` membuat sebaran kunci tidak seragam.
  Koreksi yang sama berlaku untuk **nonce `k` EC-ElGamal di slide 41** (ditulis `[1, p-1]`) dan kunci privat di
  slide 35. Kode memakai `[1, n-1]` untuk keduanya (`Curve.random_scalar`).
- **Apa itu titik O?** Elemen netral grup (slide 12), dilambangkan `None` di kode.
- **Kenapa kurva P-256?** Kurva standar NIST dengan orde prima (kofaktor 1), parameter teruji. Kurva mainan hanya untuk demonstrasi.
- **Apakah BSGS bisa memecahkan P-256?** Tidak: butuh ~2^128 langkah (lihat `python main.py attack`).
- **Apakah sistem ini aman untuk pemilu sungguhan?** Tidak; lihat bagian *Batasan* di README.
- **Properti keamanan apa saja yang dipenuhi?** Lihat tabel *Properti keamanan* di README: eligibility, uniqueness,
  validitas surat suara, integritas papan, verifiabilitas individual, cast-as-intended (Benaloh), dan verifiabilitas
  universal sudah ada. Privasi penuh hanya di CLI dengan `trustee.py` terpisah. Receipt-freeness di luar cakupan,
  dan robustness belum ada karena dekripsi masih *n-of-n*.
- **Bagaimana suara tetap rahasia padahal server tahu siapa yang sudah memilih?** Isi suara terenkripsi dengan kunci yang
  hanya bisa dipakai bersama oleh semua trustee, dan yang didekripsi hanya total, bukan suara individu.

## 5. Usulan pembagian tugas kelompok

| Peran | Tugas |
|---|---|
| Matematika ECC | `curves.py`, `dlog.py`, tes terhadap contoh slide, bagian teori laporan |
| Skema kunci publik | `ecdh.py`, `ecdsa.py`, `elgamal.py`, demo `ecdh`, `sign`, `toy` |
| Zero-knowledge & e-voting | `zkp.py`, `election.py`, `audit.py` |
| Keamanan & presentasi | `attack`, bagian batasan/ancaman, slide dan video demo |
