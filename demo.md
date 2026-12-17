# Naskah Video Demo Final Project

- **Durasi:** 5 menit
- **Topik:** e-voting terenkripsi berbasis Elliptic Curve Cryptography (ECC)
- **Pembicara 1:** Kanafira Vanesha Putri — pengantar dan entry point CLI
- **Pembicara 2:** Fika Arka Nuriyah — mayoritas detail kode voting dan audit
- **Pembicara 3:** S. Farhan Baig — demo website; penjelasan kode sangat singkat

Panduan ini memakai demo CLI agar alur dan keluarannya mudah diulang. `main.py` adalah titik masuk dan pengatur perintah; proses voting, bukti kriptografi, tally, serta audit berada di modul lain. Penjelasan seluruh baris `main.py` tersedia di bagian akhir dokumen ini.

## Persiapan sebelum merekam

Pastikan terminal sedang berada di folder repository. Siapkan editor untuk membuka `main.py`, `demos.py`, `evoting/election.py`, dan `evoting/audit.py`. Siapkan juga browser untuk demo website.

Perintah yang akan ditampilkan/dijalankan di video:

```bash
python3 main.py --help
python3 main.py vote --help
python3 main.py vote --voters 3 --no-attacks --out board-demo.json
python3 main.py audit board-demo.json --receipts board-demo.receipts.json
```

Jalankan server website sebelum mulai merekam agar tidak menghabiskan waktu menunggu startup. Biarkan terminal server tetap berjalan:

```bash
python3 webapp.py
```

Buka `http://127.0.0.1:8000`. Akun demo website: pemilih `pemilih-01` / `suara2026`, panitia `panitia` / `panitia2026`. Server lokal menyimpan status di memori; jangan hentikan atau mulai ulang server di tengah demo.

Tiga pemilih memenuhi ambang minimum tally bawaan. Opsi `--no-attacks` membuat demo CLI fokus pada voting dan tally. File `board-demo.json` serta `board-demo.receipts.json` dibuat di folder aktif; nilai kriptografisnya berubah setiap dijalankan.

## Skrip video 5 menit

### Pembicara 1 — Kanafira Vanesha Putri (0:00–1:35)

**Tampilan dan perintah:** tunjukkan folder proyek, jalankan `python3 main.py --help`, lalu `python3 main.py vote --help`. Buka `main.py` baris 1–32 dan 57–68.

**Naskah:**

> Halo, kami akan mendemonstrasikan Final Project Kriptografi: sistem e-voting yang menggunakan Elliptic Curve Cryptography atau ECC. Tujuan utamanya adalah menjaga pilihan tiap pemilih tetap terenkripsi, tetapi tetap memungkinkan suara dihitung dan hasilnya diaudit.
>
> Pertama saya tampilkan bantuan program. Perintah `python3 main.py --help` memperlihatkan daftar subperintah, sedangkan `python3 main.py vote --help` memperlihatkan opsi khusus voting. Di `main.py`, baris 1 sampai 21 menyiapkan lingkungan dan import; fungsi `main` di baris 30 membuat parser dan mendaftarkan subperintah.
>
> `main.py` adalah pengatur perintah, bukan tempat seluruh algoritma kriptografi. Aritmetika kurva ada di folder `ecc`, sementara aturan pemilihan dan audit ada di `evoting`. Pemisahan ini membuat entry point tetap ringkas: ia membaca perintah lalu memanggil fungsi demo yang sesuai.
>
> Saya akan membahas struktur dan pilihan perintah. Berikutnya Fika akan menjalankan voting dan menjelaskan proses yang terjadi setelah perintah diteruskan.

**Porsi kode:** pengantar `main.py`; tidak perlu membahas isi fungsi kriptografi.

### Pembicara 2 — Fika Arka Nuriyah (1:35–3:40)

**Tampilan dan perintah:** buka `main.py` baris 36–46 dan 69–87, lalu `demos.py` fungsi `demo_vote` dan `evoting/election.py` fungsi `Voter.cast`, `Election.submit`, serta `Election.finish`. Jalankan:

```bash
python3 main.py vote --voters 3 --no-attacks --out board-demo.json
python3 main.py audit board-demo.json --receipts board-demo.receipts.json
```

**Naskah:**

> Pada `main.py` baris 36 sampai 46, perintah `vote` mendaftarkan opsi jumlah pemilih, kandidat, trustee, dan file output. Baris 69 sampai 85 memeriksa argumen lalu meneruskannya ke `demo_vote` di `demos.py`. Sekarang saya menjalankan tiga pemilih; opsi `--no-attacks` melewati simulasi serangan agar kita fokus pada alur utama.
>
> Di `Voter.cast`, pilihan dijadikan vektor one-hot: hanya satu kandidat bernilai satu. Setiap nilai dienkripsi memakai EC-ElGamal lifted dengan kunci publik pemilihan. Secara ringkas, ciphertext-nya berbentuk `(rG, mG + rPK)`. Nilai acak `r` membuat ciphertext berbeda walaupun pilihan sama.
>
> Karena sifat homomorfik, ciphertext bisa dijumlahkan untuk mendapatkan tally tanpa membuka pilihan individu. Ballot juga menyertakan bukti zero-knowledge bahwa tiap nilai nol atau satu dan jumlahnya tepat satu. Tanda tangan ECDSA mengikat ballot ke pemilih.
>
> Kemudian `Election.submit` memverifikasi pemilih, tanda tangan, dan bukti tersebut sebelum ballot masuk papan. Di output terlihat receipt dan ciphertext, bukan pilihan asli. Pada tally, `Election.finish` menggabungkan suara terenkripsi dan memverifikasi dekripsi parsial trustee.
>
> Setelah hasil tersimpan, perintah audit menjalankan pemeriksaan publik dari `evoting/audit.py`. Pemeriksaan ini mencakup rantai hash, tanda tangan, bukti ZK, receipt, dan kecocokan tally. Hasilnya terlihat di terminal sebagai “SEMUA VALID”. Berikutnya Farhan akan menunjukkan pengalaman pengguna pada versi website.

**Porsi kode:** bagian utama pembahasan; fokus pada dispatch `vote`, `Voter.cast`, `Election.submit`, tally, dan audit.

### Pembicara 3 — S. Farhan Baig (3:40–5:00)

**Tampilan dan perintah:** server `webapp.py` sudah berjalan sebelum rekaman. Pindah ke browser di `http://127.0.0.1:8000`, masuk sebagai `pemilih-01` / `suara2026`, pilih kandidat, tekan **Enkripsi pilihan**, lalu tekan **Kirim surat suara ini**. Tunjukkan receipt pada bagian **Jejak penerimaan**. Jangan menghabiskan waktu pada pembacaan kode.

**Naskah:**

> Sekarang kita lihat sisi pengguna melalui website lokal. Saya masuk sebagai pemilih demo dan membuka halaman pemilihan. Di browser, pilihan dienkripsi dan ditandatangani sebelum dikirim; server menerima ballot terenkripsi dan mengembalikan receipt.
>
> Setelah menekan **Enkripsi pilihan**, website menampilkan sidik jari ballot. Pemilih bisa memilih **Audit** untuk membuka dan membuang ballot, atau **Kirim** untuk memasukkan suara; receipt kemudian muncul di jejak penerimaan. Implementasi kriptografi browser berada di `docs/ecc.js` dan `docs/evoting.js`, sementara `webapp.py` menyediakan server lokal. Saya tidak akan membahas detail kode karena fokus bagian ini adalah pengalaman pengguna.
>
> Website ini merupakan prototipe edukasi, bukan untuk pemilu sungguhan. Demonstrasi tadi memperlihatkan alur dari kode CLI sampai antarmuka pemilih. Terima kasih.

**Porsi kode:** singkat—cukup sebut browser melakukan enkripsi, kode antarmuka ada di `docs/`, dan server ada di `webapp.py`. Fokus utama Farhan adalah memperlihatkan halaman website dan alur pengguna.

## Panduan penjelasan baris demi baris `main.py`

Nomor berikut merujuk ke `main.py` pada versi repository saat panduan ini dibuat. Baris kosong hanya memisahkan blok agar mudah dibaca dan tidak menjalankan instruksi.

**Pembagian saat menjelaskan kode:** Kanafira membahas baris 1–57 (entry point dan pendaftaran semua perintah CLI). Fika membahas baris 57–100 dan alur fungsi voting/audit yang dipanggil. S. Farhan tidak perlu membahas tabel baris demi baris; cukup sebut hubungan singkat browser, `docs/ecc.js`, `docs/evoting.js`, dan `webapp.py` saat demo website.

| Baris | Penjelasan |
|---:|---|
| 1 | Shebang; pada sistem Unix, memberi tahu shell agar file dijalankan menggunakan Python 3. |
| 2 | Membuka docstring tingkat modul, yaitu dokumentasi yang menjelaskan file ini. |
| 3 | Menamai konteks proyek sebagai Final Project Kriptografi dan ECC. |
| 4 | Merangkum fungsi proyek dan teknologi yang dipakai. Baris ini dokumentasi, bukan implementasi algoritma. |
| 5 | Baris kosong di dalam docstring untuk keterbacaan. |
| 6 | Mencantumkan perintah untuk melihat bantuan CLI dan opsi khusus `vote`. |
| 7 | Mencantumkan urutan perintah voting, audit receipt, dan menjalankan server website untuk demo. |
| 8 | Menutup docstring tingkat modul. |
| 9 | Mengimpor `argparse` untuk membaca subperintah dan opsi CLI. |
| 10 | Mengimpor `os` untuk membentuk path secara portabel dan menemukan folder proyek. |
| 11 | Mengimpor `sys` untuk mengakses argumen, path import, output, dan kode keluar proses. |
| 12 | Mengimpor `unittest` untuk menemukan dan menjalankan tes. |
| 13 | Baris kosong pemisah bagian import dan konfigurasi. |
| 14 | Menghitung path absolut folder yang berisi `main.py`, lalu menyimpannya sebagai `ROOT`. |
| 15 | Menambahkan folder proyek ke jalur pencarian modul Python agar import lokal seperti `demos` dapat ditemukan. |
| 16 | Baris kosong pemisah konfigurasi dan pemeriksaan output terminal. |
| 17 | Memeriksa apakah objek output terminal mendukung konfigurasi ulang; ini menjaga kompatibilitas antarversi/platform. |
| 18 | Jika didukung, mengatur encoding UTF-8 dan mengganti karakter yang tidak dapat ditampilkan agar output demo tidak gagal. |
| 19 | Baris kosong pemisah konfigurasi dengan import proyek. |
| 20 | Mengimpor fungsi-fungsi demo. `noqa: E402` memberi tahu linter bahwa import sengaja berada setelah penyiapan path di atas. |
| 21 | Mengimpor konstanta ambang minimum suara untuk tally dari modul pemilihan. |
| 22–23 | Baris kosong sebagai pemisah sebelum fungsi tes. |
| 24 | Mendefinisikan `run_tests`; anotasi `-> bool` menyatakan bahwa hasil fungsi berupa nilai boolean. |
| 25 | Menemukan semua tes dalam folder `tests` dan membuat test suite dengan root proyek sebagai top-level. |
| 26 | Menjalankan suite tes dengan tingkat detail keluaran `verbosity=2`. |
| 27 | Mengembalikan apakah seluruh tes berhasil, berdasarkan hasil runner. |
| 28–29 | Baris kosong yang memisahkan fungsi tes dari entry point CLI. |
| 30 | Mendefinisikan fungsi utama; `argv=None` memungkinkan argumen CLI asli atau argumen yang diberikan pemanggil. |
| 31 | Membuat parser utama dan menetapkan deskripsi bantuan CLI. |
| 32 | Menyiapkan subparser dan menyimpan nama perintah yang dipilih ke `args.cmd`. |
| 33 | Mendaftarkan subperintah `toy` untuk demo ECC pada kurva kecil dan contoh terkait. |
| 34 | Mendaftarkan subperintah `ecdh` untuk demo pertukaran kunci dan kanal pesan. |
| 35 | Mendaftarkan subperintah `sign` untuk demo tanda tangan digital dan login. |
| 36 | Mendaftarkan subperintah `vote` dan menyimpan objek parser-nya ke `v` agar opsi voting dapat ditambahkan. |
| 37 | Menambahkan opsi jumlah pemilih bertipe integer dengan nilai bawaan enam. |
| 38 | Menambahkan daftar kandidat sebagai teks dipisahkan koma dengan tiga kandidat bawaan. |
| 39 | Menambahkan jumlah trustee bertipe integer dengan nilai bawaan tiga. |
| 40–41 | Menambahkan opsi satu atau lebih file kunci publik trustee eksternal; ini mendukung alur pemisahan trustee melalui `trustee.py`. |
| 42–43 | Menambahkan opsi ambang minimum ballot. Jika tidak diberikan, nilai bawaan berasal dari `MIN_BALLOTS_FOR_TALLY`. |
| 44 | Menambahkan mode interaktif agar pilihan pemilih dimasukkan melalui keyboard. |
| 45 | Menambahkan flag untuk melewati simulasi uji kecurangan. |
| 46 | Menambahkan path output papan pengumuman, dengan `board.json` sebagai nilai bawaan. |
| 47 | Mendaftarkan subperintah `audit` dan menyimpan parser-nya ke `a`. |
| 48 | Menambahkan argumen file audit opsional; jika kosong, program memakai `board.json`. |
| 49 | Menambahkan opsi file receipt untuk memeriksa apakah receipt pemilih tercatat di papan. |
| 50 | Mendaftarkan subperintah `benaloh` untuk memeriksa pembukaan ballot dari Benaloh challenge. |
| 51 | Meminta path file pembukaan sebagai argumen wajib perintah `benaloh`. |
| 52 | Menambahkan sumber kunci publik resmi opsional untuk memverifikasi pembukaan. |
| 53 | Mendaftarkan subperintah `attack` untuk demo serangan ECDLP dan penggunaan ulang nonce ECDSA. |
| 54 | Menambahkan batas ukuran kunci lemah untuk simulasi serangan, dengan nilai bawaan 28 bit. |
| 55 | Mendaftarkan subperintah `all` untuk menjalankan semua demo berurutan. |
| 56 | Mendaftarkan subperintah `test` untuk menjalankan unit test. |
| 57 | Membaca argumen CLI dan memvalidasi format/opsi yang terdaftar. |
| 58 | Baris kosong pemisah definisi perintah dan logika dispatch. |
| 59 | Memeriksa apakah pengguna tidak memilih subperintah. |
| 60 | Jika tidak ada subperintah, mencetak bantuan yang dibuat oleh `argparse`. |
| 61 | Menampilkan saran perintah cepat untuk menjalankan semua demo. |
| 62 | Mengakhiri cabang bantuan dengan kode keluar sukses `0`. |
| 63 | Memulai cabang dispatch untuk perintah `toy`. |
| 64 | Menjalankan demo kurva mainan dari `demos.py`. |
| 65 | Jika bukan `toy`, memeriksa apakah perintah yang dipilih adalah `ecdh`. |
| 66 | Menjalankan demo ECDH. |
| 67 | Jika bukan `ecdh`, memeriksa apakah perintah yang dipilih adalah `sign`. |
| 68 | Menjalankan demo ECDSA. |
| 69 | Jika bukan `sign`, memeriksa apakah perintah yang dipilih adalah `vote`. |
| 70 | Memecah teks kandidat berdasarkan koma, menghapus spasi di tepi, dan membuang nama kosong. |
| 71 | Memilih ambang suara bawaan jika opsi tidak diberikan; selain itu menggunakan nilai dari CLI. |
| 72 | Memeriksa batas minimum: sedikitnya dua kandidat, satu pemilih, satu trustee, dan ambang tidak negatif. |
| 73 | Jika konfigurasi pada baris sebelumnya tidak valid, `argparse` menampilkan error beserta pesan bantuan. |
| 74 | Memastikan jumlah pemilih setidaknya sebesar ambang tally yang diminta. |
| 75–76 | Jika suara terlalu sedikit, menghentikan proses dengan pesan yang menyebut nilai aktual dan cara memperbaikinya. |
| 77 | Menyiapkan variabel kunci publik trustee eksternal; `None` berarti demo membuat trustee lokal sendiri. |
| 78 | Memeriksa apakah pengguna memberikan opsi `--trustee-pub`. |
| 79 | Mengimpor `json` hanya saat file kunci eksternal dibutuhkan. |
| 80 | Membuat list kosong untuk menampung isi file publik trustee. |
| 81 | Mengulang setiap path file yang diberikan pada CLI. |
| 82 | Membuka file JSON untuk dibaca dengan encoding UTF-8. |
| 83 | Membaca JSON lalu menambahkan objek kunci trustee ke list. |
| 84–85 | Memanggil demo voting dengan semua opsi. Flag `attacks` menjadi kebalikan dari `--no-attacks`; nilai `min_ballots` dan kunci eksternal diberikan sebagai argumen bernama. |
| 86 | Jika bukan `vote`, memeriksa apakah perintahnya `audit`. |
| 87 | Menjalankan demo audit dan mengubah hasil boolean menjadi kode proses: `0` jika valid, `1` jika gagal. |
| 88 | Jika bukan `audit`, memeriksa apakah perintahnya `benaloh`. |
| 89 | Menjalankan pemeriksa Benaloh dan mengembalikan kode sukses/gagal yang sama seperti audit. |
| 90 | Jika bukan `benaloh`, memeriksa apakah perintahnya `attack`. |
| 91 | Menjalankan simulasi serangan dengan batas ukuran kunci dari argumen CLI. |
| 92 | Jika bukan perintah sebelumnya, memeriksa apakah pengguna memilih `all`. |
| 93 | Menjalankan demo kurva mainan. |
| 94 | Menjalankan demo ECDH. |
| 95 | Menjalankan demo ECDSA. |
| 96 | Menjalankan demo voting dengan konfigurasi demo tetap, menyimpan path papan yang dihasilkan ke `out`. |
| 97 | Langsung mengaudit papan dan receipt yang baru dibuat. |
| 98 | Menjalankan simulasi serangan dengan ukuran maksimum 24 bit. |
| 99 | Jika bukan `all`, memeriksa apakah perintahnya `test`. |
| 100 | Menjalankan tes dan mengembalikan kode keluar `0` bila lolos, `1` bila ada tes gagal. |
| 101 | Mengembalikan kode sukses `0` untuk perintah demo yang selesai normal. |
| 102–103 | Baris kosong pemisah fungsi `main` dan blok eksekusi program. |
| 104 | Memastikan blok berikut hanya dijalankan saat file ini dieksekusi langsung, bukan saat diimpor sebagai modul. |
| 105 | Menjalankan `main()` dan meneruskan kode hasilnya ke sistem operasi sebagai exit code proses. |

### Kode yang dipanggil saat demo voting

`main.py` tidak mengimplementasikan operasi kriptografi baris demi baris; ia mendaftarkan opsi CLI dan meneruskan pekerjaan ke modul lain. Saat menjelaskan detail algoritma, ikuti panggilan ini di editor:

1. `demos.py`, fungsi `demo_vote`: membuat trustee dan pemilih, menjalankan simulasi, menampilkan hasil, lalu menyimpan papan dan receipt.
2. `evoting/election.py`, `Voter.cast`: membentuk ballot one-hot yang dienkripsi, disertai bukti dan tanda tangan.
3. `evoting/election.py`, `Election.submit`: memvalidasi pemilih, ballot, lalu menambahkan ballot yang lolos ke papan.
4. `evoting/election.py`, `Election.finish` dan `aggregate`: menjumlahkan ciphertext dan menyelesaikan tally dengan kontribusi trustee.
5. `evoting/audit.py`, `audit`: memeriksa integritas papan dan hasil yang diumumkan tanpa meminta kunci privat pemilih.

Untuk konteks matematis dan batasan keamanan proyek, lihat [PENJELASAN.md](PENJELASAN.md) dan bagian batasan pada [README.md](README.md).
