/*
 * docs/simulation.js -- Simulasi penuh untuk GitHub Pages (F7).
 *
 * GitHub Pages hanya menyajikan file statis, jadi webapp.py tidak berjalan di sana.
 * LocalServer adalah padanan webapp.py di browser: API dan pesan kesalahannya sama, dan di
 * dalamnya berjalan EVoting.Election, tiga EVoting.Trustee, papan berantai hash dengan kepala
 * bertanda tangan, tally homomorfik + BSGS, dan audit penuh. Kriptografinya sungguhan (P-256,
 * sama dengan Python); papan yang diunduh lolos `python3 main.py audit`.
 *
 * Bedanya dengan demo lokal: semua peran (pemilih, server, trustee) ada di SATU browser, termasuk
 * kunci privat trustee dan kunci tanda tangan server di localStorage. Simulasi ini menunjukkan
 * protokolnya, bukan pemisahan kepercayaan antarpihak.
 */
(function (root) {
  "use strict";

  const ECC = root.ECC;
  const EV = root.EVoting;
  const CURVE = ECC.P256;
  const STORAGE_KEY = "ecc-evoting-pages-v2";
  const LEGACY_KEYS = ["ecc-evoting-pages-v1"];
  const SESSION_KEY = "ecc-evoting-pages-user";
  const HASH_ROUNDS = 120_000;
  const CANDIDATES = ["Andi", "Budi", "Citra"];
  const VOTER_COUNT = 8;
  const TRUSTEE_COUNT = 3;
  const DEMO_VOTER_PASSWORD = "suara2026";
  const DEMO_ADMIN = ["panitia", "panitia2026"];

  async function passwordDigest(password, saltHex) {
    const subtle = root.crypto.subtle;
    const key = await subtle.importKey("raw", ECC.utf8(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await subtle.deriveBits(
      { name: "PBKDF2", salt: ECC.hexToBytes(saltHex), iterations: HASH_ROUNDS, hash: "SHA-256" },
      key,
      256,
    );
    return ECC.bytesToHex(new Uint8Array(bits));
  }

  function parsePublicKey(publicKey) {
    let point = null;
    try {
      point = EV.ptFromHex(CURVE, publicKey);
    } catch (error) {
      point = null;
    }
    if (!CURVE.isValidPublic(point)) throw new Error("Kunci publik pemilih tidak valid.");
    return point;
  }

  class LocalServer {
    /** Muat simulasi dari localStorage, atau buat yang baru (trustee, kunci server, akun demo). */
    static async open() {
      LEGACY_KEYS.forEach((k) => localStorage.removeItem(k));
      const server = new LocalServer();
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored) {
        try {
          server.data = JSON.parse(stored);
          if (server.data.version !== 2) throw new Error("versi lama");
          await server.restore();
          return server;
        } catch (error) {
          localStorage.removeItem(STORAGE_KEY);
        }
      }
      await server.create();
      return server;
    }

    async create() {
      const electionId = `PAGES-DEMO-${ECC.bytesToHex(ECC.randomBytes(3)).toUpperCase()}`;
      const trustees = [];
      for (let i = 0; i < TRUSTEE_COUNT; i += 1) {
        trustees.push(await EV.Trustee.create(CURVE, electionId, `trustee-${i + 1}`));
      }
      const serverD = CURVE.randomScalar();
      const election = await EV.Election.create(CURVE, electionId, CANDIDATES, trustees.map((t) => t.public()), {},
        { serverD });
      this.data = {
        version: 2,
        trustee_secrets: trustees.map((t) => t.secret()),
        server_d: EV.scHex(CURVE, serverD),
        min_ballots: election.minBallots,
        accounts: {},
        election: election.export(),
        audit_ok: null,
      };
      this.trustees = trustees;
      this.election = election;
      for (let i = 1; i <= VOTER_COUNT; i += 1) {
        await this.addAccount(`pemilih-${String(i).padStart(2, "0")}`, DEMO_VOTER_PASSWORD, "voter");
      }
      await this.addAccount(DEMO_ADMIN[0], DEMO_ADMIN[1], "admin");
      this.save();
    }

    async restore() {
      const d = this.data;
      this.trustees = d.trustee_secrets.map((t) => EV.Trustee.fromSecret(CURVE, t));
      this.election = await EV.Election.restore(CURVE, d.election, EV.scFromHex(CURVE, d.server_d), d.min_ballots);
    }

    save() {
      this.data.election = this.election.export();
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.data));
    }

    /** Hapus seluruh simulasi, termasuk kunci pemilih dan receipt milik pemilihan ini. */
    reset() {
      const prefix = `:${this.election.electionId}:`;
      Object.keys(localStorage)
        .filter((k) => k.startsWith("ecc-evoting:") && k.includes(prefix))
        .forEach((k) => localStorage.removeItem(k));
      localStorage.removeItem(STORAGE_KEY);
      sessionStorage.removeItem(SESSION_KEY);
    }

    async addAccount(username, password, role) {
      const salt = ECC.bytesToHex(ECC.randomBytes(16));
      this.data.accounts[username] = { salt, digest: await passwordDigest(password, salt), role };
    }

    currentUser() {
      const username = sessionStorage.getItem(SESSION_KEY);
      const account = username ? this.data.accounts[username] : null;
      return account ? { id: username, role: account.role } : null;
    }

    requireRole(role) {
      const user = this.currentUser();
      if (!user) throw new Error("Silakan masuk terlebih dahulu.");
      if (user.role !== role) throw new Error("Akun tidak memiliki izin untuk tindakan ini.");
      return user.id;
    }

    state() {
      const el = this.election;
      const user = this.currentUser();
      const voterKey = user && user.role === "voter" ? el.registry.get(user.id) : undefined;
      return {
        election_id: el.electionId,
        candidates: el.candidates,
        ballots_cast: el.board.length,
        min_ballots: el.minBallots,
        eligible_voters: Object.values(this.data.accounts).filter((a) => a.role === "voter").length,
        registered_keys: el.registry.size,
        registration_open: el.result === null && el.board.length === 0,
        status: el.result !== null ? "closed" : "open",
        current_user: user,
        has_voted: Boolean(user && user.role === "voter" && el.voted.has(user.id)),
        has_key: voterKey !== undefined,
        public_key: voterKey !== undefined ? EV.ptHex(CURVE, voterKey) : null,
        receipts: el.board.map((e) => e.hash),
        results: el.result !== null
          ? el.candidates.map((candidate, i) => ({ candidate, votes: el.result.counts[i] }))
          : null,
        audit_ok: el.result !== null ? this.data.audit_ok : null,
        static_mode: true,
      };
    }

    params() {
      const el = this.election;
      const hex = (x) => x.toString(16).padStart(64, "0");
      return {
        election_id: el.electionId,
        candidates: el.candidates,
        curve: { name: "P-256", p: hex(CURVE.p), a: hex(CURVE.a), b: hex(CURVE.b), g: EV.ptHex(CURVE, CURVE.G), n: hex(CURVE.n) },
        pk: EV.ptHex(CURVE, el.PK),
        trustees: el.trusteePublics,
        server_pub: EV.ptHex(CURVE, el.serverPub),
        genesis: el.genesis,
        min_ballots: el.minBallots,
      };
    }

    /** Padanan rute webapp.py. Kesalahan dilempar sebagai Error dengan pesan yang sama. */
    async handle(route, body) {
      const el = this.election;
      switch (route) {
        case "api/state":
          return this.state();
        case "api/params":
          return this.params();
        case "api/login": {
          const username = String(body.username || "").toLowerCase();
          const account = this.data.accounts[username];
          if (!account || (await passwordDigest(String(body.password || ""), account.salt)) !== account.digest) {
            throw new Error("Nama akun atau kata sandi salah.");
          }
          sessionStorage.setItem(SESSION_KEY, username);
          return { state: this.state() };
        }
        case "api/register": {
          const username = String(body.username || "").toLowerCase();
          const password = String(body.password || "");
          if (!/^[a-z0-9._-]{3,24}$/.test(username)) {
            throw new Error("Nama akun harus 3–24 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.");
          }
          if (password.length < 8 || password.length > 128) throw new Error("Kata sandi harus terdiri dari 8–128 karakter.");
          if (password !== body.confirmation) throw new Error("Konfirmasi kata sandi tidak cocok.");
          const point = parsePublicKey(body.public_key);
          if (!this.state().registration_open) throw new Error("Pendaftaran ditutup setelah suara pertama masuk.");
          if (this.data.accounts[username]) throw new Error("Nama akun sudah digunakan.");
          await this.addAccount(username, password, "voter");
          el.registry.set(username, point);
          this.save();
          sessionStorage.setItem(SESSION_KEY, username);
          return { state: this.state() };
        }
        case "api/logout":
          sessionStorage.removeItem(SESSION_KEY);
          return this.state();
        case "api/voter-key": {
          const point = parsePublicKey(body.public_key);
          const voterId = this.requireRole("voter");
          if (el.result !== null) throw new Error("Pemilihan sudah ditutup.");
          if (el.registry.has(voterId)) {
            throw new Error("Akun ini sudah memiliki kunci publik terdaftar; kunci tidak bisa diganti.");
          }
          el.registry.set(voterId, point);
          this.save();
          return this.state();
        }
        case "api/vote": {
          if ("choice" in body || !body.ballot || typeof body.ballot !== "object") {
            throw new Error("Kirim surat suara terenkripsi (ballot) yang dibuat browser, bukan pilihan polos.");
          }
          const voterId = this.requireRole("voter");
          if (el.result !== null) throw new Error("Pemilihan sudah ditutup.");
          if (body.ballot.voter_id !== voterId) throw new Error("Surat suara harus atas nama akun yang sedang masuk.");
          if (!el.registry.has(voterId)) throw new Error("Kunci publik akun ini belum terdaftar.");
          if (el.voted.has(voterId)) throw new Error("Akun ini sudah memberikan suara.");
          let receipt;
          try {
            receipt = await el.submit(body.ballot);
          } catch (error) {
            if (error instanceof EV.BallotRejected) throw new Error(`Surat suara ditolak: ${error.message}.`);
            throw error;
          }
          this.save();
          return { receipt, state: this.state() };
        }
        case "api/close": {
          this.requireRole("admin");
          if (el.result === null) {
            try {
              await el.finish(this.trustees);
            } catch (error) {
              if (error instanceof EV.TallyRefused) {
                throw new Error(`Tally belum bisa dijalankan: baru ${el.board.length} suara, `
                  + `minimal ${el.minBallots} suara agar pilihan individu tidak terbuka.`);
              }
              throw error;
            }
            this.data.audit_ok = (await EV.audit(el.export())).ok;
            this.save();
          }
          return this.state();
        }
        case "api/board":
          if (el.result === null) throw new Error("Papan audit tersedia setelah pemilihan ditutup.");
          return el.export();
        default:
          throw new Error("Fitur tidak tersedia dalam simulasi GitHub Pages.");
      }
    }
  }

  root.PagesSimulation = { LocalServer };
})(globalThis);
