/*
 * docs/evoting.js -- Port JavaScript dari evoting/election.py dan evoting/audit.py.
 *
 * Browser pemilih memakai bagian "pemilih": encryptBallot (EC-ElGamal lifted + bukti ZK),
 * signBallot (ECDSA), dan openBallot/verifyOpening untuk Benaloh challenge (F8).
 * Bagian "server/trustee/audit" dipakai simulasi penuh di GitHub Pages dan untuk
 * memeriksa receipt serta papan yang diunduh dari server.
 *
 * Format data (JSON kanonik, hex skalar 64 karakter, hex titik 130 karakter) sama persis
 * dengan Python sehingga ballot buatan browser lolos `python main.py audit`.
 */
(function (root, factory) {
  const lib = factory(typeof module === "object" && module.exports ? require("./ecc.js") : root.ECC);
  if (typeof module === "object" && module.exports) module.exports = lib;
  else root.EVoting = lib;
})(typeof globalThis !== "undefined" ? globalThis : this, function (ECC) {
  "use strict";

  const { ecdsa, zkp, concat, utf8, bytesToHex, hexToBytes, sha256 } = ECC;

  const MSG_PREFIX = "EVOTE-BALLOT-V1|";
  const GENESIS_PREFIX = "EVOTE-GENESIS-V1|";
  const HEAD_PREFIX = "EVOTE-HEAD-V1|";
  const MIN_BALLOTS_FOR_TALLY = 3;

  class BallotRejected extends Error {}
  class TallyRefused extends Error {}

  // ------------------------------------------------------------------ helper
  /**
   * JSON kanonik, identik dengan json.dumps(obj, sort_keys=True, separators=(",", ":"))
   * di Python (ensure_ascii=True: karakter non-ASCII di-escape sebagai \uXXXX).
   */
  function canon(obj) {
    if (obj === null) return "null";
    if (typeof obj === "string") {
      // Python meng-escape semua karakter di luar spasi..tilde ([^\ -~]) sebagai \uXXXX huruf kecil.
      return JSON.stringify(obj).replace(/[\u007f-\uffff]/g,
        (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
    }
    if (typeof obj === "number") {
      if (!Number.isInteger(obj)) throw new TypeError("hanya integer yang didukung di JSON kanonik");
      return String(obj);
    }
    if (typeof obj === "boolean") return obj ? "true" : "false";
    if (Array.isArray(obj)) return "[" + obj.map(canon).join(",") + "]";
    if (typeof obj === "object") {
      const keys = Object.keys(obj).sort();
      return "{" + keys.map((k) => canon(k) + ":" + canon(obj[k])).join(",") + "}";
    }
    throw new TypeError(`tipe tidak didukung: ${typeof obj}`);
  }

  function canonBytes(obj) {
    return utf8(canon(obj));
  }

  function ptHex(curve, P) {
    return bytesToHex(curve.encodePoint(P));
  }

  function ptFromHex(curve, h) {
    if (typeof h !== "string" || !/^(00|04[0-9a-f]+)$/.test(h)) throw new Error("titik harus berupa hex huruf kecil");
    return curve.decodePoint(hexToBytes(h));
  }

  function ptNonzero(curve, h) {
    const P = ptFromHex(curve, h);
    if (P === null) throw new Error("titik infinity tidak diizinkan");
    return P;
  }

  function scHex(curve, x) {
    return ECC.hx(x, curve.nbytes);
  }

  function scFromHex(curve, h) {
    return ECC.unhx(h, curve.n, curve.nbytes);
  }

  function sum(curve, pts) {
    return pts.reduce((acc, P) => curve.add(acc, P), null);
  }

  /** Beri kesempatan browser menggambar ulang di sela komputasi panjang. */
  function yieldToUI() {
    return new Promise((resolve) => setTimeout(resolve, 0));
  }

  const ballotCtx = (electionId, voterId) => [electionId, voterId];
  const trusteeCtx = (electionId, tid) => [electionId, tid];
  const partialCtx = (electionId, tid, j) => [electionId, tid, j];

  function hasExactKeys(obj, keys) {
    if (obj === null || typeof obj !== "object" || Array.isArray(obj)) return false;
    const got = Object.keys(obj).sort();
    const want = [...keys].sort();
    return got.length === want.length && got.every((k, i) => k === want[i]);
  }

  // ------------------------------------------------------------------ kunci pemilih
  function generateKeypair(curve) {
    const d = curve.randomScalar();
    return { d, pub: curve.mul(d, curve.G) };
  }

  // ------------------------------------------------------------------ pemilih
  /**
   * Enkripsi vektor one-hot + bukti ZK, BELUM ditandatangani (sama dengan encrypt_ballot di Python).
   * Kembalikan { body, secret }. secret = { votes, rs } hanya untuk Benaloh challenge.
   */
  async function encryptBallot(curve, voterId, electionId, PK, nCand, choice, votes = null) {
    if (votes === null) {
      if (!Number.isInteger(choice) || choice < 0 || choice >= nCand) throw new Error("pilihan kandidat tidak valid");
      votes = Array.from({ length: nCand }, (_, i) => (i === choice ? 1 : 0));
    }
    const ctx = ballotCtx(electionId, voterId);
    const cts = [];
    const rs = [];
    const bitProofs = [];
    for (const m of votes) {
      const r = curve.randomScalar();
      const ct = [curve.mul(r, curve.G), curve.add(curve.mul(ECC.mod(BigInt(m), curve.n), curve.G), curve.mul(r, PK))];
      const [c0, c1, z0, z1] = await zkp.bitProve(curve, PK, ct, m ? 1 : 0, r, ctx);
      cts.push(ct);
      rs.push(r);
      bitProofs.push({ c0: scHex(curve, c0), c1: scHex(curve, c1), z0: scHex(curve, z0), z1: scHex(curve, z1) });
      await yieldToUI();
    }
    const S1 = sum(curve, cts.map((ct) => ct[0]));
    const S2 = sum(curve, cts.map((ct) => ct[1]));
    const R = ECC.mod(rs.reduce((a, b) => a + b, 0n), curve.n);
    const [sc, sz] = await zkp.cpProve(curve, curve.G, S1, PK, curve.sub(S2, curve.G), R, "sum", ctx);
    const body = {
      election_id: electionId,
      voter_id: voterId,
      cts: cts.map(([a, b]) => ({ c1: ptHex(curve, a), c2: ptHex(curve, b) })),
      bit_proofs: bitProofs,
      sum_proof: { c: scHex(curve, sc), z: scHex(curve, sz) },
    };
    return { body, secret: { votes: votes.slice(), rs } };
  }

  async function signBallot(curve, voterD, body) {
    const out = {};
    for (const [k, v] of Object.entries(body)) if (k !== "sig") out[k] = v;
    const [r, s] = await ecdsa.sign(curve, voterD, concat(utf8(MSG_PREFIX), canonBytes(out)));
    out.sig = { r: scHex(curve, r), s: scHex(curve, s) };
    return out;
  }

  /** Sidik jari ballot yang ditampilkan ke pemilih sebelum memilih Kirim/Audit (F8). */
  async function ballotFingerprint(body) {
    return bytesToHex(await sha256(canonBytes({ cts: body.cts, bit_proofs: body.bit_proofs, sum_proof: body.sum_proof })));
  }

  /**
   * Benaloh challenge (F8): buka keacakan r dan pilihan dari ballot yang BELUM dikirim.
   * Siapa pun dapat menghitung ulang (rG, mG + r·PK) dan mencocokkannya dengan ciphertext
   * (verifyOpening di sini, atau `python3 main.py benaloh` sebagai pemeriksa independen).
   * Ballot yang sudah dibuka tidak boleh dikirim: keacakannya sudah publik.
   */
  function openBallot(curve, PK, body, secret) {
    return {
      election_id: body.election_id,
      voter_id: body.voter_id,
      pk: ptHex(curve, PK),
      ballot: { cts: body.cts, bit_proofs: body.bit_proofs, sum_proof: body.sum_proof },
      votes: secret.votes.slice(),
      rs: secret.rs.map((r) => scHex(curve, r)),
    };
  }

  /** Verifikasi pembukaan Benaloh. Kembalikan { ok, choice, fingerprint, reason }. */
  async function verifyOpening(curve, PK, opening) {
    const fail = (reason) => ({ ok: false, choice: null, fingerprint: null, reason });
    try {
      if (opening.pk !== ptHex(curve, PK)) return fail("PK di data pembukaan berbeda dari kunci pemilihan resmi");
      const { votes, rs } = opening;
      const { cts } = opening.ballot;
      if (!Array.isArray(cts) || !Array.isArray(votes) || !Array.isArray(rs)
        || cts.length !== votes.length || votes.length !== rs.length) {
        return fail("panjang data pembukaan tidak cocok");
      }
      for (let j = 0; j < cts.length; j += 1) {
        const r = scFromHex(curve, rs[j]);
        const m = votes[j];
        if (m !== 0 && m !== 1) return fail(`nilai suara #${j + 1} bukan 0/1`);
        const C1 = curve.mul(r, curve.G);
        const C2 = curve.add(curve.mul(BigInt(m), curve.G), curve.mul(r, PK));
        if (ptHex(curve, C1) !== cts[j].c1 || ptHex(curve, C2) !== cts[j].c2) {
          return fail(`ciphertext kandidat #${j + 1} tidak cocok dengan (rG, mG + r·PK)`);
        }
      }
      if (votes.reduce((a, b) => a + b, 0) !== 1) return fail("jumlah suara bukan 1");
      return {
        ok: true,
        choice: votes.indexOf(1),
        fingerprint: await ballotFingerprint(opening.ballot),
        reason: "semua ciphertext cocok dengan pilihan yang dibuka",
      };
    } catch (error) {
      return fail(`data pembukaan rusak (${error.message})`);
    }
  }

  const BALLOT_KEYS = ["election_id", "voter_id", "cts", "bit_proofs", "sum_proof", "sig"];

  /** Verifikasi publik sebuah surat suara (verify_ballot di Python). Throw BallotRejected bila cacat. */
  async function verifyBallot(curve, PK, electionId, nCand, voterPub, ballot) {
    try {
      if (!hasExactKeys(ballot, BALLOT_KEYS)) throw new BallotRejected("struktur surat suara tidak sesuai");
      if (ballot.election_id !== electionId) throw new BallotRejected("id pemilihan tidak cocok");
      const body = {};
      for (const [k, v] of Object.entries(ballot)) if (k !== "sig") body[k] = v;
      if (!hasExactKeys(ballot.sig, ["r", "s"])) throw new BallotRejected("struktur tanda tangan tidak sesuai");
      const sig = [scFromHex(curve, ballot.sig.r), scFromHex(curve, ballot.sig.s)];
      if (!(await ecdsa.verify(curve, voterPub, concat(utf8(MSG_PREFIX), canonBytes(body)), sig))) {
        throw new BallotRejected("tanda tangan ECDSA tidak valid");
      }
      if (!Array.isArray(ballot.cts) || !Array.isArray(ballot.bit_proofs)) {
        throw new BallotRejected("struktur surat suara tidak sesuai");
      }
      const cts = ballot.cts.map((x) => {
        if (!hasExactKeys(x, ["c1", "c2"])) throw new Error("struktur ciphertext tidak sesuai");
        return [ptNonzero(curve, x.c1), ptNonzero(curve, x.c2)];
      });
      if (cts.length !== nCand || ballot.bit_proofs.length !== nCand) {
        throw new BallotRejected("jumlah ciphertext tidak sesuai jumlah kandidat");
      }
      const ctx = ballotCtx(electionId, ballot.voter_id);
      for (let j = 0; j < nCand; j += 1) {
        const bp = ballot.bit_proofs[j];
        if (!hasExactKeys(bp, ["c0", "c1", "z0", "z1"])) throw new Error("struktur bukti tidak sesuai");
        const proof = ["c0", "c1", "z0", "z1"].map((k) => scFromHex(curve, bp[k]));
        if (!(await zkp.bitVerify(curve, PK, cts[j], proof, ctx))) {
          throw new BallotRejected(`bukti zero-knowledge 0/1 untuk kandidat #${j + 1} tidak valid`);
        }
      }
      const S1 = sum(curve, cts.map((ct) => ct[0]));
      const S2 = sum(curve, cts.map((ct) => ct[1]));
      if (!hasExactKeys(ballot.sum_proof, ["c", "z"])) throw new Error("struktur bukti jumlah tidak sesuai");
      const sp = [scFromHex(curve, ballot.sum_proof.c), scFromHex(curve, ballot.sum_proof.z)];
      if (!(await zkp.cpVerify(curve, curve.G, S1, PK, curve.sub(S2, curve.G), sp, "sum", ctx))) {
        throw new BallotRejected("bukti 'tepat satu suara' tidak valid");
      }
      return cts;
    } catch (error) {
      if (error instanceof BallotRejected) throw error;
      throw new BallotRejected(`format surat suara rusak (${error.message})`);
    }
  }

  function duplicateC1(ballot, seen) {
    const c1s = ballot.cts.map((x) => x.c1);
    return new Set(c1s).size !== c1s.length || c1s.some((c) => seen.has(c));
  }

  // ------------------------------------------------------------------ trustee
  class Trustee {
    static async create(curve, electionId, tid) {
      const t = new Trustee();
      t.curve = curve;
      t.electionId = electionId;
      t.id = tid;
      t.d = curve.randomScalar();
      t.pk = curve.mul(t.d, curve.G);
      t.pok = await zkp.schnorrProve(curve, t.d, t.pk, trusteeCtx(electionId, tid));
      return t;
    }

    /** Muat dari isi berkas kunci (format sama dengan Trustee.secret() di Python). */
    static fromSecret(curve, data) {
      const t = new Trustee();
      t.curve = curve;
      t.electionId = data.election_id;
      t.id = data.id;
      t.d = scFromHex(curve, data.d);
      t.pk = curve.mul(t.d, curve.G);
      t.pok = [scFromHex(curve, data.pok.c), scFromHex(curve, data.pok.z)];
      return t;
    }

    secret() {
      const c = this.curve;
      return {
        election_id: this.electionId,
        id: this.id,
        d: scHex(c, this.d),
        pok: { c: scHex(c, this.pok[0]), z: scHex(c, this.pok[1]) },
      };
    }

    public() {
      const c = this.curve;
      return { id: this.id, pk: ptHex(c, this.pk), pok: { c: scHex(c, this.pok[0]), z: scHex(c, this.pok[1]) } };
    }

    async partialDecrypt(T) {
      const c = this.curve;
      const items = [];
      for (let j = 0; j < T.length; j += 1) {
        const D = c.mul(this.d, T[j][0]);
        const [pc, pz] = await zkp.cpProve(c, c.G, this.pk, T[j][0], D, this.d, "pdec",
          partialCtx(this.electionId, this.id, j));
        items.push({ D: ptHex(c, D), proof: { c: scHex(c, pc), z: scHex(c, pz) } });
        await yieldToUI();
      }
      return items;
    }
  }

  async function verifyTrustees(curve, electionId, publics) {
    const pks = new Map();
    let total = null;
    for (const t of publics) {
      const pk = ptNonzero(curve, t.pk);
      const proof = [scFromHex(curve, t.pok.c), scFromHex(curve, t.pok.z)];
      if (!(await zkp.schnorrVerify(curve, pk, proof, trusteeCtx(electionId, t.id)))) {
        throw new Error(`bukti kepemilikan kunci ${t.id} tidak valid`);
      }
      if (pks.has(t.id)) throw new Error("id trustee ganda");
      pks.set(t.id, pk);
      total = curve.add(total, pk);
    }
    return { pks, PK: total };
  }

  // ------------------------------------------------------------------ tally
  function aggregate(curve, ctLists, nCand) {
    const T = [];
    for (let j = 0; j < nCand; j += 1) {
      T.push([sum(curve, ctLists.map((cts) => cts[j][0])), sum(curve, ctLists.map((cts) => cts[j][1]))]);
    }
    return T;
  }

  /** Baby-step giant-step: cari k di [0, bound] dengan kG == Q (dlog.bsgs). */
  function bsgs(curve, Q, bound) {
    let m = 1;
    while (m * m <= bound) m += 1;
    const key = (P) => (P === null ? "O" : P[0].toString(16) + ":" + P[1].toString(16));
    const table = new Map([["O", 0]]);
    let P = null;
    for (let j = 1; j < m; j += 1) {
      P = curve.add(P, curve.G);
      if (!table.has(key(P))) table.set(key(P), j);
    }
    const step = curve.neg(curve.mul(m, curve.G));
    let gamma = Q;
    for (let i = 0; i <= m; i += 1) {
      const j = table.get(key(gamma));
      if (j !== undefined) return i * m + j;
      gamma = curve.add(gamma, step);
    }
    return null;
  }

  async function combineTally(curve, T, trusteePks, partials, electionId, bound) {
    const ids = new Set(partials.map((p) => p.trustee));
    if (partials.length !== trusteePks.size || ids.size !== trusteePks.size || [...ids].some((id) => !trusteePks.has(id))) {
      throw new Error("tidak semua trustee berpartisipasi dalam dekripsi");
    }
    const counts = [];
    for (let j = 0; j < T.length; j += 1) {
      const [T1, T2] = T[j];
      let acc = null;
      for (const p of partials) {
        const item = p.items[j];
        const D = ptFromHex(curve, item.D);
        const proof = [scFromHex(curve, item.proof.c), scFromHex(curve, item.proof.z)];
        if (!(await zkp.cpVerify(curve, curve.G, trusteePks.get(p.trustee), T1, D, proof, "pdec",
          partialCtx(electionId, p.trustee, j)))) {
          throw new Error(`bukti dekripsi parsial ${p.trustee} (kandidat #${j + 1}) tidak valid`);
        }
        acc = curve.add(acc, D);
      }
      const m = bsgs(curve, curve.sub(T2, acc), bound);
      if (m === null) throw new Error("hasil tally di luar rentang yang mungkin");
      counts.push(m);
      await yieldToUI();
    }
    return counts;
  }

  // ------------------------------------------------------------------ papan (F5)
  async function genesisHash(curve, electionId, PK, candidates, serverPub) {
    return bytesToHex(await sha256(concat(utf8(GENESIS_PREFIX), canonBytes({
      election_id: electionId,
      pk: ptHex(curve, PK),
      candidates: candidates.slice(),
      server_pub: ptHex(curve, serverPub),
    }))));
  }

  async function entryHash(prev, ballot) {
    return bytesToHex(await sha256(concat(hexToBytes(prev), canonBytes(ballot))));
  }

  function headMessage(electionId, size, head) {
    return concat(utf8(HEAD_PREFIX), canonBytes({ election_id: electionId, size, head }));
  }

  async function signHead(curve, serverD, electionId, size, head) {
    const [r, s] = await ecdsa.sign(curve, serverD, headMessage(electionId, size, head));
    return { election_id: electionId, size, hash: head, sig: { r: scHex(curve, r), s: scHex(curve, s) } };
  }

  async function verifyHead(curve, serverPub, electionId, signed) {
    try {
      if (!signed || signed.election_id !== electionId) return false;
      if (!Number.isInteger(signed.size) || signed.size < 0) return false;
      const sig = [scFromHex(curve, signed.sig.r), scFromHex(curve, signed.sig.s)];
      return await ecdsa.verify(curve, serverPub, headMessage(electionId, signed.size, signed.hash), sig);
    } catch (error) {
      return false;
    }
  }

  /** Apakah receipt bertanda tangan server dan entrinya masih ada di papan? */
  async function checkReceipt(curve, serverPub, electionId, board, receipt) {
    if (!(await verifyHead(curve, serverPub, electionId, receipt))) {
      return { ok: false, reason: "tanda tangan server pada receipt tidak sah" };
    }
    const size = receipt.size;
    if (size < 1 || size > board.length || board[size - 1].hash !== receipt.hash) {
      return {
        ok: false,
        reason: `entri #${size} dengan hash ${String(receipt.hash).slice(0, 16)}... tidak ada di papan `
          + "(suara dihapus atau papan dibangun ulang)",
      };
    }
    return { ok: true, reason: `entri #${size} ada di papan dan bertanda tangan server` };
  }

  // ------------------------------------------------------------------ pemilihan (simulasi Pages)
  /** Padanan kelas Election di Python; dipakai simulasi penuh di GitHub Pages. */
  class Election {
    static async create(curve, electionId, candidates, trusteePublics, registry, options = {}) {
      const el = new Election();
      el.curve = curve;
      el.electionId = electionId;
      el.candidates = candidates.slice();
      el.trusteePublics = trusteePublics.slice();
      const { pks, PK } = await verifyTrustees(curve, electionId, trusteePublics);
      el.trusteePks = pks;
      el.PK = PK;
      el.registry = new Map(Object.entries(registry || {}));
      el.minBallots = options.minBallots ?? MIN_BALLOTS_FOR_TALLY;
      el.serverD = options.serverD ?? curve.randomScalar();
      el.serverPub = curve.mul(el.serverD, curve.G);
      el.board = [];
      el.voted = new Set();
      el.seenC1 = new Set();
      el.genesis = await genesisHash(curve, electionId, PK, el.candidates, el.serverPub);
      el.prevHash = el.genesis;
      el.head = await signHead(curve, el.serverD, electionId, 0, el.genesis);
      el.result = null;
      return el;
    }

    /** Bangun ulang dari hasil export() yang tersimpan (tanpa memverifikasi ulang tiap ballot). */
    static async restore(curve, saved, serverD, minBallots) {
      const registry = Object.fromEntries(Object.entries(saved.voters).map(([vid, h]) => [vid, ptFromHex(curve, h)]));
      const el = await Election.create(curve, saved.election_id, saved.candidates, saved.trustees, registry,
        { minBallots, serverD });
      if (saved.genesis !== el.genesis) throw new Error("data simulasi tidak konsisten (genesis berbeda)");
      el.board = saved.board.slice();
      for (const e of el.board) {
        el.voted.add(e.ballot.voter_id);
        e.ballot.cts.forEach((x) => el.seenC1.add(x.c1));
      }
      if (el.board.length > 0) {
        el.prevHash = el.board[el.board.length - 1].hash;
        el.head = saved.head;
      }
      el.result = saved.result;
      return el;
    }

    async submit(ballot) {
      const vid = ballot && typeof ballot === "object" ? ballot.voter_id : undefined;
      if (typeof vid !== "string" || !this.registry.has(vid)) throw new BallotRejected("pemilih tidak terdaftar");
      if (this.voted.has(vid)) throw new BallotRejected("pemilih sudah memberikan suara (double voting)");
      await verifyBallot(this.curve, this.PK, this.electionId, this.candidates.length, this.registry.get(vid), ballot);
      if (duplicateC1(ballot, this.seenC1)) {
        throw new BallotRejected("ciphertext ganda: C1 sudah ada di papan (surat suara disalin)");
      }
      ballot.cts.forEach((x) => this.seenC1.add(x.c1));
      const h = await entryHash(this.prevHash, ballot);
      this.board.push({ ballot, prev: this.prevHash, hash: h });
      this.prevHash = h;
      this.voted.add(vid);
      this.head = await signHead(this.curve, this.serverD, this.electionId, this.board.length, h);
      return { ...this.head };
    }

    async finish(trustees) {
      if (this.board.length < this.minBallots) {
        throw new TallyRefused(`tally ditolak: baru ${this.board.length} surat suara, minimal ${this.minBallots} `
          + "agar hasil tidak membuka pilihan individu");
      }
      const lists = this.board.map((e) => e.ballot.cts.map((x) => [ptNonzero(this.curve, x.c1), ptNonzero(this.curve, x.c2)]));
      const T = aggregate(this.curve, lists, this.candidates.length);
      const partials = [];
      for (const t of trustees) partials.push({ trustee: t.id, items: await t.partialDecrypt(T) });
      const counts = await combineTally(this.curve, T, this.trusteePks, partials, this.electionId, this.board.length);
      this.result = { counts, partials };
      return counts;
    }

    export() {
      const voters = {};
      for (const [vid, pub] of this.registry) voters[vid] = ptHex(this.curve, pub);
      return {
        curve: "P-256",
        election_id: this.electionId,
        candidates: this.candidates,
        trustees: this.trusteePublics,
        voters,
        server_pub: ptHex(this.curve, this.serverPub),
        genesis: this.genesis,
        board: this.board,
        head: this.head,
        result: this.result,
      };
    }
  }

  // ------------------------------------------------------------------ audit (audit.py)
  /** Audit publik; kembalikan { ok, checks: [[ok, label]], counts }. Sama dengan audit.py. */
  async function audit(data, receipts = []) {
    const checks = [];
    const add = (ok, label) => checks.push([ok, label]);
    const report = () => ({ ok: checks.length > 0 && checks.every(([ok]) => ok), checks, counts });
    let counts = null;
    let curve;
    let eid;
    let cands;
    try {
      curve = ECC.getCurve(data.curve);
      eid = data.election_id;
      cands = data.candidates;
      if (typeof eid !== "string" || !Array.isArray(cands)) throw new Error("election_id/candidates");
    } catch (error) {
      add(false, `format berkas tidak valid (${error.message})`);
      return report();
    }

    let trusteePks;
    let PK;
    try {
      ({ pks: trusteePks, PK } = await verifyTrustees(curve, eid, data.trustees));
      add(true, `${trusteePks.size} trustee: bukti kepemilikan kunci (Schnorr) sah`);
    } catch (error) {
      add(false, `trustee: ${error.message}`);
      return report();
    }

    let registry;
    let serverPub;
    let prev;
    try {
      registry = new Map(Object.entries(data.voters).map(([vid, h]) => [vid, ptFromHex(curve, h)]));
      serverPub = ptNonzero(curve, data.server_pub);
      prev = await genesisHash(curve, eid, PK, cands, serverPub);
    } catch (error) {
      add(false, `registry/kunci server tidak valid (${error.message})`);
      return report();
    }
    if (data.genesis !== undefined && data.genesis !== null && data.genesis !== prev) {
      add(false, "genesis yang tercantum berbeda dari hasil hitung ulang");
    }

    const seen = new Set();
    const seenC1 = new Set();
    const ctsLists = [];
    let chainOk = true;
    let ballotsOk = true;
    for (let i = 0; i < data.board.length; i += 1) {
      const entry = data.board[i];
      const ballot = entry.ballot;
      let ok;
      try {
        ok = entry.prev === prev && entry.hash === (await entryHash(prev, ballot));
      } catch (error) {
        ok = false;
      }
      if (!ok) {
        chainOk = false;
        add(false, `rantai hash putus pada entri #${i + 1}`);
      }
      prev = entry.hash || "";
      const vid = ballot && ballot.voter_id;
      try {
        if (typeof vid !== "string" || !registry.has(vid)) throw new BallotRejected("pemilih tidak terdaftar");
        if (seen.has(vid)) throw new BallotRejected("pemilih ganda");
        seen.add(vid);
        ctsLists.push(await verifyBallot(curve, PK, eid, cands.length, registry.get(vid), ballot));
        if (duplicateC1(ballot, seenC1)) throw new BallotRejected("ciphertext ganda (salinan surat suara lain)");
        ballot.cts.forEach((x) => seenC1.add(x.c1));
      } catch (error) {
        ballotsOk = false;
        add(false, `surat suara #${i + 1} (${vid}): ${error.message}`);
      }
    }
    const n = data.board.length;
    if (chainOk) add(true, `rantai hash ${n} entri papan pengumuman utuh (dimulai dari genesis)`);
    const head = data.head;
    const headOk = Boolean(head) && (await verifyHead(curve, serverPub, eid, head)) && head.size === n && head.hash === prev;
    add(headOk, headOk
      ? `kepala rantai (${n} entri) bertanda tangan server`
      : "tanda tangan kepala rantai tidak cocok dengan papan (entri dihapus/ditambah/diubah?)");
    for (const rc of receipts) {
      const { ok, reason } = await checkReceipt(curve, serverPub, eid, data.board, rc);
      add(ok, `receipt: ${reason}`);
    }
    if (ballotsOk) {
      add(true, `${n} surat suara: tanda tangan ECDSA + bukti zero-knowledge semuanya sah, `
        + "tidak ada pemilih ganda maupun ciphertext ganda");
    }

    const res = data.result;
    if (!res) {
      add(false, "hasil belum dipublikasikan");
      return report();
    }
    try {
      if (!(ballotsOk && chainOk)) throw new Error("tally dilewati karena ada surat suara/rantai yang cacat");
      const T = aggregate(curve, ctsLists, cands.length);
      counts = await combineTally(curve, T, trusteePks, res.partials, eid, n);
      add(true, "penjumlahan homomorfik + bukti dekripsi parsial semua trustee sah");
      const same = counts.length === res.counts.length && counts.every((c, i) => c === res.counts[i]);
      add(same, `hasil hitung ulang ${same ? "sama dengan" : "BERBEDA dari"} hasil yang diumumkan`);
      const total = counts.reduce((a, b) => a + b, 0);
      add(total === n, `total suara (${total}) = jumlah surat suara (${n})`);
    } catch (error) {
      add(false, `tally: ${error.message}`);
    }
    return report();
  }

  return {
    MSG_PREFIX,
    MIN_BALLOTS_FOR_TALLY,
    BallotRejected,
    TallyRefused,
    canon,
    canonBytes,
    ptHex,
    ptFromHex,
    ptNonzero,
    scHex,
    scFromHex,
    ballotCtx,
    generateKeypair,
    encryptBallot,
    signBallot,
    ballotFingerprint,
    openBallot,
    verifyOpening,
    verifyBallot,
    Trustee,
    verifyTrustees,
    aggregate,
    bsgs,
    combineTally,
    genesisHash,
    entryHash,
    signHead,
    verifyHead,
    checkReceipt,
    Election,
    audit,
    yieldToUI,
  };
});
