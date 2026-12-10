#!/usr/bin/env node
/*
 * tests/js/cli.js -- jembatan tes lintas bahasa (dipanggil dari tests/test_crosslang.py).
 * Membaca satu perintah JSON dari stdin, menjalankan docs/ecc.js + docs/evoting.js,
 * lalu menulis hasil JSON ke stdout.
 */
"use strict";

const path = require("path");
const ECC = require(path.join(__dirname, "..", "..", "docs", "ecc.js"));
const EV = require(path.join(__dirname, "..", "..", "docs", "evoting.js"));

const curve = ECC.P256;
const enc = new TextEncoder();

async function run(cmd) {
  switch (cmd.op) {
    case "sign": {
      const [r, s] = await ECC.ecdsa.sign(curve, ECC.unhx(cmd.d), enc.encode(cmd.msg));
      return { r: ECC.hx(r), s: ECC.hx(s) };
    }
    case "challenge": {
      const elements = cmd.points.map((h) => EV.ptFromHex(curve, h));
      const ctx = cmd.ctx.map((x) => (typeof x === "number" ? x : String(x)));
      return { c: ECC.hx(await ECC.zkp.challenge(curve, cmd.tag, ctx, ...elements)) };
    }
    case "canon":
      return { text: EV.canon(cmd.obj) };
    case "pubkey": {
      const d = ECC.unhx(cmd.d);
      return { pub: EV.ptHex(curve, curve.mul(d, curve.G)) };
    }
    case "ballot": {
      const { PK } = await EV.verifyTrustees(curve, cmd.election_id, cmd.trustees);
      const { body, secret } = await EV.encryptBallot(curve, cmd.voter_id, cmd.election_id, PK,
        cmd.n_cand, cmd.choice);
      const ballot = await EV.signBallot(curve, ECC.unhx(cmd.voter_d), body);
      return { ballot, opening: EV.openBallot(curve, PK, body, secret), fingerprint: await EV.ballotFingerprint(body) };
    }
    case "verify_ballot": {
      try {
        await EV.verifyBallot(curve, EV.ptFromHex(curve, cmd.pk), cmd.election_id, cmd.n_cand,
          EV.ptFromHex(curve, cmd.voter_pub), cmd.ballot);
        return { ok: true };
      } catch (error) {
        return { ok: false, error: error.message };
      }
    }
    case "verify_opening":
      return EV.verifyOpening(curve, EV.ptFromHex(curve, cmd.pk), cmd.opening);
    case "fingerprint":
      return { fingerprint: await EV.ballotFingerprint(cmd.ballot) };
    case "audit":
      return EV.audit(cmd.data, cmd.receipts || []);
    case "election": {
      // Simulasi penuh di JS (seperti GitHub Pages): trustee, pemilih, papan, tally.
      const trustees = [];
      for (let i = 0; i < cmd.n_trustees; i += 1) {
        trustees.push(await EV.Trustee.create(curve, cmd.election_id, `trustee-${i + 1}`));
      }
      const voters = cmd.choices.map((_, i) => ({ id: `pemilih-${i + 1}`, ...EV.generateKeypair(curve) }));
      const registry = Object.fromEntries(voters.map((v) => [v.id, v.pub]));
      const el = await EV.Election.create(curve, cmd.election_id, cmd.candidates,
        trustees.map((t) => t.public()), registry, { minBallots: cmd.min_ballots ?? 3 });
      const receipts = [];
      for (let i = 0; i < voters.length; i += 1) {
        const { body } = await EV.encryptBallot(curve, voters[i].id, cmd.election_id, el.PK,
          cmd.candidates.length, cmd.choices[i]);
        receipts.push(await el.submit(await EV.signBallot(curve, voters[i].d, body)));
      }
      const counts = await el.finish(trustees);
      return { data: el.export(), receipts, counts };
    }
    default:
      throw new Error(`op tidak dikenal: ${cmd.op}`);
  }
}

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { input += chunk; });
process.stdin.on("end", async () => {
  try {
    const out = await run(JSON.parse(input));
    process.stdout.write(JSON.stringify(out));
  } catch (error) {
    process.stdout.write(JSON.stringify({ __error__: error.stack || String(error) }));
    process.exitCode = 1;
  }
});
