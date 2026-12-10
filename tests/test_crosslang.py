"""Tes lintas bahasa (F1): kriptografi JavaScript di docs/ harus identik dengan Python.

- Fixture ballot buatan JS (tests/fixtures/js_ballot.json) selalu diverifikasi Python,
  tanpa perlu Node.
- Bila Node tersedia, tes juga menjalankan tests/js/cli.js secara langsung (dua arah).
"""
import copy
import json
import os
import shutil
import subprocess
import unittest

from ecc import P256, ecdsa, zkp
from ecc.util import hx
from evoting import benaloh
from evoting.audit import audit
from evoting.election import (Election, Trustee, Voter, canon, genesis_hash, pt_from_hex, pt_hex, verify_ballot,
                              verify_trustees)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "tests", "js", "cli.js")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "js_ballot.json")
NODE = shutil.which("node")
EID = "CROSS-2026"
CANDS = ["Andi", "Budi", "Citra"]


def js(cmd: dict) -> dict:
    out = subprocess.run([NODE, CLI], input=json.dumps(cmd), capture_output=True, text=True, timeout=300)
    data = json.loads(out.stdout or "{}")
    if out.returncode != 0 or "__error__" in data:
        raise RuntimeError(data.get("__error__") or out.stderr)
    return data


class TestJSFixture(unittest.TestCase):
    """Ballot yang dibuat browser (disimpan sebagai fixture) lolos verifikasi Python."""

    def test_fixture_ballot_verifies(self):
        with open(FIXTURE, encoding="utf-8") as f:
            fx = json.load(f)
        _, PK = verify_trustees(P256, fx["election_id"], fx["trustees"])
        voter_pub = pt_from_hex(P256, fx["voter_pub"])
        cts = verify_ballot(P256, PK, fx["election_id"], len(fx["candidates"]), voter_pub, fx["ballot"])
        self.assertEqual(len(cts), len(fx["candidates"]))
        bad = copy.deepcopy(fx["ballot"])
        bad["voter_id"] = "orang-lain"
        with self.assertRaises(Exception):
            verify_ballot(P256, PK, fx["election_id"], len(fx["candidates"]), voter_pub, bad)


@unittest.skipUnless(NODE, "Node.js tidak terpasang; tes lintas bahasa langsung dilewati")
class TestCrossLanguage(unittest.TestCase):
    def test_deterministic_primitives_match(self):
        d = P256.random_scalar()
        msg = "pesan uji — ECDSA ✓"
        r, s = ecdsa.sign(P256, d, msg.encode())
        self.assertEqual(js({"op": "sign", "d": hx(d), "msg": msg}), {"r": hx(r), "s": hx(s)})
        self.assertEqual(js({"op": "pubkey", "d": hx(d)})["pub"], pt_hex(P256, P256.mul(d, P256.G)))
        pts = [P256.G, None, P256.mul(d, P256.G)]
        for tag, ctx in (("bit", ["E", "pemilih-01"]), ("pdec", ["E", "trustee-1", 2]), ("schnorr", ["x"])):
            c = zkp.challenge(P256, tag, tuple(ctx), *pts)
            got = js({"op": "challenge", "tag": tag, "ctx": ctx, "points": [pt_hex(P256, P) for P in pts]})
            self.assertEqual(got["c"], hx(c), tag)
        obj = {"b": [1, "Çitra 🗳", "a\nb\"c\\\x01\x7f"], "a": {"z": None, "y": "é"}}
        self.assertEqual(js({"op": "canon", "obj": obj})["text"], canon(obj).decode())

    def test_js_ballot_accepted_by_python_and_audit(self):
        trustees = [Trustee(P256, EID, f"trustee-{i + 1}") for i in range(2)]
        voters = [Voter(P256, f"v{i + 1}") for i in range(3)]
        el = Election(P256, EID, CANDS, [t.public() for t in trustees], {v.id: v.pub for v in voters})
        out = js({"op": "ballot", "election_id": EID, "trustees": [t.public() for t in trustees],
                  "n_cand": len(CANDS), "voter_id": voters[0].id, "voter_d": hx(voters[0].d), "choice": 1})
        el.submit(out["ballot"])                                 # ballot buatan JS diterima server Python
        for v, ch in zip(voters[1:], (0, 1)):
            el.submit(v.cast(el, ch))
        self.assertEqual(el.finish(trustees), [1, 2, 0])
        rep = audit(el.export())
        self.assertTrue(rep.ok, rep.checks)
        # Benaloh (F8): pembukaan dari JS cocok dengan ciphertext, diperiksa JS dan Python (pemeriksa independen)
        opening = out["opening"]
        self.assertEqual(opening["votes"], [0, 1, 0])
        opened = js({"op": "verify_opening", "pk": pt_hex(P256, el.PK), "opening": opening})
        self.assertTrue(opened["ok"], opened)
        self.assertEqual(opened["fingerprint"], out["fingerprint"])
        self.assertEqual(benaloh.fingerprint(opening["ballot"]), out["fingerprint"])
        self.assertEqual(benaloh.verify_opening(P256, el.PK, opening)[:2], (True, 1))
        lie = copy.deepcopy(opening)
        lie["votes"] = [1, 0, 0]                                 # perangkat mengaku memilih kandidat lain
        self.assertFalse(benaloh.verify_opening(P256, el.PK, lie)[0])
        self.assertFalse(js({"op": "verify_opening", "pk": pt_hex(P256, el.PK), "opening": lie})["ok"])

    def test_python_ballot_and_board_checked_by_js(self):
        trustees = [Trustee(P256, EID, f"trustee-{i + 1}") for i in range(2)]
        voters = [Voter(P256, f"v{i + 1}") for i in range(3)]
        el = Election(P256, EID, CANDS, [t.public() for t in trustees], {v.id: v.pub for v in voters})
        receipts = [el.submit(v.cast(el, ch)) for v, ch in zip(voters, (2, 2, 0))]
        ballot = el.board[0]["ballot"]
        args = {"op": "verify_ballot", "election_id": EID, "n_cand": 3, "pk": pt_hex(P256, el.PK),
                "voter_pub": pt_hex(P256, voters[0].pub)}
        self.assertTrue(js({**args, "ballot": ballot})["ok"])
        copied = dict(ballot, voter_id="v2")
        self.assertFalse(js({**args, "ballot": copied})["ok"])
        el.finish(trustees)
        data = el.export()
        rep = js({"op": "audit", "data": data, "receipts": receipts})
        self.assertTrue(rep["ok"], rep["checks"])
        self.assertEqual(rep["counts"], [1, 0, 2])
        self.assertEqual([ok for ok, _ in rep["checks"]], [ok for ok, _ in audit(data, receipts).checks])
        bad = copy.deepcopy(data)
        bad["result"]["counts"] = [0, 0, 3]
        self.assertFalse(js({"op": "audit", "data": bad})["ok"])

    def test_js_election_audited_by_python(self):
        out = js({"op": "election", "election_id": EID, "candidates": CANDS, "n_trustees": 2,
                  "choices": [0, 2, 2, 1]})
        self.assertEqual(out["counts"], [1, 1, 2])
        data = out["data"]
        _, PK = verify_trustees(P256, EID, data["trustees"])
        self.assertEqual(data["genesis"], genesis_hash(P256, EID, PK, CANDS, pt_from_hex(P256, data["server_pub"])))
        rep = audit(data, out["receipts"])
        self.assertTrue(rep.ok, rep.checks)
        self.assertEqual(rep.counts, [1, 1, 2])


if __name__ == "__main__":
    unittest.main()
