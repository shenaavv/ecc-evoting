"""F1b: trustee sebagai program terpisah (trustee.py) dengan berkas kunci sendiri."""
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

import trustee as tcli
from ecc import P256
from evoting.audit import audit
from evoting.election import Election, Voter

EID = "TRUSTEE-TEST"
CANDS = ["A", "B", "C"]


def setup_election(n_voters=3):
    keys, publics = zip(*(tcli.keygen(EID, f"trustee-{i + 1}") for i in range(2)))
    voters = [Voter(P256, f"v{i + 1}") for i in range(n_voters)]
    el = Election(P256, EID, CANDS, list(publics), {v.id: v.pub for v in voters})
    receipts = [el.submit(v.cast(el, i % 3)) for i, v in enumerate(voters)]
    return list(keys), el, receipts


class TestSeparateTrustees(unittest.TestCase):
    def test_keyfile_holds_secret_public_does_not(self):
        secret, public = tcli.keygen(EID, "trustee-x")
        self.assertIn("d", secret)
        self.assertEqual(set(public), {"id", "pk", "pok"})

    def test_decrypt_and_combine(self):
        keys, el, receipts = setup_election()
        board = el.export()
        self.assertIsNone(board["result"])
        partials = []
        for k in keys:
            p, k2 = tcli.partial_decrypt(k, copy.deepcopy(board))
            self.assertEqual(k2["decrypted_head"], board["head"]["hash"])
            partials.append(p)
        final = tcli.combine(board, partials)
        self.assertEqual(final["result"]["counts"], [1, 1, 1])
        rep = audit(final, receipts)
        self.assertTrue(rep.ok, rep.checks)

    def test_refuses_bad_or_small_boards(self):
        keys, el, _ = setup_election(n_voters=2)
        with self.assertRaisesRegex(tcli.TrusteeRefused, "minimal"):
            tcli.partial_decrypt(keys[0], el.export())          # 2 suara < ambang 3: bisa membuka pilihan
        keys, el, _ = setup_election()
        bad = el.export()
        bad["board"][0]["ballot"]["cts"].reverse()               # papan diubah -> audit gagal
        with self.assertRaisesRegex(tcli.TrusteeRefused, "audit papan gagal"):
            tcli.partial_decrypt(keys[0], bad)
        other = el.export()
        other["election_id"] = "LAIN"
        with self.assertRaisesRegex(tcli.TrusteeRefused, "pemilihan lain"):
            tcli.partial_decrypt(keys[0], other)

    def test_refuses_second_different_board(self):
        keys, el, _ = setup_election()
        _, key = tcli.partial_decrypt(keys[0], el.export())
        self.assertEqual(tcli.partial_decrypt(key, el.export())[1], key)      # papan yang sama: boleh diulang
        late = Voter(P256, "v-late")
        el.registry[late.id] = late.pub
        el.submit(late.cast(el, 0))                                           # papan berubah (kepala baru)
        with self.assertRaisesRegex(tcli.TrusteeRefused, "papan lain"):
            tcli.partial_decrypt(key, el.export())

    def test_combine_rejects_partial_for_other_board(self):
        keys, el, _ = setup_election()
        board = el.export()
        partials = [tcli.partial_decrypt(k, board)[0] for k in keys]
        partials[0]["head"] = "00" * 32
        with self.assertRaisesRegex(ValueError, "papan lain"):
            tcli.combine(board, partials)

    def test_cli_roundtrip(self):
        keys, el, receipts = setup_election()
        with tempfile.TemporaryDirectory() as tmp:
            bpath = os.path.join(tmp, "board.json")
            with open(bpath, "w") as f:
                json.dump(el.export(), f)
            parts = []
            for k in keys:
                kpath = os.path.join(tmp, f"{k['id']}.key.json")
                with open(kpath, "w") as f:
                    json.dump(k, f)
                ppath = os.path.join(tmp, f"{k['id']}.partial.json")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(tcli.main(["decrypt", "--key", kpath, "--board", bpath, "--out", ppath]), 0)
                parts.append(ppath)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tcli.main(["combine", "--board", bpath, "--partials", *parts]), 0)
            with open(bpath) as f:
                self.assertTrue(audit(json.load(f), receipts).ok)


if __name__ == "__main__":
    unittest.main()
