import copy
import unittest

from ecc import P256
from evoting.audit import audit
from evoting.election import BallotRejected, Election, Trustee, Voter

EID = "TEST-ELECTION"
CANDS = ["A", "B", "C"]


def make_election(n_voters=3, n_trustees=2):
    c = P256
    trustees = [Trustee(c, EID, f"t{i + 1}") for i in range(n_trustees)]
    voters = [Voter(c, f"v{i + 1}") for i in range(n_voters)]
    extra = Voter(c, "extra")
    el = Election(c, EID, CANDS, [t.public() for t in trustees], {v.id: v.pub for v in voters + [extra]})
    return el, trustees, voters, extra


class TestEVoting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.el, cls.trustees, cls.voters, cls.extra = make_election()
        choices = [0, 2, 0]
        for v, ch in zip(cls.voters, choices):
            cls.el.submit(v.cast(cls.el, ch))

    def test_01_attacks_are_rejected(self):
        el, voters, extra = self.el, self.voters, self.extra
        with self.assertRaisesRegex(BallotRejected, "double"):
            el.submit(voters[0].cast(el, 1))
        with self.assertRaisesRegex(BallotRejected, "tidak terdaftar"):
            el.submit(Voter(P256, "penyusup").cast(el, 0))
        tampered = extra.cast(el, 0)
        tampered["cts"][0], tampered["cts"][1] = tampered["cts"][1], tampered["cts"][0]
        with self.assertRaisesRegex(BallotRejected, "tanda tangan"):
            el.submit(tampered)
        with self.assertRaisesRegex(BallotRejected, "zero-knowledge"):
            el.submit(extra.cast(el, votes=[5, 0, 0]))          # ballot stuffing
        with self.assertRaisesRegex(BallotRejected, "satu suara"):
            el.submit(extra.cast(el, votes=[1, 1, 0]))          # dua pilihan
        with self.assertRaisesRegex(BallotRejected, "satu suara"):
            el.submit(extra.cast(el, votes=[0, 0, 0]))          # suara kosong
        self.assertEqual(len(el.board), 3)

    def test_02_tally_and_audit(self):
        counts = self.el.finish(self.trustees)
        self.assertEqual(counts, [2, 0, 1])
        data = self.el.export()
        rep = audit(copy.deepcopy(data))
        self.assertTrue(rep.ok, rep.checks)
        self.assertEqual(rep.counts, [2, 0, 1])

    def test_03_audit_detects_tampering(self):
        self.el.finish(self.trustees)
        data = self.el.export()
        # (a) ganti hasil yang diumumkan
        bad = copy.deepcopy(data)
        bad["result"]["counts"] = [0, 3, 0]
        self.assertFalse(audit(bad).ok)
        # (b) ubah isi surat suara di papan
        bad = copy.deepcopy(data)
        c1 = bad["board"][0]["ballot"]["cts"][0]
        c1["c1"], c1["c2"] = c1["c2"], c1["c1"]
        self.assertFalse(audit(bad).ok)
        # (c) hapus satu surat suara
        bad = copy.deepcopy(data)
        del bad["board"][1]
        self.assertFalse(audit(bad).ok)
        # (d) dekripsi parsial palsu
        bad = copy.deepcopy(data)
        bad["result"]["partials"][0]["items"][0]["D"] = bad["result"]["partials"][1]["items"][1]["D"]
        self.assertFalse(audit(bad).ok)

    def test_04_missing_trustee_cannot_decrypt(self):
        with self.assertRaises(ValueError):
            self.el.finish(self.trustees[:1])


class TestEmpty(unittest.TestCase):
    def test_zero_ballots(self):
        el, trustees, _, _ = make_election(n_voters=1, n_trustees=2)
        self.assertEqual(el.finish(trustees), [0, 0, 0])


if __name__ == "__main__":
    unittest.main()
