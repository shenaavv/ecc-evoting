import copy
import unittest
from unittest import mock

from ecc import P256
from ecc.util import hx, unhx
from evoting.audit import audit
from evoting.election import (MIN_BALLOTS_FOR_TALLY, BallotRejected, Election, TallyRefused, Trustee, Voter,
                              check_receipt, encrypt_ballot, entry_hash, genesis_hash, sc_from_hex, sign_ballot,
                              sign_head, verify_head)

EID = "TEST-ELECTION"
CANDS = ["A", "B", "C"]


def make_election(n_voters=3, n_trustees=2, **kw):
    c = P256
    trustees = [Trustee(c, EID, f"t{i + 1}") for i in range(n_trustees)]
    voters = [Voter(c, f"v{i + 1}") for i in range(n_voters)]
    extra = Voter(c, "extra")
    el = Election(c, EID, CANDS, [t.public() for t in trustees], {v.id: v.pub for v in voters + [extra]}, **kw)
    return el, trustees, voters, extra


def copy_as(ballot, attacker):
    """Serangan penyalinan: ambil cts + bukti milik orang lain, ganti voter_id, tanda tangani ulang."""
    body = {k: copy.deepcopy(v) for k, v in ballot.items() if k != "sig"}
    body["voter_id"] = attacker.id
    return sign_ballot(P256, attacker.d, body)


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


def _scalar_fields(obj, path=""):
    """Semua nilai skalar (bukan titik) di dalam struktur board/ballot."""
    keys = {"c", "z", "c0", "c1", "z0", "z1", "r", "s"}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys and isinstance(v, str) and len(v) <= 66:
                yield f"{path}.{k}", v
            else:
                yield from _scalar_fields(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _scalar_fields(v, f"{path}[{i}]")


class TestCanonicalScalars(unittest.TestCase):
    """F6: setiap skalar diserialisasi 64 karakter hex dan parser menolak bentuk lain."""

    def test_hx_fixed_width_roundtrip(self):
        self.assertEqual(hx(5), "0" * 63 + "5")
        self.assertEqual(unhx(hx(5)), 5)
        self.assertEqual(len(hx(P256.n - 1)), 64)
        for bad in ("5", "0" * 65, "A" * 64, " " + "0" * 63, "g" * 64, 5, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                unhx(bad)
        with self.assertRaises(ValueError):
            sc_from_hex(P256, hx(P256.n))             # nilai >= n ditolak
        with self.assertRaises(ValueError):
            hx(-1)

    def test_small_scalar_is_padded_and_audit_passes(self):
        el, trustees, voters, _ = make_election(n_voters=3)
        real = P256.random_scalar
        calls = iter(range(10_000))

        def rnd():
            # Urutan panggilan di build_ballot: r, lalu bukti OR: (c_sim, z_sim, w).
            # Cabang simulasi boleh memakai c dan z sembarang -> paksa z_sim = c_sim = 5.
            return 5 if next(calls) in (1, 2) else real()

        with mock.patch.object(P256, "random_scalar", side_effect=rnd):
            ballot = voters[0].cast(el, 0)
        self.assertIn("0" * 63 + "5", ballot["bit_proofs"][0].values())
        el.submit(ballot)
        for v, ch in zip(voters[1:], (1, 2)):
            el.submit(v.cast(el, ch))
        el.finish(trustees)
        data = el.export()
        for path, value in _scalar_fields(data):
            self.assertEqual(len(value), 64, path)
        rep = audit(copy.deepcopy(data))
        self.assertTrue(rep.ok, rep.checks)

        # skalar >= n atau tidak kanonik ditolak oleh audit
        bad = copy.deepcopy(data)
        bad["trustees"][0]["pok"]["z"] = "f" * 64
        self.assertFalse(audit(bad).ok)
        bad = copy.deepcopy(data)
        c = bad["result"]["partials"][0]["items"][0]["proof"]["c"]
        bad["result"]["partials"][0]["items"][0]["proof"]["c"] = "0" + c
        self.assertFalse(audit(bad).ok)


class TestBallotCopying(unittest.TestCase):
    """F2: penyerang menyalin surat suara korban lalu menandatanganinya dengan kuncinya sendiri."""

    def _run(self, check_c1):
        el, _, voters, extra = make_election(n_voters=1, check_duplicate_c1=check_c1)
        victim = voters[0].cast(el, 2)
        el.submit(victim)
        with self.assertRaisesRegex(BallotRejected, "zero-knowledge"):
            el.submit(copy_as(victim, extra))
        self.assertEqual(len(el.board), 1)
        self.assertNotIn(extra.id, el.voted)

    def test_copy_rejected_by_zk_binding(self):
        self._run(check_c1=True)

    def test_copy_rejected_even_without_duplicate_c1_check(self):
        self._run(check_c1=False)

    def test_duplicate_c1_layer_alone(self):
        # Pemilih yang berkolusi memakai ulang keacakan r korban -> C1 sama, bukti sah.
        el, _, voters, extra = make_election(n_voters=1)
        body, secret = encrypt_ballot(P256, voters[0].id, EID, el.PK, len(CANDS), choice=0)
        el.submit(sign_ballot(P256, voters[0].d, body))
        real, calls = P256.random_scalar, iter(range(10_000))

        def replay():
            i = next(calls)                        # urutan: (r, c_sim, z_sim, w) per kandidat
            return secret["rs"][i // 4] if i % 4 == 0 and i // 4 < len(CANDS) else real()

        with mock.patch.object(P256, "random_scalar", side_effect=replay):
            reuse = extra.cast(el, 1)
        self.assertEqual(reuse["cts"][0]["c1"], body["cts"][0]["c1"])
        with self.assertRaisesRegex(BallotRejected, "ciphertext ganda"):
            el.submit(reuse)

    def test_audit_flags_copied_ballot(self):
        el, trustees, voters, extra = make_election(n_voters=1, check_duplicate_c1=False)
        el.submit(voters[0].cast(el, 0))
        data = el.export()
        bad = copy.deepcopy(data)
        forged = copy_as(data["board"][0]["ballot"], extra)
        bad["board"].append({"ballot": forged, "prev": data["board"][0]["hash"], "hash": "00" * 32})
        rep = audit(bad)
        self.assertFalse(rep.ok)
        self.assertTrue(any("zero-knowledge" in label for ok, label in rep.checks if not ok), rep.checks)


class TestSignedHead(unittest.TestCase):
    """F5: kepala rantai bertanda tangan server + receipt pemilih."""

    @classmethod
    def setUpClass(cls):
        cls.el, cls.trustees, cls.voters, _ = make_election(n_voters=4)
        cls.receipts = [cls.el.submit(v.cast(cls.el, i % 3)) for i, v in enumerate(cls.voters)]
        cls.el.finish(cls.trustees)
        cls.data = cls.el.export()

    def test_genesis_and_receipts(self):
        el, data = self.el, self.data
        self.assertEqual(data["genesis"], genesis_hash(P256, EID, el.PK, CANDS, el.server_pub))
        self.assertEqual(data["board"][0]["prev"], data["genesis"])
        for i, rc in enumerate(self.receipts):
            self.assertEqual(rc["size"], i + 1)
            self.assertEqual(rc["hash"], data["board"][i]["hash"])
            self.assertTrue(verify_head(P256, el.server_pub, EID, rc))
        rep = audit(copy.deepcopy(data), self.receipts)
        self.assertTrue(rep.ok, rep.checks)

    def test_deleted_entry_detected(self):
        bad = copy.deepcopy(self.data)
        del bad["board"][1]
        prev = bad["genesis"]
        for e in bad["board"]:                       # server membangun ulang rantai: konsisten secara internal
            e["prev"], e["hash"] = prev, entry_hash(prev, e["ballot"])
            prev = e["hash"]
        rep = audit(bad)
        self.assertFalse(rep.ok)
        self.assertTrue(any("kepala rantai" in label for ok, label in rep.checks if not ok), rep.checks)
        # walaupun server menandatangani ulang kepala rantai, receipt pemilih yang dihapus tidak ditemukan
        bad["head"] = sign_head(P256, self.el.server_d, EID, len(bad["board"]), prev)
        ok, why = check_receipt(P256, self.el.server_pub, EID, bad["board"], self.receipts[1])
        self.assertFalse(ok)
        self.assertIn("tidak ada di papan", why)
        rep = audit(bad, self.receipts)
        failed = [label for ok, label in rep.checks if not ok]
        self.assertTrue(any(label.startswith("receipt") for label in failed), failed)

    def test_forged_receipt_and_wrong_genesis(self):
        forged = sign_head(P256, P256.random_scalar(), EID, 1, self.data["board"][0]["hash"])
        ok, why = check_receipt(P256, self.el.server_pub, EID, self.data["board"], forged)
        self.assertFalse(ok)
        self.assertIn("tanda tangan", why)
        bad = copy.deepcopy(self.data)
        bad["candidates"] = list(reversed(CANDS))   # genesis mengikat daftar kandidat
        self.assertFalse(audit(bad).ok)
        bad = copy.deepcopy(self.data)
        bad["server_pub"] = bad["voters"]["v1"]     # kunci server ditukar -> genesis & kepala tidak cocok
        self.assertFalse(audit(bad).ok)


class TestBenaloh(unittest.TestCase):
    """F8: pembukaan ballot (Benaloh challenge) bisa diperiksa pihak independen."""

    def test_opening_matches_and_lies_detected(self):
        from evoting import benaloh
        el, _, voters, _ = make_election(n_voters=1)
        body, secret = encrypt_ballot(P256, voters[0].id, EID, el.PK, len(CANDS), choice=1)
        opening = benaloh.open_ballot(P256, el.PK, body, secret)
        self.assertEqual(benaloh.verify_opening(P256, el.PK, opening)[:2], (True, 1))
        self.assertEqual(benaloh.fingerprint(opening["ballot"]), benaloh.fingerprint(body))
        lie = copy.deepcopy(opening)
        lie["votes"] = [1, 0, 0]                    # perangkat curang mengaku mengenkripsi kandidat A
        self.assertFalse(benaloh.verify_opening(P256, el.PK, lie)[0])
        wrong_pk = copy.deepcopy(opening)
        wrong_pk["pk"] = el.export()["voters"][voters[0].id]
        self.assertFalse(benaloh.verify_opening(P256, el.PK, wrong_pk)[0])
        self.assertEqual(benaloh.official_pk(P256, el.export()), el.PK)


class TestMinimumBallots(unittest.TestCase):
    """F3: tally ditolak bila surat suara di bawah ambang."""

    def test_default_threshold(self):
        self.assertGreaterEqual(MIN_BALLOTS_FOR_TALLY, 2)
        el, trustees, voters, _ = make_election(n_voters=MIN_BALLOTS_FOR_TALLY)
        for v in voters[:-1]:
            el.submit(v.cast(el, 0))
        with self.assertRaisesRegex(TallyRefused, "minimal"):
            el.finish(trustees)                     # di bawah ambang -> ditolak, tidak ada dekripsi
        self.assertIsNone(el.result)
        el.submit(voters[-1].cast(el, 1))
        self.assertEqual(el.finish(trustees), [MIN_BALLOTS_FOR_TALLY - 1, 1, 0])

    def test_single_ballot_refused(self):
        el, trustees, voters, _ = make_election(n_voters=1)
        el.submit(voters[0].cast(el, 2))
        with self.assertRaises(TallyRefused):
            el.finish(trustees)

    def test_threshold_is_configurable(self):
        el, trustees, _, _ = make_election(n_voters=1, min_ballots=0)
        self.assertEqual(el.finish(trustees), [0, 0, 0])
        with self.assertRaises(ValueError):
            make_election(n_voters=1, min_ballots=-1)


if __name__ == "__main__":
    unittest.main()
