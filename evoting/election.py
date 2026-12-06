"""
evoting/election.py -- Sistem e-voting terenkripsi berbasis ECC.

Komponen kriptografi (semuanya di atas kurva P-256):
  * EC-ElGamal lifted (homomorfik)  : suara dienkripsi, dijumlahkan terenkripsi
  * ECDSA                           : tiap pemilih menandatangani surat suaranya
  * Bukti zero-knowledge            : tiap suara terbukti 0/1 dan total tepat 1
  * Threshold trustee               : kunci pemilihan dipecah ke beberapa trustee,
                                      PK = PK_1 + ... + PK_t ; dekripsi butuh SEMUA trustee
  * Papan pengumuman berantai-hash  : siapa pun bisa mengaudit (lihat audit.py)

Alur:   setup -> registrasi -> voting -> tally -> publikasi -> audit
"""
from __future__ import annotations

import hashlib
import json
from typing import Dict, List, Sequence

from ecc import ecdsa, zkp, dlog
from ecc.util import hx, unhx

MSG_PREFIX = b"EVOTE-BALLOT-V1|"


class BallotRejected(Exception):
    """Surat suara ditolak (alasannya ada di pesan)."""


# ------------------------------------------------------------------ helper
def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def pt_hex(curve, P) -> str:
    return curve.encode_point(P).hex()


def pt_from_hex(curve, h: str):
    return curve.decode_point(bytes.fromhex(h))


def _pt_nonzero(curve, h: str):
    P = pt_from_hex(curve, h)
    if P is None:
        raise ValueError("titik infinity tidak diizinkan")
    return P


def _sum(curve, pts):
    acc = None
    for P in pts:
        acc = curve.add(acc, P)
    return acc


def ballot_ctx(election_id: str, voter_id: str) -> str:
    return f"{election_id}|{voter_id}"


def trustee_ctx(election_id: str, tid: str) -> str:
    return f"trustee|{election_id}|{tid}"


def partial_ctx(election_id: str, tid: str, j: int) -> str:
    return f"{election_id}|{tid}|{j}"


# ------------------------------------------------------------------ trustee
class Trustee:
    """Pemegang satu bagian kunci pemilihan."""

    def __init__(self, curve, election_id: str, tid: str):
        self.curve, self.election_id, self.id = curve, election_id, tid
        self.d = curve.random_scalar()
        self.pk = curve.mul(self.d, curve.G)
        self.pok = zkp.schnorr_prove(curve, self.d, self.pk, trustee_ctx(election_id, tid))

    def public(self) -> dict:
        c, z = self.pok
        return {"id": self.id, "pk": pt_hex(self.curve, self.pk), "pok": {"c": hx(c), "z": hx(z)}}

    def partial_decrypt(self, T: Sequence[tuple]) -> List[dict]:
        """Untuk tiap kandidat j: D_j = d_i * T1_j beserta bukti Chaum-Pedersen (D benar)."""
        c, items = self.curve, []
        for j, (T1, _T2) in enumerate(T):
            D = c.mul(self.d, T1)
            pc, pz = zkp.cp_prove(c, c.G, self.pk, T1, D, self.d, partial_ctx(self.election_id, self.id, j))
            items.append({"D": pt_hex(c, D), "proof": {"c": hx(pc), "z": hx(pz)}})
        return items


def verify_trustees(curve, election_id: str, trustee_publics: Sequence[dict]):
    """Verifikasi bukti kepemilikan kunci tiap trustee. Kembalikan ({id: PK_i}, PK_total)."""
    pks, total = {}, None
    for t in trustee_publics:
        pk = _pt_nonzero(curve, t["pk"])
        proof = (unhx(t["pok"]["c"]), unhx(t["pok"]["z"]))
        if not zkp.schnorr_verify(curve, pk, proof, trustee_ctx(election_id, t["id"])):
            raise ValueError(f"bukti kepemilikan kunci {t['id']} tidak valid")
        if t["id"] in pks:
            raise ValueError("id trustee ganda")
        pks[t["id"]] = pk
        total = curve.add(total, pk)
    return pks, total


# ------------------------------------------------------------------ pemilih
def build_ballot(curve, voter_id: str, voter_d: int, election_id: str, PK, n_cand: int,
                 choice: int = None, votes: Sequence[int] = None) -> dict:
    """Bangun surat suara terenkripsi + bukti + tanda tangan.

    choice : indeks kandidat (suara sah, vektor one-hot)
    votes  : (hanya untuk simulasi curang) vektor suara sembarang, mis. [5, 0, 0]
    """
    if votes is None:
        votes = [1 if i == choice else 0 for i in range(n_cand)]
    ctx = ballot_ctx(election_id, voter_id)
    cts, rs, bit_proofs = [], [], []
    for m in votes:
        r = curve.random_scalar()
        ct = (curve.mul(r, curve.G), curve.add(curve.mul(m % curve.n, curve.G), curve.mul(r, PK)))
        # Pembukti jujur selalu klaim "bit"; untuk m di luar {0,1} bukti yang dihasilkan pasti gagal diverifikasi.
        c0, c1, z0, z1 = zkp.bit_prove(curve, PK, ct, 1 if m else 0, r, ctx)
        cts.append(ct)
        rs.append(r)
        bit_proofs.append({"c0": hx(c0), "c1": hx(c1), "z0": hx(z0), "z1": hx(z1)})
    S1 = _sum(curve, [ct[0] for ct in cts])
    S2 = _sum(curve, [ct[1] for ct in cts])
    R = sum(rs) % curve.n
    sc, sz = zkp.cp_prove(curve, curve.G, S1, PK, curve.sub(S2, curve.G), R, ctx)   # total suara = 1
    body = {
        "election_id": election_id,
        "voter_id": voter_id,
        "cts": [{"c1": pt_hex(curve, a), "c2": pt_hex(curve, b)} for a, b in cts],
        "bit_proofs": bit_proofs,
        "sum_proof": {"c": hx(sc), "z": hx(sz)},
    }
    r_, s_ = ecdsa.sign(curve, voter_d, MSG_PREFIX + canon(body))
    body["sig"] = {"r": hx(r_), "s": hx(s_)}
    return body


def verify_ballot(curve, PK, election_id: str, n_cand: int, voter_pub, ballot: dict) -> list:
    """Verifikasi publik sebuah surat suara. Kembalikan ciphertext; raise BallotRejected jika cacat."""
    try:
        if ballot["election_id"] != election_id:
            raise BallotRejected("id pemilihan tidak cocok")
        vid = ballot["voter_id"]
        body = {k: v for k, v in ballot.items() if k != "sig"}
        sig = (unhx(ballot["sig"]["r"]), unhx(ballot["sig"]["s"]))
        if not ecdsa.verify(curve, voter_pub, MSG_PREFIX + canon(body), sig):
            raise BallotRejected("tanda tangan ECDSA tidak valid")
        cts = [(_pt_nonzero(curve, x["c1"]), _pt_nonzero(curve, x["c2"])) for x in ballot["cts"]]
        if len(cts) != n_cand or len(ballot["bit_proofs"]) != n_cand:
            raise BallotRejected("jumlah ciphertext tidak sesuai jumlah kandidat")
        ctx = ballot_ctx(election_id, vid)
        for j, (ct, bp) in enumerate(zip(cts, ballot["bit_proofs"])):
            proof = tuple(unhx(bp[k]) for k in ("c0", "c1", "z0", "z1"))
            if not zkp.bit_verify(curve, PK, ct, proof, ctx):
                raise BallotRejected(f"bukti zero-knowledge 0/1 untuk kandidat #{j + 1} tidak valid")
        S1 = _sum(curve, [ct[0] for ct in cts])
        S2 = _sum(curve, [ct[1] for ct in cts])
        sp = (unhx(ballot["sum_proof"]["c"]), unhx(ballot["sum_proof"]["z"]))
        if not zkp.cp_verify(curve, curve.G, S1, PK, curve.sub(S2, curve.G), sp, ctx):
            raise BallotRejected("bukti 'tepat satu suara' tidak valid")
        return cts
    except BallotRejected:
        raise
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        raise BallotRejected(f"format surat suara rusak ({e.__class__.__name__})")


class Voter:
    def __init__(self, curve, voter_id: str):
        self.curve, self.id = curve, voter_id
        self.d = curve.random_scalar()
        self.pub = curve.mul(self.d, curve.G)

    def cast(self, election: "Election", choice: int = None, votes: Sequence[int] = None) -> dict:
        return build_ballot(self.curve, self.id, self.d, election.election_id, election.PK,
                            len(election.candidates), choice=choice, votes=votes)


# ------------------------------------------------------------------ tally
def aggregate(curve, ciphertext_lists: Sequence[list], n_cand: int) -> List[tuple]:
    """Jumlahkan ciphertext semua surat suara per kandidat (homomorfik)."""
    T = []
    for j in range(n_cand):
        T.append((_sum(curve, [cts[j][0] for cts in ciphertext_lists]),
                  _sum(curve, [cts[j][1] for cts in ciphertext_lists])))
    return T


def combine_tally(curve, T, trustee_pks: Dict[str, tuple], partials: Sequence[dict],
                  election_id: str, bound: int) -> List[int]:
    """Verifikasi bukti dekripsi parsial semua trustee, lalu hitung jumlah suara tiap kandidat."""
    if len(partials) != len(trustee_pks) or {p["trustee"] for p in partials} != set(trustee_pks):
        raise ValueError("tidak semua trustee berpartisipasi dalam dekripsi")
    counts = []
    for j, (T1, T2) in enumerate(T):
        acc = None
        for p in partials:
            tid, item = p["trustee"], p["items"][j]
            D = pt_from_hex(curve, item["D"])
            proof = (unhx(item["proof"]["c"]), unhx(item["proof"]["z"]))
            if not zkp.cp_verify(curve, curve.G, trustee_pks[tid], T1, D, proof, partial_ctx(election_id, tid, j)):
                raise ValueError(f"bukti dekripsi parsial {tid} (kandidat #{j + 1}) tidak valid")
            acc = curve.add(acc, D)
        m = dlog.bsgs(curve, curve.sub(T2, acc), bound)       # T2 - sum(D_i) = (jumlah suara) * G
        if m is None:
            raise ValueError("hasil tally di luar rentang yang mungkin")
        counts.append(m)
    return counts


# ------------------------------------------------------------------ pemilihan
class Election:
    def __init__(self, curve, election_id: str, candidates: Sequence[str],
                 trustee_publics: Sequence[dict], registry: Dict[str, tuple]):
        self.curve, self.election_id, self.candidates = curve, election_id, list(candidates)
        self.trustee_publics = list(trustee_publics)
        self.trustee_pks, self.PK = verify_trustees(curve, election_id, trustee_publics)
        self.registry = dict(registry)           # voter_id -> kunci publik ECDSA
        self.voted = set()
        self.board: List[dict] = []              # papan pengumuman (append-only, berantai hash)
        self.prev_hash = hashlib.sha256(election_id.encode()).hexdigest()
        self.result = None

    def submit(self, ballot: dict) -> str:
        """Server memeriksa surat suara. Kembalikan 'receipt' (hash entri papan) atau raise BallotRejected."""
        vid = ballot.get("voter_id") if isinstance(ballot, dict) else None
        if vid not in self.registry:
            raise BallotRejected("pemilih tidak terdaftar")
        if vid in self.voted:
            raise BallotRejected("pemilih sudah memberikan suara (double voting)")
        verify_ballot(self.curve, self.PK, self.election_id, len(self.candidates), self.registry[vid], ballot)
        entry_hash = hashlib.sha256(bytes.fromhex(self.prev_hash) + canon(ballot)).hexdigest()
        self.board.append({"ballot": ballot, "prev": self.prev_hash, "hash": entry_hash})
        self.prev_hash = entry_hash
        self.voted.add(vid)
        return entry_hash

    def aggregate(self):
        lists = []
        for e in self.board:
            lists.append([(_pt_nonzero(self.curve, x["c1"]), _pt_nonzero(self.curve, x["c2"]))
                          for x in e["ballot"]["cts"]])
        return aggregate(self.curve, lists, len(self.candidates))

    def finish(self, trustees: Sequence[Trustee]) -> List[int]:
        """Tutup pemilihan: semua trustee memberi dekripsi parsial, hasil dihitung dan diverifikasi."""
        T = self.aggregate()
        partials = [{"trustee": t.id, "items": t.partial_decrypt(T)} for t in trustees]
        counts = combine_tally(self.curve, T, self.trustee_pks, partials, self.election_id, len(self.board))
        self.result = {"counts": counts, "partials": partials}
        return counts

    def export(self) -> dict:
        return {
            "curve": "P-256",
            "election_id": self.election_id,
            "candidates": self.candidates,
            "trustees": self.trustee_publics,
            "voters": {vid: pt_hex(self.curve, pub) for vid, pub in self.registry.items()},
            "board": self.board,
            "result": self.result,
        }
