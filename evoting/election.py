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

Papan pengumuman (F5):
  genesis    = SHA256("EVOTE-GENESIS-V1|" || canon{election_id, pk, candidates, server_pub})
  entri i    : prev_i = hash_{i-1} (prev_0 = genesis),  hash_i = SHA256(prev_i || canon(ballot_i))
  kepala     : server menandatangani (ECDSA) "EVOTE-HEAD-V1|" || canon{election_id, size, head}
               setiap kali entri ditambahkan; size = jumlah entri, head = hash entri terakhir.
  receipt    = {election_id, size, hash, sig} -- tanda tangan kepala tepat setelah ballot pemilih masuk.
Rantai hash saja hanya membuktikan urutan internal (server bisa membangun ulang dari genesis);
receipt bertanda tangan membuat penghapusan suara bisa dibuktikan ke pihak ketiga.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Dict, List, Sequence

from ecc import ecdsa, zkp, dlog
from ecc.util import hx, unhx

MSG_PREFIX = b"EVOTE-BALLOT-V1|"
GENESIS_PREFIX = b"EVOTE-GENESIS-V1|"
HEAD_PREFIX = b"EVOTE-HEAD-V1|"

# F3: tally dengan sangat sedikit suara membuka pilihan individu (1 suara = pilihan orang itu;
# 2 suara = tiap pemilih tahu pilihan pemilih lainnya). Bisa diatur per pemilihan (min_ballots).
MIN_BALLOTS_FOR_TALLY = 3


class BallotRejected(Exception):
    """Surat suara ditolak (alasannya ada di pesan)."""


class TallyRefused(Exception):
    """Tally ditolak karena jumlah surat suara di bawah ambang minimal."""


# ------------------------------------------------------------------ helper
def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


_PT_HEX_RE = re.compile(r"00|04[0-9a-f]+")


def pt_hex(curve, P) -> str:
    return curve.encode_point(P).hex()


def pt_from_hex(curve, h: str):
    """Hex titik kanonik (huruf kecil, tanpa spasi) -> titik yang sudah divalidasi ada di kurva."""
    if not isinstance(h, str) or not _PT_HEX_RE.fullmatch(h):
        raise ValueError("titik harus berupa hex huruf kecil")
    return curve.decode_point(bytes.fromhex(h))


def sc_hex(curve, x: int) -> str:
    """Skalar -> 64 karakter hex (F6: encoding kanonik)."""
    return hx(x, curve.nbytes)


def sc_from_hex(curve, h: str) -> int:
    """64 karakter hex -> skalar di [0, n). Panjang lain atau nilai >= n ditolak."""
    return unhx(h, curve.n, curve.nbytes)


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


# Konteks Fiat-Shamir (F2). Tiap bukti juga punya tag sendiri di ecc/zkp.py:
#   bukti 0/1 -> H("bit",     election_id, voter_id, PK, C1, C2, A0, B0, A1, B1)
#   jumlah=1  -> H("sum",     election_id, voter_id, G, ΣC1, PK, ΣC2-G, A1, A2)
#   dek. parsial H("pdec",    election_id, trustee_id, j, G, PK_i, T1_j, D_j, A1, A2)
#   kunci     -> H("schnorr", election_id, trustee_id, PK_i, A)
# Karena voter_id ikut di-hash, bukti yang disalin ke surat suara pemilih lain tidak sah.
def ballot_ctx(election_id: str, voter_id: str) -> tuple:
    return (election_id, voter_id)


def trustee_ctx(election_id: str, tid: str) -> tuple:
    return (election_id, tid)


def partial_ctx(election_id: str, tid: str, j: int) -> tuple:
    return (election_id, tid, j)


# ------------------------------------------------------------------ trustee
class Trustee:
    """Pemegang satu bagian kunci pemilihan."""

    def __init__(self, curve, election_id: str, tid: str):
        self.curve, self.election_id, self.id = curve, election_id, tid
        self.d = curve.random_scalar()
        self.pk = curve.mul(self.d, curve.G)
        self.pok = zkp.schnorr_prove(curve, self.d, self.pk, trustee_ctx(election_id, tid))

    @classmethod
    def from_secret(cls, curve, data: dict) -> "Trustee":
        """Muat trustee dari berkas kuncinya sendiri (lihat trustee.py)."""
        t = cls.__new__(cls)
        t.curve, t.election_id, t.id = curve, data["election_id"], data["id"]
        t.d = sc_from_hex(curve, data["d"])
        if t.d == 0:
            raise ValueError("kunci privat trustee tidak valid")
        t.pk = curve.mul(t.d, curve.G)
        t.pok = (sc_from_hex(curve, data["pok"]["c"]), sc_from_hex(curve, data["pok"]["z"]))
        return t

    def secret(self) -> dict:
        """Isi berkas kunci trustee. JANGAN dipublikasikan: memuat kunci privat d_i."""
        c, z = self.pok
        return {"election_id": self.election_id, "id": self.id, "d": sc_hex(self.curve, self.d),
                "pok": {"c": sc_hex(self.curve, c), "z": sc_hex(self.curve, z)}}

    def public(self) -> dict:
        c, z = self.pok
        return {"id": self.id, "pk": pt_hex(self.curve, self.pk), "pok": {"c": sc_hex(self.curve, c), "z": sc_hex(self.curve, z)}}

    def partial_decrypt(self, T: Sequence[tuple]) -> List[dict]:
        """Untuk tiap kandidat j: D_j = d_i * T1_j beserta bukti Chaum-Pedersen (D benar)."""
        c, items = self.curve, []
        for j, (T1, _T2) in enumerate(T):
            D = c.mul_ladder(self.d, T1)           # kunci trustee x titik pilihan penyerang (F11)
            pc, pz = zkp.cp_prove(c, c.G, self.pk, T1, D, self.d, "pdec",
                                  partial_ctx(self.election_id, self.id, j))
            items.append({"D": pt_hex(c, D), "proof": {"c": sc_hex(c, pc), "z": sc_hex(c, pz)}})
        return items


def verify_trustees(curve, election_id: str, trustee_publics: Sequence[dict]):
    """Verifikasi bukti kepemilikan kunci tiap trustee. Kembalikan ({id: PK_i}, PK_total)."""
    pks, total = {}, None
    for t in trustee_publics:
        pk = _pt_nonzero(curve, t["pk"])
        proof = (sc_from_hex(curve, t["pok"]["c"]), sc_from_hex(curve, t["pok"]["z"]))
        if not zkp.schnorr_verify(curve, pk, proof, trustee_ctx(election_id, t["id"])):
            raise ValueError(f"bukti kepemilikan kunci {t['id']} tidak valid")
        if t["id"] in pks:
            raise ValueError("id trustee ganda")
        pks[t["id"]] = pk
        total = curve.add(total, pk)
    return pks, total


# ------------------------------------------------------------------ pemilih
def encrypt_ballot(curve, voter_id: str, election_id: str, PK, n_cand: int,
                   choice: int = None, votes: Sequence[int] = None):
    """Enkripsi + bukti ZK, BELUM ditandatangani.

    Kembalikan (body, secret). secret = {"votes", "rs"} adalah pembuka ballot: hanya
    dipakai untuk Benaloh challenge (F8) dan tidak pernah dikirim bersama ballot.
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
        bit_proofs.append({k: sc_hex(curve, v) for k, v in zip(("c0", "c1", "z0", "z1"), (c0, c1, z0, z1))})
    S1 = _sum(curve, [ct[0] for ct in cts])
    S2 = _sum(curve, [ct[1] for ct in cts])
    R = sum(rs) % curve.n
    sc, sz = zkp.cp_prove(curve, curve.G, S1, PK, curve.sub(S2, curve.G), R, "sum", ctx)   # total suara = 1
    body = {
        "election_id": election_id,
        "voter_id": voter_id,
        "cts": [{"c1": pt_hex(curve, a), "c2": pt_hex(curve, b)} for a, b in cts],
        "bit_proofs": bit_proofs,
        "sum_proof": {"c": sc_hex(curve, sc), "z": sc_hex(curve, sz)},
    }
    return body, {"votes": list(votes), "rs": rs}


def sign_ballot(curve, voter_d: int, body: dict) -> dict:
    """Tanda tangan ECDSA pemilih atas seluruh isi ballot (tanpa field 'sig')."""
    out = {k: v for k, v in body.items() if k != "sig"}
    r_, s_ = ecdsa.sign(curve, voter_d, MSG_PREFIX + canon(out))
    out["sig"] = {"r": sc_hex(curve, r_), "s": sc_hex(curve, s_)}
    return out


def build_ballot(curve, voter_id: str, voter_d: int, election_id: str, PK, n_cand: int,
                 choice: int = None, votes: Sequence[int] = None) -> dict:
    """Bangun surat suara terenkripsi + bukti + tanda tangan."""
    body, _secret = encrypt_ballot(curve, voter_id, election_id, PK, n_cand, choice, votes)
    return sign_ballot(curve, voter_d, body)


BALLOT_KEYS = ("election_id", "voter_id", "cts", "bit_proofs", "sum_proof", "sig")


def _exact_keys(obj, keys) -> bool:
    return isinstance(obj, dict) and sorted(obj) == sorted(keys)


def _require_keys(obj, keys, what: str):
    if not _exact_keys(obj, keys):
        raise ValueError(f"struktur {what} tidak sesuai")


def verify_ballot(curve, PK, election_id: str, n_cand: int, voter_pub, ballot: dict) -> list:
    """Verifikasi publik sebuah surat suara. Kembalikan ciphertext; raise BallotRejected jika cacat.

    Struktur diperiksa ketat (tidak ada field tambahan) karena ballot bisa datang dari browser."""
    try:
        if not _exact_keys(ballot, BALLOT_KEYS):
            raise BallotRejected("struktur surat suara tidak sesuai")
        if ballot["election_id"] != election_id:
            raise BallotRejected("id pemilihan tidak cocok")
        vid = ballot["voter_id"]
        if not isinstance(vid, str):
            raise ValueError("voter_id harus string")
        body = {k: v for k, v in ballot.items() if k != "sig"}
        _require_keys(ballot["sig"], ("r", "s"), "tanda tangan")
        sig = (sc_from_hex(curve, ballot["sig"]["r"]), sc_from_hex(curve, ballot["sig"]["s"]))
        if not ecdsa.verify(curve, voter_pub, MSG_PREFIX + canon(body), sig):
            raise BallotRejected("tanda tangan ECDSA tidak valid")
        if not isinstance(ballot["cts"], list) or not isinstance(ballot["bit_proofs"], list):
            raise BallotRejected("struktur surat suara tidak sesuai")
        cts = []
        for x in ballot["cts"]:
            _require_keys(x, ("c1", "c2"), "ciphertext")
            cts.append((_pt_nonzero(curve, x["c1"]), _pt_nonzero(curve, x["c2"])))
        if len(cts) != n_cand or len(ballot["bit_proofs"]) != n_cand:
            raise BallotRejected("jumlah ciphertext tidak sesuai jumlah kandidat")
        ctx = ballot_ctx(election_id, vid)
        for j, (ct, bp) in enumerate(zip(cts, ballot["bit_proofs"])):
            _require_keys(bp, ("c0", "c1", "z0", "z1"), "bukti")
            proof = tuple(sc_from_hex(curve, bp[k]) for k in ("c0", "c1", "z0", "z1"))
            if not zkp.bit_verify(curve, PK, ct, proof, ctx):
                raise BallotRejected(f"bukti zero-knowledge 0/1 untuk kandidat #{j + 1} tidak valid")
        S1 = _sum(curve, [ct[0] for ct in cts])
        S2 = _sum(curve, [ct[1] for ct in cts])
        _require_keys(ballot["sum_proof"], ("c", "z"), "bukti jumlah")
        sp = (sc_from_hex(curve, ballot["sum_proof"]["c"]), sc_from_hex(curve, ballot["sum_proof"]["z"]))
        if not zkp.cp_verify(curve, curve.G, S1, PK, curve.sub(S2, curve.G), sp, "sum", ctx):
            raise BallotRejected("bukti 'tepat satu suara' tidak valid")
        return cts
    except BallotRejected:
        raise
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        raise BallotRejected(f"format surat suara rusak ({e.__class__.__name__}: {e})")


class Voter:
    def __init__(self, curve, voter_id: str):
        self.curve, self.id = curve, voter_id
        self.d = curve.random_scalar()
        self.pub = curve.mul(self.d, curve.G)

    def cast(self, election: "Election", choice: int = None, votes: Sequence[int] = None) -> dict:
        return build_ballot(self.curve, self.id, self.d, election.election_id, election.PK,
                            len(election.candidates), choice=choice, votes=votes)


# ------------------------------------------------------------- papan (F5)
def genesis_hash(curve, election_id: str, PK, candidates: Sequence[str], server_pub) -> str:
    return hashlib.sha256(GENESIS_PREFIX + canon({
        "election_id": election_id,
        "pk": pt_hex(curve, PK),
        "candidates": list(candidates),
        "server_pub": pt_hex(curve, server_pub),
    })).hexdigest()


def entry_hash(prev: str, ballot: dict) -> str:
    return hashlib.sha256(bytes.fromhex(prev) + canon(ballot)).hexdigest()


def head_message(election_id: str, size: int, head: str) -> bytes:
    return HEAD_PREFIX + canon({"election_id": election_id, "size": size, "head": head})


def sign_head(curve, server_d: int, election_id: str, size: int, head: str) -> dict:
    r, s = ecdsa.sign(curve, server_d, head_message(election_id, size, head))
    return {"election_id": election_id, "size": size, "hash": head,
            "sig": {"r": sc_hex(curve, r), "s": sc_hex(curve, s)}}


def verify_head(curve, server_pub, election_id: str, signed: dict) -> bool:
    """Tanda tangan server atas (election_id, size, hash) sah?"""
    try:
        if signed["election_id"] != election_id:
            return False
        size, head = signed["size"], signed["hash"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return False
        sig = (sc_from_hex(curve, signed["sig"]["r"]), sc_from_hex(curve, signed["sig"]["s"]))
        return ecdsa.verify(curve, server_pub, head_message(election_id, size, head), sig)
    except (KeyError, TypeError, ValueError):
        return False


def check_receipt(curve, server_pub, election_id: str, board: Sequence[dict], receipt: dict):
    """Pemilih/pihak ketiga: apakah receipt bertanda tangan server dan entrinya masih ada di papan?

    Kembalikan (ok, alasan). Karena entri berantai hash, cocoknya hash pada posisi `size`
    juga menjamin semua entri sebelumnya tidak berubah sejak receipt dibuat.
    """
    if not verify_head(curve, server_pub, election_id, receipt):
        return False, "tanda tangan server pada receipt tidak sah"
    size = receipt["size"]
    if size < 1 or size > len(board) or board[size - 1].get("hash") != receipt["hash"]:
        return False, (f"entri #{size} dengan hash {str(receipt['hash'])[:16]}... tidak ada di papan "
                       "(suara dihapus atau papan dibangun ulang)")
    return True, f"entri #{size} ada di papan dan bertanda tangan server"


# ------------------------------------------------------------------ tally
def board_ciphertexts(curve, board: Sequence[dict]) -> List[list]:
    return [[(_pt_nonzero(curve, x["c1"]), _pt_nonzero(curve, x["c2"])) for x in e["ballot"]["cts"]] for e in board]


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
            proof = (sc_from_hex(curve, item["proof"]["c"]), sc_from_hex(curve, item["proof"]["z"]))
            if not zkp.cp_verify(curve, curve.G, trustee_pks[tid], T1, D, proof, "pdec",
                                 partial_ctx(election_id, tid, j)):
                raise ValueError(f"bukti dekripsi parsial {tid} (kandidat #{j + 1}) tidak valid")
            acc = curve.add(acc, D)
        m = dlog.bsgs(curve, curve.sub(T2, acc), bound)       # T2 - sum(D_i) = (jumlah suara) * G
        if m is None:
            raise ValueError("hasil tally di luar rentang yang mungkin")
        counts.append(m)
    return counts


# ------------------------------------------------------------------ pemilihan
def duplicate_c1(ballot: dict, seen: set) -> bool:
    """True jika ada C1 di ballot ini yang sudah muncul (di papan atau di ballot itu sendiri)."""
    c1s = [x["c1"] for x in ballot["cts"]]
    return len(set(c1s)) != len(c1s) or any(c in seen for c in c1s)


class Election:
    def __init__(self, curve, election_id: str, candidates: Sequence[str],
                 trustee_publics: Sequence[dict], registry: Dict[str, tuple],
                 check_duplicate_c1: bool = True, min_ballots: int = MIN_BALLOTS_FOR_TALLY,
                 server_d: int = None):
        """check_duplicate_c1: lapis kedua anti-penyalinan (F2). Hanya dimatikan di tes untuk
        membuktikan bahwa pengikatan voter_id di bukti ZK sudah cukup menolak salinan.
        min_ballots: jumlah surat suara minimal sebelum tally boleh dijalankan (F3).
        server_d: kunci privat ECDSA server untuk menandatangani kepala rantai (F5); dibuat acak bila None."""
        if min_ballots < 0:
            raise ValueError("min_ballots tidak boleh negatif")
        self.curve, self.election_id, self.candidates = curve, election_id, list(candidates)
        self.min_ballots = min_ballots
        self.check_duplicate_c1 = check_duplicate_c1
        self.seen_c1: set = set()
        self.trustee_publics = list(trustee_publics)
        self.trustee_pks, self.PK = verify_trustees(curve, election_id, trustee_publics)
        self.registry = dict(registry)           # voter_id -> kunci publik ECDSA
        self.voted = set()
        self.server_d = server_d if server_d is not None else curve.random_scalar()
        self.server_pub = curve.mul(self.server_d, curve.G)
        self.board: List[dict] = []              # papan pengumuman (append-only, berantai hash)
        self.genesis = genesis_hash(curve, election_id, self.PK, self.candidates, self.server_pub)
        self.prev_hash = self.genesis
        self.head = sign_head(curve, self.server_d, election_id, 0, self.genesis)
        self.result = None

    def submit(self, ballot: dict) -> dict:
        """Server memeriksa surat suara. Kembalikan receipt bertanda tangan atau raise BallotRejected.

        receipt = {"election_id", "size", "hash", "sig"}; receipt["hash"] = hash entri papan."""
        vid = ballot.get("voter_id") if isinstance(ballot, dict) else None
        if not isinstance(vid, str) or vid not in self.registry:
            raise BallotRejected("pemilih tidak terdaftar")
        if vid in self.voted:
            raise BallotRejected("pemilih sudah memberikan suara (double voting)")
        verify_ballot(self.curve, self.PK, self.election_id, len(self.candidates), self.registry[vid], ballot)
        if self.check_duplicate_c1 and duplicate_c1(ballot, self.seen_c1):
            raise BallotRejected("ciphertext ganda: C1 sudah ada di papan (surat suara disalin)")
        self.seen_c1.update(x["c1"] for x in ballot["cts"])
        h = entry_hash(self.prev_hash, ballot)
        self.board.append({"ballot": ballot, "prev": self.prev_hash, "hash": h})
        self.prev_hash = h
        self.voted.add(vid)
        self.head = sign_head(self.curve, self.server_d, self.election_id, len(self.board), h)
        return dict(self.head)

    def aggregate(self):
        return aggregate(self.curve, board_ciphertexts(self.curve, self.board), len(self.candidates))

    def check_tally_allowed(self):
        """Raise TallyRefused bila surat suara belum mencapai ambang minimal."""
        if len(self.board) < self.min_ballots:
            raise TallyRefused(
                f"tally ditolak: baru {len(self.board)} surat suara, minimal {self.min_ballots} "
                "agar hasil tidak membuka pilihan individu")

    def finish(self, trustees: Sequence[Trustee]) -> List[int]:
        """Tutup pemilihan: semua trustee memberi dekripsi parsial, hasil dihitung dan diverifikasi."""
        self.check_tally_allowed()
        T = self.aggregate()
        return self.publish([{"trustee": t.id, "items": t.partial_decrypt(T)} for t in trustees])

    def publish(self, partials: Sequence[dict]) -> List[int]:
        """Gabungkan dekripsi parsial (mis. dari trustee.py yang terpisah), verifikasi, umumkan hasil."""
        self.check_tally_allowed()
        counts = combine_tally(self.curve, self.aggregate(), self.trustee_pks, partials, self.election_id,
                               len(self.board))
        self.result = {"counts": counts, "partials": list(partials)}
        return counts

    def export(self) -> dict:
        return {
            "curve": "P-256",
            "election_id": self.election_id,
            "candidates": self.candidates,
            "trustees": self.trustee_publics,
            "voters": {vid: pt_hex(self.curve, pub) for vid, pub in self.registry.items()},
            "server_pub": pt_hex(self.curve, self.server_pub),
            "genesis": self.genesis,
            "board": self.board,
            "head": self.head,
            "result": self.result,
        }
