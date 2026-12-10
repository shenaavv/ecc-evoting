import random
import secrets
import unittest

from ecc import P256, toy_curve_11, toy_curve_5, koblitz_curve_751
from ecc import dlog, ecdh, ecdsa, zkp
from ecc.curves import sqrt_mod
from ecc.elgamal import (ECElGamal, ALPHABET_36, encrypt_symbols, decrypt_symbols, koblitz_encode,
                         koblitz_decode, text_to_symbols, symbols_to_text)

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False


class TestCurveArithmetic(unittest.TestCase):
    def test_p256_parameters(self):
        c = P256
        self.assertTrue(c.is_on_curve(c.G))
        self.assertIsNone(c.mul(c.n, c.G))
        self.assertEqual(c.mul(c.n + 1, c.G), c.G)

    def test_p256_known_2G(self):
        x, y = P256.double(P256.G)
        self.assertEqual(x, 0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978)
        self.assertEqual(y, 0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1)

    def test_group_laws(self):
        c = P256
        a, b = c.random_scalar(), c.random_scalar()
        A, B = c.mul(a, c.G), c.mul(b, c.G)
        self.assertEqual(c.add(A, B), c.mul((a + b) % c.n, c.G))
        self.assertEqual(c.add(A, B), c.add(B, A))                   # komutatif
        self.assertEqual(c.mul(b, A), c.mul(a, B))                   # dasar ECDH
        self.assertIsNone(c.add(A, c.neg(A)))                        # invers
        self.assertEqual(c.add(A, None), A)                          # elemen netral
        self.assertEqual(c.mul_add(a, c.G, b, A), c.add(A, c.mul(b, A)))

    def test_montgomery_ladder_matches_double_and_add(self):
        c = P256
        for k in [0, 1, 2, 3, c.n - 1, c.n, c.n + 5, -7] + [c.random_scalar() for _ in range(5)]:
            self.assertEqual(c.mul_ladder(k, c.G), c.mul(k, c.G), k)
        t = toy_curve_11()
        self.assertEqual([t.mul_ladder(k, (2, 4)) for k in range(1, 14)], [t.mul(k, (2, 4)) for k in range(1, 14)])

    def test_slide_table_kP_mod11(self):
        c = toy_curve_11()
        self.assertEqual(c.n, 13)
        expected = [(2, 4), (5, 9), (8, 8), (10, 9), (3, 5), (7, 2), (7, 9), (3, 6), (10, 2), (8, 3), (5, 2), (2, 7), None]
        self.assertEqual([c.mul(k, (2, 4)) for k in range(1, 14)], expected)

    def test_slide_points_mod11(self):
        pts = set(toy_curve_11().all_points())
        self.assertEqual(pts, {(2, 4), (2, 7), (3, 5), (3, 6), (5, 2), (5, 9), (7, 2), (7, 9), (8, 3), (8, 8), (10, 2), (10, 9)})

    def test_slide_add_and_double(self):
        c = toy_curve_11()
        self.assertEqual(c.add((2, 4), (5, 9)), (8, 8))
        self.assertEqual(c.double((2, 4)), (5, 9))

    def test_sqrt_mod_tonelli_shanks(self):
        for p in (5, 13, 17, 41, 751, 10009):
            for a in range(1, 30):
                r = sqrt_mod(a, p)
                if r is not None:
                    self.assertEqual(r * r % p, a % p)

    def test_point_encoding_and_validation(self):
        c = P256
        P = c.mul(12345, c.G)
        self.assertEqual(c.decode_point(c.encode_point(P)), P)
        self.assertIsNone(c.decode_point(c.encode_point(None)))
        bad = bytearray(c.encode_point(P))
        bad[-1] ^= 1
        with self.assertRaises(ValueError):
            c.decode_point(bytes(bad))
        self.assertFalse(c.is_valid_public((1, 1)))
        self.assertFalse(c.is_valid_public(None))


class TestECDH(unittest.TestCase):
    def test_slide39_toy_example(self):
        c = toy_curve_5()
        B = (0, 1)
        PA, PB = c.mul(2, B), c.mul(3, B)
        self.assertEqual(PA, (1, 3))
        self.assertEqual(PB, (3, 3))
        self.assertEqual(c.mul(2, PB), (0, 4))
        self.assertEqual(c.mul(3, PA), (0, 4))

    def test_shared_secret_and_channel(self):
        c = P256
        a, A = ecdh.generate_keypair(c)
        b, B = ecdh.generate_keypair(c)
        self.assertEqual(ecdh.shared_secret(c, a, B), ecdh.shared_secret(c, b, A))
        ea, ma = ecdh.derive_session_keys(c, a, A, B, b"ctx")
        eb, mb = ecdh.derive_session_keys(c, b, B, A, b"ctx")
        self.assertEqual((ea, ma), (eb, mb))
        alice, bob = ecdh.SecureChannel(ea, ma), ecdh.SecureChannel(eb, mb)
        msg = b"pesan rahasia " * 10
        self.assertEqual(bob.open(alice.seal(msg)), msg)
        blob = bytearray(alice.seal(msg))
        blob[17] ^= 1
        with self.assertRaises(ValueError):
            bob.open(bytes(blob))

    def test_rejects_invalid_public_key(self):
        a, _ = ecdh.generate_keypair(P256)
        with self.assertRaises(ValueError):
            ecdh.shared_secret(P256, a, (3, 4))

    def test_hkdf_rfc5869_vector(self):
        # RFC 5869 Test Case 1
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = ecdh.hkdf(ikm, salt, info, 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")


class TestECDSA(unittest.TestCase):
    def test_sign_verify(self):
        c = P256
        d, Q = ecdh.generate_keypair(c)
        sig = ecdsa.sign(c, d, b"halo")
        self.assertTrue(ecdsa.verify(c, Q, b"halo", sig))
        self.assertFalse(ecdsa.verify(c, Q, b"halo!", sig))
        self.assertFalse(ecdsa.verify(c, Q, b"halo", (sig[0], (sig[1] + 1) % c.n)))
        self.assertFalse(ecdsa.verify(c, ecdh.generate_keypair(c)[1], b"halo", sig))
        self.assertFalse(ecdsa.verify(c, Q, b"halo", (0, 1)))

    def test_nonce_reuse_recovers_private_key(self):
        c = P256
        d, _ = ecdh.generate_keypair(c)
        k = c.random_scalar()
        m1, m2 = b"pesan satu", b"pesan dua"
        (r1, s1), (r2, s2) = ecdsa.sign(c, d, m1, k=k), ecdsa.sign(c, d, m2, k=k)
        self.assertEqual(r1, r2)
        z1, z2 = ecdsa.message_to_int(c, m1), ecdsa.message_to_int(c, m2)
        k_rec = (z1 - z2) * pow(s1 - s2, -1, c.n) % c.n
        d_rec = (s1 * k_rec - z1) * pow(r1, -1, c.n) % c.n
        self.assertEqual(d_rec, d)

    @unittest.skipUnless(HAVE_CRYPTO, "library 'cryptography' tidak terpasang (opsional)")
    def test_interop_with_openssl(self):
        c = P256
        d = c.random_scalar()
        priv = ec.derive_private_key(d, ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        Q = c.mul(d, c.G)
        self.assertEqual((nums.x, nums.y), Q)                       # kunci publik sama
        msg = b"interoperabilitas ECDSA"
        r, s = ecdsa.sign(c, d, msg)                               # tanda tangan kita -> diverifikasi OpenSSL
        priv.public_key().verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
        sig2 = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))   # tanda tangan OpenSSL -> kita
        self.assertTrue(ecdsa.verify(c, Q, msg, sig2))


class TestElGamal(unittest.TestCase):
    def test_slide45_koblitz_example(self):
        c = koblitz_curve_751()
        self.assertEqual(c.n, 727)
        m = ALPHABET_36.index("B")
        self.assertEqual(m, 11)
        self.assertEqual(koblitz_encode(c, m, 20), (224, 248))
        self.assertEqual(koblitz_decode((224, 248), 20), 11)

    def test_text_roundtrip_toy(self):
        c = koblitz_curve_751()
        eg = ECElGamal(c)
        d, Q = eg.keygen()
        text = "KRIPTOGRAFI2026ECC"
        out = symbols_to_text(decrypt_symbols(eg, d, encrypt_symbols(eg, Q, text_to_symbols(text), 20), 20))
        self.assertEqual(out, text)

    def test_bytes_roundtrip_p256(self):
        eg = ECElGamal(P256)
        d, Q = eg.keygen()
        data = "Halo ECC!".encode()
        cts = encrypt_symbols(eg, Q, list(data), 64)
        self.assertEqual(bytes(decrypt_symbols(eg, d, cts, 64)), data)

    def test_lifted_homomorphic_addition(self):
        eg = ECElGamal(P256)
        d, Q = eg.keygen()
        cts = [eg.encrypt_int(Q, m)[0] for m in (1, 0, 1, 1, 0)]
        total = cts[0]
        for ct in cts[1:]:
            total = eg.add(total, ct)
        self.assertEqual(eg.decrypt_int(d, total, 10), 3)


class TestDLog(unittest.TestCase):
    def test_bsgs_and_bruteforce(self):
        c = P256
        for bits in (8, 14, 20):
            k = secrets.randbits(bits) | 1
            Q = c.mul(k, c.G)
            self.assertEqual(dlog.bsgs(c, Q, 1 << bits), k)
        k = random.randrange(1, 3000)
        self.assertEqual(dlog.bruteforce(c, c.mul(k, c.G), 3000), k)
        self.assertEqual(dlog.bsgs(c, None, 5), 0)

    def test_toy_ecdlp(self):
        c = toy_curve_11()
        for k in range(1, 13):
            self.assertEqual(dlog.bruteforce(c, c.mul(k, c.G)), k)


class TestZKP(unittest.TestCase):
    def setUp(self):
        self.c = P256
        self.eg = ECElGamal(self.c)
        self.d, self.PK = self.eg.keygen()

    def test_schnorr(self):
        x = self.c.random_scalar()
        X = self.c.mul(x, self.c.G)
        p = zkp.schnorr_prove(self.c, x, X, "ctx")
        self.assertTrue(zkp.schnorr_verify(self.c, X, p, "ctx"))
        self.assertFalse(zkp.schnorr_verify(self.c, X, p, "ctx-lain"))

    def test_chaum_pedersen(self):
        c = self.c
        x = c.random_scalar()
        g2 = c.mul(c.random_scalar(), c.G)
        h1, h2 = c.mul(x, c.G), c.mul(x, g2)
        p = zkp.cp_prove(c, c.G, h1, g2, h2, x, "sum", ("e", "v"))
        self.assertTrue(zkp.cp_verify(c, c.G, h1, g2, h2, p, "sum", ("e", "v")))
        self.assertFalse(zkp.cp_verify(c, c.G, h1, g2, c.add(h2, c.G), p, "sum", ("e", "v")))
        # domain separation: bukti "sum" tidak sah sebagai bukti "pdec", dan konteks harus sama persis
        self.assertFalse(zkp.cp_verify(c, c.G, h1, g2, h2, p, "pdec", ("e", "v")))
        self.assertFalse(zkp.cp_verify(c, c.G, h1, g2, h2, p, "sum", ("e", "v2")))
        self.assertFalse(zkp.cp_verify(c, c.G, h1, g2, h2, p, "sum", ("e|v",)))
        with self.assertRaises(ValueError):
            zkp.cp_prove(c, c.G, h1, g2, h2, x, "cp", "t")             # tag tak dikenal

    def test_bit_proof_accepts_0_and_1(self):
        for m in (0, 1):
            ct, r = self.eg.encrypt_int(self.PK, m)
            proof = zkp.bit_prove(self.c, self.PK, ct, m, r, "ctx")
            self.assertTrue(zkp.bit_verify(self.c, self.PK, ct, proof, "ctx"))
            self.assertFalse(zkp.bit_verify(self.c, self.PK, ct, proof, "ctx-lain"))

    def test_bit_proof_rejects_other_values(self):
        for m in (2, 5, -1):
            ct, r = self.eg.encrypt_int(self.PK, m % self.c.n)
            for claim in (0, 1):
                proof = zkp.bit_prove(self.c, self.PK, ct, claim, r, "ctx")
                self.assertFalse(zkp.bit_verify(self.c, self.PK, ct, proof, "ctx"))


if __name__ == "__main__":
    unittest.main()
