import http.cookiejar
import json
import re
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from ecc import P256
from evoting.audit import audit
from evoting.election import build_ballot, pt_from_hex, pt_hex
from webapp import DemoElection, WebRequestError, create_handler

ROOT = Path(__file__).resolve().parent.parent


class Browser:
    """Simulasi browser pemilih (padanan docs/evoting.js): kunci privat hanya ada di sini."""

    def __init__(self, username):
        self.username = username
        self.d = P256.random_scalar()
        self.pub_hex = pt_hex(P256, P256.mul(self.d, P256.G))

    def ballot(self, params, choice):
        PK = pt_from_hex(P256, params["pk"])
        return build_ballot(P256, self.username, self.d, params["election_id"], PK,
                            len(params["candidates"]), choice=choice)


class TestDemoElection(unittest.TestCase):
    def setUp(self):
        self.demo = DemoElection(voter_count=2, trustee_count=1, min_ballots=1)

    def login_voter(self, username="pemilih-01"):
        session = self.demo.login(username, "suara2026")
        browser = Browser(username)
        self.demo.bind_key(session, browser.pub_hex)
        return session, browser

    def vote(self, session, browser, choice):
        return self.demo.cast_vote(session, {"ballot": browser.ballot(self.demo.params(), choice)})

    def test_password_login_and_role_permissions(self):
        with self.assertRaises(WebRequestError) as invalid_login:
            self.demo.login("pemilih-01", "salah")
        self.assertEqual(invalid_login.exception.status, 401)

        voter_session = self.demo.login("pemilih-01", "suara2026")
        state = self.demo.state(voter_session)
        self.assertEqual(state["current_user"], {"id": "pemilih-01", "role": "voter"})
        self.assertFalse(state["has_key"])
        with self.assertRaises(WebRequestError) as denied_close:
            self.demo.close(voter_session)
        self.assertEqual(denied_close.exception.status, 403)

        admin_session = self.demo.login("panitia", "panitia2026")
        self.assertEqual(self.demo.state(admin_session)["current_user"]["role"], "admin")
        with self.assertRaises(WebRequestError) as admin_key:
            self.demo.bind_key(admin_session, Browser("panitia").pub_hex)
        self.assertEqual(admin_key.exception.status, 403)
        self.demo.logout(voter_session)
        with self.assertRaises(WebRequestError) as logged_out:
            self.demo.cast_vote(voter_session, {"ballot": {"voter_id": "pemilih-01"}})
        self.assertEqual(logged_out.exception.status, 401)

    def test_key_binding_once_and_validated(self):
        session = self.demo.login("pemilih-01", "suara2026")
        with self.assertRaises(WebRequestError) as bad_key:
            self.demo.bind_key(session, "04" + "00" * 64)          # bukan titik pada kurva
        self.assertEqual(bad_key.exception.status, 400)
        browser = Browser("pemilih-01")
        state = self.demo.bind_key(session, browser.pub_hex)
        self.assertTrue(state["has_key"])
        self.assertEqual(state["public_key"], browser.pub_hex)
        with self.assertRaises(WebRequestError) as rebind:
            self.demo.bind_key(session, Browser("pemilih-01").pub_hex)
        self.assertEqual(rebind.exception.status, 409)
        # kunci boleh diikat setelah suara pertama masuk (pemilih-02 login belakangan)
        self.vote(session, browser, 0)
        late_session, late_browser = self.login_voter("pemilih-02")
        self.vote(late_session, late_browser, 1)
        self.assertEqual(self.demo.state()["ballots_cast"], 2)

    def test_browser_ballot_hides_choice_until_tally(self):
        session, browser = self.login_voter()
        receipt = self.vote(session, browser, 1)

        state = self.demo.state(session)
        self.assertEqual(len(receipt["hash"]), 64)
        self.assertEqual(receipt["size"], 1)
        self.assertEqual(state["ballots_cast"], 1)
        self.assertEqual(state["status"], "open")
        self.assertTrue(state["has_voted"])
        self.assertIsNone(state["results"])
        self.assertEqual(state["receipts"], [receipt["hash"]])

    def test_plain_choice_and_foreign_ballots_rejected(self):
        session, browser = self.login_voter()
        for payload in ({"choice": 1}, {"choice": 1, "ballot": browser.ballot(self.demo.params(), 1)}, {}):
            with self.assertRaises(WebRequestError) as plain:
                self.demo.cast_vote(session, payload)
            self.assertEqual(plain.exception.status, 400)
        other = Browser("pemilih-02")
        with self.assertRaises(WebRequestError) as foreign:
            self.demo.cast_vote(session, {"ballot": other.ballot(self.demo.params(), 0)})
        self.assertEqual(foreign.exception.status, 403)
        forged = Browser("pemilih-01").ballot(self.demo.params(), 0)     # kunci berbeda dari yang terdaftar
        with self.assertRaises(WebRequestError) as bad_sig:
            self.demo.cast_vote(session, {"ballot": forged})
        self.assertEqual(bad_sig.exception.status, 400)
        self.assertIn("tanda tangan", str(bad_sig.exception))
        self.assertEqual(self.demo.state()["ballots_cast"], 0)

    def test_self_registration_requires_public_key(self):
        browser = Browser("pemilih-baru")
        with self.assertRaises(WebRequestError) as no_key:
            self.demo.register("pemilih-baru", "rahasia123", "rahasia123")
        self.assertEqual(no_key.exception.status, 400)
        session = self.demo.register("pemilih-baru", "rahasia123", "rahasia123", browser.pub_hex)
        state = self.demo.state(session)
        self.assertEqual(state["eligible_voters"], 3)
        self.assertEqual(state["current_user"], {"id": "pemilih-baru", "role": "voter"})
        self.assertTrue(state["has_key"])
        self.assertTrue(state["registration_open"])
        self.demo.logout(session)
        session = self.demo.login("pemilih-baru", "rahasia123")

        with self.assertRaises(WebRequestError):
            self.demo.register("pemilih-baru", "rahasia123", "rahasia123", browser.pub_hex)
        with self.assertRaises(WebRequestError):
            self.demo.register("akun-lain", "pendek", "pendek", browser.pub_hex)

        self.vote(session, browser, 0)
        with self.assertRaises(WebRequestError) as registration_closed:
            self.demo.register("akun-lain", "rahasia123", "rahasia123", Browser("akun-lain").pub_hex)
        self.assertEqual(registration_closed.exception.status, 409)

    def test_rejects_duplicate_votes(self):
        session, browser = self.login_voter()
        self.vote(session, browser, 0)
        with self.assertRaises(WebRequestError) as twice:
            self.vote(session, browser, 1)
        self.assertEqual(twice.exception.status, 409)
        with self.assertRaises(WebRequestError):
            self.demo.cast_vote(None, {"ballot": browser.ballot(self.demo.params(), 0)})

    def test_admin_closes_election_and_publishes_auditable_tally(self):
        session, browser = self.login_voter()
        receipt = self.vote(session, browser, 2)
        admin_session = self.demo.login("panitia", "panitia2026")

        state = self.demo.close(admin_session)

        self.assertEqual(state["status"], "closed")
        self.assertEqual(state["results"][2]["votes"], 1)
        self.assertTrue(state["audit_ok"])
        board = self.demo.board()
        self.assertEqual(board["result"]["counts"], [0, 0, 1])
        self.assertTrue(audit(board, [receipt]).ok)
        with self.assertRaises(WebRequestError):
            self.demo.bind_key(self.demo.login("pemilih-02", "suara2026"), Browser("pemilih-02").pub_hex)

    def test_close_refused_below_minimum_ballots(self):
        demo = DemoElection(voter_count=3, trustee_count=1, min_ballots=2)
        admin = demo.login("panitia", "panitia2026")
        self.assertEqual(demo.state(admin)["min_ballots"], 2)
        for i, username in enumerate(("pemilih-01", "pemilih-02")):
            session = demo.login(username, "suara2026")
            browser = Browser(username)
            demo.bind_key(session, browser.pub_hex)
            demo.cast_vote(session, {"ballot": browser.ballot(demo.params(), i)})
            if i == 0:
                with self.assertRaises(WebRequestError) as refused:
                    demo.close(admin)
                self.assertEqual(refused.exception.status, 409)
                self.assertIn("minimal 2", str(refused.exception))
                self.assertEqual(demo.state(admin)["status"], "open")
        self.assertEqual(demo.close(admin)["status"], "closed")


class TestServerNeverSeesSecrets(unittest.TestCase):
    """F1: 'grep CI' sederhana -- server tidak membuat atau menandatangani surat suara."""

    def test_webapp_source_has_no_client_crypto(self):
        source = (ROOT / "webapp.py").read_text(encoding="utf-8")
        for forbidden in (".cast(", "Voter(", "build_ballot", "encrypt_ballot", "sign_ballot", ".d ="):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertIsNone(re.search(r"payload\.get\(\"choice\"\)", source))


class TestLoginHTTP(unittest.TestCase):
    def setUp(self):
        self.demo = DemoElection(voter_count=2, trustee_count=1, min_ballots=1)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(self.demo))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def get(self, path):
        with self.client.open(self.base_url + path) as response:
            return response.status, json.loads(response.read())

    def post(self, path, payload):
        request = Request(
            self.base_url + path,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.client.open(request) as response:
            return response.status, json.loads(response.read())

    def test_homepage_serves_login_and_frontend_assets(self):
        with self.client.open(self.base_url + "/") as response:
            page = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertIn('id="login-form"', page)
            self.assertIn('id="register-form"', page)
            self.assertIn('href="./"', page)
            self.assertIn('href="app.css"', page)
            self.assertIn('src="ecc.js"', page)
            self.assertIn('src="evoting.js"', page)
            self.assertIn('src="simulation.js"', page)
            self.assertIn('src="app.js"', page)
            self.assertIn('id="peta-kode"', page)
            self.assertIn("evoting/election.py", page)
        with self.client.open(self.base_url + "/app.js") as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"/api/login", response.read())
        for script, marker in (("/ecc.js", b"mulAdd"), ("/evoting.js", b"encryptBallot"),
                               ("/simulation.js", b"LocalServer")):
            with self.client.open(self.base_url + script) as response:
                self.assertEqual(response.status, 200)
                self.assertIn("javascript", response.headers["Content-Type"])
                self.assertIn(marker, response.read())
        with self.client.open(self.base_url + "/app.css") as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"Georgia", response.read())

    def test_params_expose_only_public_values(self):
        status, params = self.get("/api/params")
        self.assertEqual(status, 200)
        self.assertEqual(params["election_id"], "FP-KRIPTO-2026")
        self.assertEqual(params["curve"]["n"], format(P256.n, "064x"))
        self.assertEqual(pt_from_hex(P256, params["pk"]), self.demo.election.PK)
        self.assertEqual(len(params["trustees"]), 1)
        self.assertEqual(set(params["trustees"][0]), {"id", "pk", "pok"})      # tidak ada kunci privat

    def test_registration_creates_session_and_updates_voter_roll(self):
        status, response = self.post(
            "/api/register",
            {
                "username": "pemilih-baru",
                "password": "rahasia123",
                "confirmation": "rahasia123",
                "public_key": Browser("pemilih-baru").pub_hex,
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(response["state"]["current_user"], {
            "id": "pemilih-baru",
            "role": "voter",
        })
        self.assertEqual(response["state"]["eligible_voters"], 3)
        self.assertTrue(response["state"]["has_key"])
        self.assertTrue(response["state"]["registration_open"])

    def test_session_cookie_enforces_vote_and_admin_flows(self):
        _, login = self.post(
            "/api/login",
            {"username": "pemilih-01", "password": "suara2026"},
        )
        self.assertEqual(login["state"]["current_user"]["role"], "voter")
        browser = Browser("pemilih-01")
        _, state = self.post("/api/voter-key", {"public_key": browser.pub_hex})
        self.assertTrue(state["has_key"])

        with self.assertRaises(HTTPError) as plain_choice:
            self.post("/api/vote", {"choice": 1})
        self.assertEqual(plain_choice.exception.code, 400)

        _, params = self.get("/api/params")
        status, vote = self.post("/api/vote", {"ballot": browser.ballot(params, 1)})
        self.assertEqual(status, 201)
        self.assertEqual(vote["state"]["ballots_cast"], 1)
        self.assertEqual(vote["receipt"]["size"], 1)
        self.post("/api/logout", {})

        with self.assertRaises(HTTPError) as unauthenticated_vote:
            self.post("/api/vote", {"ballot": browser.ballot(params, 0)})
        self.assertEqual(unauthenticated_vote.exception.code, 401)

        self.post(
            "/api/login",
            {"username": "panitia", "password": "panitia2026"},
        )
        _, tally = self.post("/api/close", {})
        self.assertEqual(tally["status"], "closed")
        self.assertTrue(tally["audit_ok"])
        self.assertEqual(tally["results"][1]["votes"], 1)
        _, board = self.get("/api/board")
        self.assertTrue(audit(board, [vote["receipt"]]).ok)


if __name__ == "__main__":
    unittest.main()
