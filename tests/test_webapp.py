import http.cookiejar
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from webapp import DemoElection, WebRequestError, create_handler


class TestDemoElection(unittest.TestCase):
    def setUp(self):
        self.demo = DemoElection(voter_count=2, trustee_count=1)

    def test_password_login_and_role_permissions(self):
        with self.assertRaises(WebRequestError) as invalid_login:
            self.demo.login("pemilih-01", "salah")
        self.assertEqual(invalid_login.exception.status, 401)

        voter_session = self.demo.login("pemilih-01", "suara2026")
        state = self.demo.state(voter_session)
        self.assertEqual(state["current_user"], {"id": "pemilih-01", "role": "voter"})
        with self.assertRaises(WebRequestError) as denied_close:
            self.demo.close(voter_session)
        self.assertEqual(denied_close.exception.status, 403)

        admin_session = self.demo.login("panitia", "panitia2026")
        self.assertEqual(self.demo.state(admin_session)["current_user"]["role"], "admin")
        self.demo.logout(voter_session)
        with self.assertRaises(WebRequestError) as logged_out:
            self.demo.cast_vote(voter_session, 0)
        self.assertEqual(logged_out.exception.status, 401)

    def test_authenticated_vote_hides_choice_until_tally(self):
        session = self.demo.login("pemilih-01", "suara2026")
        receipt = self.demo.cast_vote(session, 1)

        state = self.demo.state(session)
        self.assertEqual(len(receipt), 64)
        self.assertEqual(state["ballots_cast"], 1)
        self.assertEqual(state["status"], "open")
        self.assertTrue(state["has_voted"])
        self.assertIsNone(state["results"])
        self.assertEqual(state["receipts"], [receipt])

    def test_self_registration_adds_voter_and_closes_after_first_ballot(self):
        session = self.demo.register("pemilih-baru", "rahasia123", "rahasia123")
        state = self.demo.state(session)
        self.assertEqual(state["eligible_voters"], 3)
        self.assertEqual(state["current_user"], {"id": "pemilih-baru", "role": "voter"})
        self.assertTrue(state["registration_open"])
        self.demo.logout(session)
        session = self.demo.login("pemilih-baru", "rahasia123")

        with self.assertRaises(WebRequestError):
            self.demo.register("pemilih-baru", "rahasia123", "rahasia123")
        with self.assertRaises(WebRequestError):
            self.demo.register("akun-lain", "pendek", "pendek")

        self.demo.cast_vote(session, 0)
        with self.assertRaises(WebRequestError) as registration_closed:
            self.demo.register("akun-lain", "rahasia123", "rahasia123")
        self.assertEqual(registration_closed.exception.status, 409)

    def test_rejects_duplicate_and_invalid_votes(self):
        session = self.demo.login("pemilih-01", "suara2026")
        with self.assertRaises(WebRequestError):
            self.demo.cast_vote(session, -1)
        self.demo.cast_vote(session, 0)
        with self.assertRaises(WebRequestError):
            self.demo.cast_vote(session, 1)
        with self.assertRaises(WebRequestError):
            self.demo.cast_vote(None, 0)

    def test_admin_closes_election_and_publishes_auditable_tally(self):
        voter_session = self.demo.login("pemilih-01", "suara2026")
        self.demo.cast_vote(voter_session, 2)
        admin_session = self.demo.login("panitia", "panitia2026")

        state = self.demo.close(admin_session)

        self.assertEqual(state["status"], "closed")
        self.assertEqual(state["results"][2]["votes"], 1)
        self.assertTrue(state["audit_ok"])
        self.assertEqual(self.demo.board()["result"]["counts"], [0, 0, 1])
        with self.assertRaises(WebRequestError):
            self.demo.cast_vote(self.demo.login("pemilih-02", "suara2026"), 0)


class TestLoginHTTP(unittest.TestCase):
    def setUp(self):
        self.demo = DemoElection(voter_count=2, trustee_count=1)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(self.demo))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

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
            self.assertIn('src="app.js"', page)
            self.assertIn('id="peta-kode"', page)
            self.assertIn("evoting/election.py", page)
            self.assertIn("GitHub Pages hanya menjalankan simulasi browser.", page)
        with self.client.open(self.base_url + "/app.js") as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"/api/login", response.read())
        with self.client.open(self.base_url + "/app.css") as response:
            self.assertEqual(response.status, 200)
            self.assertIn(b"Georgia", response.read())

    def test_registration_creates_session_and_updates_voter_roll(self):
        status, response = self.post(
            "/api/register",
            {
                "username": "pemilih-baru",
                "password": "rahasia123",
                "confirmation": "rahasia123",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(response["state"]["current_user"], {
            "id": "pemilih-baru",
            "role": "voter",
        })
        self.assertEqual(response["state"]["eligible_voters"], 3)
        self.assertTrue(response["state"]["registration_open"])

    def test_session_cookie_enforces_vote_and_admin_flows(self):
        _, login = self.post(
            "/api/login",
            {"username": "pemilih-01", "password": "suara2026"},
        )
        self.assertEqual(login["state"]["current_user"]["role"], "voter")

        status, vote = self.post("/api/vote", {"choice": 1})
        self.assertEqual(status, 201)
        self.assertEqual(vote["state"]["ballots_cast"], 1)
        self.post("/api/logout", {})

        with self.assertRaises(HTTPError) as unauthenticated_vote:
            self.post("/api/vote", {"choice": 0})
        self.assertEqual(unauthenticated_vote.exception.code, 401)

        self.post(
            "/api/login",
            {"username": "panitia", "password": "panitia2026"},
        )
        _, tally = self.post("/api/close", {})
        self.assertEqual(tally["status"], "closed")
        self.assertTrue(tally["audit_ok"])
        self.assertEqual(tally["results"][1]["votes"], 1)


if __name__ == "__main__":
    unittest.main()
