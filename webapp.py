#!/usr/bin/env python3
"""Local web interface for the educational ECC e-voting prototype."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ecc import P256
from evoting.audit import audit
from evoting.election import BallotRejected, Election, Trustee, Voter

ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
ELECTION_ID = "FP-KRIPTO-2026"
DEFAULT_CANDIDATES = ("Andi", "Budi", "Citra")
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_HASH_ROUNDS = 180_000
DEMO_VOTER_PASSWORD = "suara2026"
DEMO_ADMIN_USERNAME = "panitia"
DEMO_ADMIN_PASSWORD = "panitia2026"


def _password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ROUNDS,
    )


class WebRequestError(Exception):
    def __init__(self, message: str, status: HTTPStatus):
        super().__init__(message)
        self.status = status


class DemoElection:
    """In-memory election state for a single local demonstration."""

    def __init__(
        self,
        candidates: tuple[str, ...] = DEFAULT_CANDIDATES,
        voter_count: int = 8,
        trustee_count: int = 3,
    ):
        self._lock = threading.RLock()
        self.candidates = list(candidates)
        self.voters = [Voter(P256, f"pemilih-{i + 1:02d}") for i in range(voter_count)]
        self.voter_by_id = {voter.id: voter for voter in self.voters}
        self._credentials: dict[str, tuple[bytes, bytes, str]] = {}
        for voter_id in self.voter_by_id:
            salt = secrets.token_bytes(16)
            self._credentials[voter_id] = (
                salt,
                _password_digest(DEMO_VOTER_PASSWORD, salt),
                "voter",
            )
        admin_salt = secrets.token_bytes(16)
        self._credentials[DEMO_ADMIN_USERNAME] = (
            admin_salt,
            _password_digest(DEMO_ADMIN_PASSWORD, admin_salt),
            "admin",
        )
        self._dummy_salt = secrets.token_bytes(16)
        self._sessions: dict[str, tuple[str, float]] = {}
        self.trustees = [
            Trustee(P256, ELECTION_ID, f"trustee-{i + 1}") for i in range(trustee_count)
        ]
        registry = {voter_id: voter.pub for voter_id, voter in self.voter_by_id.items()}
        self.election = Election(
            P256,
            ELECTION_ID,
            self.candidates,
            [trustee.public() for trustee in self.trustees],
            registry,
        )

    def login(self, username: Any, password: Any) -> str:
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or len(username) > 64
            or len(password) > 128
        ):
            raise WebRequestError("Nama akun atau kata sandi tidak valid.", HTTPStatus.UNAUTHORIZED)

        credentials = self._credentials.get(username)
        salt, expected, _role = credentials or (
            self._dummy_salt,
            b"",
            "",
        )
        actual = _password_digest(password, salt)
        if credentials is None or not hmac.compare_digest(actual, expected):
            raise WebRequestError("Nama akun atau kata sandi salah.", HTTPStatus.UNAUTHORIZED)

        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[token] = (username, time.monotonic() + SESSION_TTL_SECONDS)
        return token

    def register(self, username: Any, password: Any, confirmation: Any) -> str:
        if not isinstance(username, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{3,24}", username):
            raise WebRequestError(
                "Nama akun harus 3–24 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.",
                HTTPStatus.BAD_REQUEST,
            )
        if (
            not isinstance(password, str)
            or not isinstance(confirmation, str)
            or len(password) < 8
            or len(password) > 128
        ):
            raise WebRequestError(
                "Kata sandi harus terdiri dari 8–128 karakter.",
                HTTPStatus.BAD_REQUEST,
            )
        if not hmac.compare_digest(password, confirmation):
            raise WebRequestError("Konfirmasi kata sandi tidak cocok.", HTTPStatus.BAD_REQUEST)

        username = username.lower()
        salt = secrets.token_bytes(16)
        digest = _password_digest(password, salt)
        with self._lock:
            if self.election.result is not None or self.election.board:
                raise WebRequestError(
                    "Pendaftaran ditutup setelah suara pertama masuk.",
                    HTTPStatus.CONFLICT,
                )
            if username in self._credentials:
                raise WebRequestError("Nama akun sudah digunakan.", HTTPStatus.CONFLICT)

            voter = Voter(P256, username)
            self.voters.append(voter)
            self.voter_by_id[username] = voter
            self._credentials[username] = (salt, digest, "voter")
            self.election.registry[username] = voter.pub
            token = secrets.token_urlsafe(32)
            self._sessions[token] = (username, time.monotonic() + SESSION_TTL_SECONDS)
            return token

    def logout(self, session_token: str | None) -> None:
        if session_token is not None:
            with self._lock:
                self._sessions.pop(session_token, None)

    def _session_account(self, session_token: str | None) -> tuple[str, str] | None:
        if session_token is None:
            return None
        with self._lock:
            session = self._sessions.get(session_token)
            if session is None:
                return None
            username, expires_at = session
            if expires_at <= time.monotonic():
                del self._sessions[session_token]
                return None
            return username, self._credentials[username][2]

    def _require_role(self, session_token: str | None, role: str) -> str:
        account = self._session_account(session_token)
        if account is None:
            raise WebRequestError("Silakan masuk terlebih dahulu.", HTTPStatus.UNAUTHORIZED)
        username, actual_role = account
        if actual_role != role:
            raise WebRequestError("Akun tidak memiliki izin untuk tindakan ini.", HTTPStatus.FORBIDDEN)
        return username

    def state(self, session_token: str | None = None) -> dict[str, Any]:
        with self._lock:
            result = self.election.result
            account = self._session_account(session_token)
            current_user = (
                {"id": account[0], "role": account[1]}
                if account is not None
                else None
            )
            return {
                "election_id": self.election.election_id,
                "candidates": self.candidates,
                "ballots_cast": len(self.election.board),
                "eligible_voters": len(self.voters),
                "registration_open": result is None and not self.election.board,
                "status": "closed" if result is not None else "open",
                "current_user": current_user,
                "has_voted": (
                    current_user["id"] in self.election.voted
                    if current_user is not None and current_user["role"] == "voter"
                    else False
                ),
                "receipts": [entry["hash"] for entry in self.election.board],
                "results": (
                    [
                        {"candidate": name, "votes": count}
                        for name, count in zip(self.candidates, result["counts"])
                    ]
                    if result is not None
                    else None
                ),
                "audit_ok": None if result is None else audit(self.election.export()).ok,
            }

    def cast_vote(self, session_token: str | None, choice: Any) -> str:
        with self._lock:
            voter_id = self._require_role(session_token, "voter")
            if self.election.result is not None:
                raise WebRequestError("Pemilihan sudah ditutup.", HTTPStatus.CONFLICT)
            if isinstance(choice, bool) or not isinstance(choice, int):
                raise WebRequestError("Pilih satu kandidat yang tersedia.", HTTPStatus.BAD_REQUEST)
            if not 0 <= choice < len(self.candidates):
                raise WebRequestError("Pilihan kandidat tidak valid.", HTTPStatus.BAD_REQUEST)

            voter = self.voter_by_id[voter_id]
            try:
                receipt = self.election.submit(voter.cast(self.election, choice))
            except BallotRejected as exc:
                raise WebRequestError(str(exc), HTTPStatus.CONFLICT) from exc
            return receipt

    def close(self, session_token: str | None) -> dict[str, Any]:
        with self._lock:
            self._require_role(session_token, "admin")
            if self.election.result is None:
                self.election.finish(self.trustees)
            report = audit(self.election.export())
            if not report.ok:
                raise RuntimeError("Audit internal gagal setelah tally.")
            return self.state(session_token)

    def board(self) -> dict[str, Any]:
        with self._lock:
            if self.election.result is None:
                raise WebRequestError(
                    "Papan audit tersedia setelah pemilihan ditutup.",
                    HTTPStatus.CONFLICT,
                )
            return self.election.export()


def create_handler(demo: DemoElection):
    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "ECC-EVoting-Demo/1.0"

        def _send_json(
            self,
            payload: Any,
            status: HTTPStatus = HTTPStatus.OK,
            headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path, content_type: str) -> None:
            body = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip()
            if content_type != "application/json":
                raise WebRequestError(
                    "Kirim data dengan Content-Type application/json.",
                    HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                )
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise WebRequestError("Ukuran request tidak valid.", HTTPStatus.BAD_REQUEST) from exc
            if length <= 0 or length > 16_384:
                raise WebRequestError("Ukuran request tidak valid.", HTTPStatus.BAD_REQUEST)
            try:
                payload = json.loads(self.rfile.read(length))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise WebRequestError("Data JSON tidak valid.", HTTPStatus.BAD_REQUEST) from exc
            if not isinstance(payload, dict):
                raise WebRequestError("Format data tidak valid.", HTTPStatus.BAD_REQUEST)
            return payload

        def _session_token(self) -> str | None:
            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
            except CookieError:
                return None
            session_cookie = cookies.get("evote_session")
            return session_cookie.value if session_cookie else None

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                self._send_file(WEB_ROOT / "index.html", "text/html; charset=utf-8")
            elif path == "/static/app.css":
                self._send_file(WEB_ROOT / "app.css", "text/css; charset=utf-8")
            elif path == "/static/app.js":
                self._send_file(WEB_ROOT / "app.js", "text/javascript; charset=utf-8")
            elif path == "/api/state":
                self._send_json(demo.state(self._session_token()))
            elif path == "/api/board":
                try:
                    self._send_json(demo.board())
                except WebRequestError as exc:
                    self._send_json({"error": str(exc)}, exc.status)
            else:
                self._send_json({"error": "Halaman tidak ditemukan."}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            try:
                payload = self._read_json()
                session_token = self._session_token()
                if path == "/api/login":
                    token = demo.login(payload.get("username"), payload.get("password"))
                    self._send_json(
                        {"state": demo.state(token)},
                        headers={
                            "Set-Cookie": (
                                f"evote_session={token}; Path=/; HttpOnly; "
                                f"SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}"
                            )
                        },
                    )
                elif path == "/api/register":
                    token = demo.register(
                        payload.get("username"),
                        payload.get("password"),
                        payload.get("confirmation"),
                    )
                    self._send_json(
                        {"state": demo.state(token)},
                        HTTPStatus.CREATED,
                        {
                            "Set-Cookie": (
                                f"evote_session={token}; Path=/; HttpOnly; "
                                f"SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}"
                            )
                        },
                    )
                elif path == "/api/logout":
                    demo.logout(session_token)
                    self._send_json(
                        demo.state(),
                        headers={
                            "Set-Cookie": (
                                "evote_session=; Path=/; HttpOnly; "
                                "SameSite=Strict; Max-Age=0"
                            )
                        },
                    )
                elif path == "/api/vote":
                    receipt = demo.cast_vote(session_token, payload.get("choice"))
                    self._send_json(
                        {"receipt": receipt, "state": demo.state(session_token)},
                        HTTPStatus.CREATED,
                    )
                elif path == "/api/close":
                    self._send_json(demo.close(session_token))
                else:
                    self._send_json({"error": "Halaman tidak ditemukan."}, HTTPStatus.NOT_FOUND)
            except WebRequestError as exc:
                self._send_json({"error": str(exc)}, exc.status)

        def log_message(self, fmt: str, *args: Any) -> None:
            logging.info("%s - %s", self.address_string(), fmt % args)

    return RequestHandler


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    server = ThreadingHTTPServer(("127.0.0.1", 8000), create_handler(DemoElection()))
    print("ECC E-Voting demo: http://127.0.0.1:8000 (Ctrl+C untuk berhenti)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
