"""The case desk. It trusts one issuer and is never told that the directory is down."""

import base64
import hashlib
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlencode

import httpx2
import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from realms import APP_URL, BROKER_URL

CLIENT = "case-desk"
PROTOCOL = BROKER_URL + "/protocol/openid-connect"
COOKIE = "case_session"


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    rule: str


def route(claims: dict) -> str | None:
    """Accept two complete combinations. Anything in between is not a second factor."""
    through = claims.get("signed_in_through")
    if through == "entra" and claims.get("directory_acr") == "mfa":
        return "directory"
    if through is None and claims.get("amr") == ["passkey"]:
        return "continuity"
    return None


def decide(claims: dict, action: str) -> Verdict:
    """Case work continues during an outage. Changing rights waits for the directory."""
    if claims.get("active") is not True:
        return Verdict(False, "session_ended")
    path = route(claims)
    if path is None:
        return Verdict(False, "second_factor_missing")
    needed = {"read": "case-worker", "change_rights": "case-admin"}.get(action)
    if needed is None or needed not in claims.get("realm_access", {}).get("roles", []):
        return Verdict(False, "role_missing")
    if action == "change_rights" and path != "directory":
        return Verdict(False, "directory_required")
    return Verdict(True, f"signed_in_through_{path}")


@dataclass
class Store:
    """Server-side state. The browser only holds a random reference."""

    secret: str
    pending: dict[str, tuple[str, str]] = field(default_factory=dict)
    sessions: dict[str, dict] = field(default_factory=dict)

    def token(self, form: dict) -> dict:
        response = httpx2.post(
            PROTOCOL + "/token",
            data={**form, "client_id": CLIENT, "client_secret": self.secret},
            timeout=10,
        )
        if response.status_code != 200:
            raise HTTPException(502, "Keycloak refused the code exchange")
        return response.json()

    def alive(self, token: str) -> bool:
        """Ask the issuer on every request, so an ended session stops at once.

        Keycloak 26.8.3 leaves `amr` out of this answer. The claims therefore come from the
        signed token and this call only decides whether they still count.
        """
        response = httpx2.post(
            PROTOCOL + "/token/introspect",
            data={"token": token, "client_id": CLIENT, "client_secret": self.secret},
            timeout=10,
        )
        response.raise_for_status()
        return response.json().get("active") is True


def verify(token: str) -> dict:
    """Check signature, lifetime, issuer and audience against the one configured issuer."""
    key = jwt.PyJWKClient(PROTOCOL + "/certs").get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        key.key,
        algorithms=["RS256"],
        audience=CLIENT,
        issuer=BROKER_URL,
        options={"require": ["exp", "iat", "sub"]},
    )


def accept(tokens: dict, nonce: str) -> dict:
    """Return the access claims once both tokens belong to this sign-in."""
    identity = verify(tokens["id_token"])
    access = verify(tokens["access_token"])
    if not secrets.compare_digest(str(identity.get("nonce")), nonce):
        raise HTTPException(400, "Unexpected nonce")
    if access["sub"] != identity["sub"]:
        raise HTTPException(400, "The tokens describe different accounts")
    return access


def begin(store: Store) -> Response:
    """Send the browser to the one configured issuer with PKCE, state and nonce."""
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    store.pending[state] = (nonce, verifier)
    digest = hashlib.sha256(verifier.encode()).digest()
    query = {
        "client_id": CLIENT,
        "response_type": "code",
        "scope": "openid",
        "redirect_uri": APP_URL + "/callback",
        "state": state,
        "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
    }
    reply = RedirectResponse(PROTOCOL + "/auth?" + urlencode(query))
    reply.set_cookie("login_state", state, httponly=True, samesite="lax")
    return reply


def finish(store: Store, request: Request, state: str, code: str) -> Response:
    """Exchange the code for tokens that belong to this browser and this sign-in."""
    if not state or request.cookies.get("login_state") != state:
        raise HTTPException(400, "Unexpected state")
    if state not in store.pending or not code:
        raise HTTPException(400, "No sign-in in progress")
    nonce, verifier = store.pending.pop(state)
    tokens = store.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": APP_URL + "/callback",
            "code_verifier": verifier,
        }
    )
    claims = accept(tokens, nonce)
    reference = secrets.token_urlsafe(32)
    store.sessions[reference] = {"token": tokens["access_token"], "claims": claims}
    reply = RedirectResponse(APP_URL + "/me")
    reply.set_cookie(COOKIE, reference, httponly=True, samesite="lax")
    return reply


def act(store: Store, request: Request, action: str) -> Response:
    session = store.sessions.get(request.cookies.get(COOKIE, ""))
    if session is None:
        return JSONResponse({"allowed": False, "rule": "not_signed_in"}, 403)
    active = store.alive(session["token"])
    verdict = decide({**session["claims"], "active": active}, action)
    body = {"allowed": verdict.allowed, "rule": verdict.rule}
    if active:
        body["sub"] = session["claims"]["sub"]
    return JSONResponse(body, 200 if verdict.allowed else 403)


def create_app(secret: str) -> FastAPI:
    app = FastAPI()
    store = Store(secret)

    @app.get("/login")
    def login() -> Response:
        return begin(store)

    @app.get("/callback")
    def callback(request: Request, state: str = "", code: str = "") -> Response:
        return finish(store, request, state, code)

    @app.get("/me")
    def me(request: Request) -> Response:
        return act(store, request, "read")

    @app.get("/cases/C-17")
    def read_case(request: Request) -> Response:
        return act(store, request, "read")

    @app.post("/rights")
    def change_rights(request: Request) -> Response:
        return act(store, request, "change_rights")

    return app
