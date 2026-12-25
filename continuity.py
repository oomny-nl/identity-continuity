"""Decide when the directory is down, and switch the broker to passkeys and back."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

import httpx2

from realms import DIRECTORY_URL

MAX_SNAPSHOT_AGE = timedelta(hours=24)
CLOCK_MARGIN = timedelta(seconds=5)


class Probe:
    """Check what a sign-in needs: the published configuration and usable signing keys."""

    def __init__(self, issuer: str = DIRECTORY_URL) -> None:
        self.issuer = issuer

    def healthy(self) -> bool:
        try:
            with httpx2.Client(timeout=2) as client:
                found = client.get(self.issuer + "/.well-known/openid-configuration")
                found.raise_for_status()
                config = found.json()
                if config.get("issuer") != self.issuer:
                    return False
                keys = client.get(config["jwks_uri"])
                keys.raise_for_status()
                return any(key.get("use") == "sig" for key in keys.json()["keys"])
        except (httpx2.HTTPError, KeyError, ValueError):
            return False


@dataclass
class Switch:
    """Change state only after several equal observations in a row."""

    threshold: int = 3
    active: bool = False
    streak: int = 0

    def observe(self, healthy: bool) -> str | None:
        """Return "open" or "close" when the state has to change."""
        if healthy is not self.active:
            self.streak = 0
            return None
        self.streak += 1
        if self.streak < self.threshold:
            return None
        self.streak = 0
        self.active = not self.active
        return "open" if self.active else "close"


@dataclass
class Snapshot:
    """The last confirmed view of the directory."""

    taken_at: datetime | None = None
    active: dict[str, bool] = field(default_factory=dict)

    def eligible(self, now: datetime, limit: timedelta = MAX_SNAPSHOT_AGE) -> set[str]:
        """Nobody is eligible on a missing, future or outdated snapshot."""
        if self.taken_at is None or not timedelta(0) <= now - self.taken_at <= limit:
            return set()
        return {name for name, active in self.active.items() if active}


class Realm:
    """A small client for the Keycloak Admin API, bound to one service account."""

    def __init__(self, issuer: str, client: str, secret: str) -> None:
        self.issuer = issuer
        self.auth = {"client_id": client, "client_secret": secret}
        self.base = issuer.replace("/realms/", "/admin/realms/")

    def call(self, method: str, path: str, body: dict | list | None = None) -> httpx2.Response:
        with httpx2.Client(timeout=10) as client:
            token = client.post(
                self.issuer + "/protocol/openid-connect/token",
                # Keycloak 26.8.2 and later refuse the Admin API without this scope.
                data={**self.auth, "grant_type": "client_credentials", "scope": "kc-admin-api"},
            )
            token.raise_for_status()
            headers = {"Authorization": "Bearer " + token.json()["access_token"]}
            response = client.request(method, self.base + path, headers=headers, json=body)
        response.raise_for_status()
        return response

    def people(self) -> dict[str, dict]:
        """All accounts except service accounts, keyed by user name."""
        return {user["username"]: user for user in self.call("GET", "/users?max=1000").json()}


class Controller:
    """Owns the snapshot and the switch. It never sees passwords, codes or passkeys."""

    def __init__(self, directory: Realm, broker: Realm) -> None:
        self.directory = directory
        self.broker = broker
        self.snapshot = Snapshot()
        self.opened_at: datetime | None = None

    def sync(self, now: datetime) -> list[str]:
        """Copy the account status from the directory and end the sessions of leavers."""
        source = self.directory.people()
        known = self.broker.people()
        # An account that disappeared from the directory counts as inactive.
        status = {name: bool(source.get(name, {}).get("enabled")) for name in known}
        stopped = []
        for name, active in status.items():
            user = known[name]
            if user["enabled"] is not active:
                self.broker.call("PUT", f"/users/{user['id']}", {"enabled": active})
            if not active:
                self.broker.call("POST", f"/users/{user['id']}/logout")
                stopped.append(name)
        self.snapshot = Snapshot(now, status)
        return stopped

    def open(self, now: datetime) -> set[str]:
        """Allow passkeys for everyone the last snapshot still confirms."""
        eligible = self.snapshot.eligible(now)
        self.opened_at = now
        self._assign(eligible)
        self._bind("continuity")
        return eligible

    def close(self, now: datetime) -> int:
        """Return to the directory first, then end what was opened without it."""
        self._bind("directory-only")
        self._assign(set())
        ended = self._end_sessions_since(self.opened_at)
        self.opened_at = None
        self.sync(now)
        return ended

    def _bind(self, flow: str) -> None:
        self.broker.call("PUT", "", {"browserFlow": flow})
        if self.broker.call("GET", "").json()["browserFlow"] != flow:
            raise RuntimeError(f"Keycloak did not confirm the browser flow {flow}")

    def _assign(self, eligible: set[str]) -> None:
        role = self.broker.call("GET", "/roles/continuity-eligible").json()
        for name, user in self.broker.people().items():
            method = "POST" if name in eligible else "DELETE"
            self.broker.call(method, f"/users/{user['id']}/role-mappings/realm", [role])

    def _end_sessions_since(self, moment: datetime | None) -> int:
        """End every session that began during the outage. Without a start time, end them all."""
        since = 0.0 if moment is None else (moment - CLOCK_MARGIN).timestamp() * 1000
        ended = 0
        for user in self.broker.people().values():
            for session in self.broker.call("GET", f"/users/{user['id']}/sessions").json():
                if session["start"] >= since:
                    self.broker.call("DELETE", f"/sessions/{session['id']}")
                    ended += 1
        return ended
