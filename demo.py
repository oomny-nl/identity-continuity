"""Cut the directory, keep working with passkeys, and close the gap when it returns."""

import hashlib
import hmac
import json
import os
import struct
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Self

import uvicorn
from playwright.sync_api import Browser, Page, sync_playwright
from playwright.sync_api import Error as BrowserError

from application import create_app
from continuity import Controller, Probe, Realm, Switch
from evidence import Decision, Evidence
from network import Relay
from realms import APP_URL, BROKER_URL, DIRECTORY_URL, OUTPUT, PEOPLE

# The relay listens on the public port. Personnel works on the directory itself.
INTERNAL_DIRECTORY = DIRECTORY_URL.replace(":8090", ":8091")
CHECK_INTERVAL = 0.5
TOTP_PERIOD = 30


class Person:
    """One browser profile with its own virtual passkey device."""

    def __init__(self, browser: Browser, name: str, keys: dict) -> None:
        self.name = name
        self.password = keys["password"]
        self.otp = keys["otp"].encode()
        self.page: Page = browser.new_page()
        self.page.set_default_timeout(15000)
        # A previous run may have used the current code. Keycloak accepts each code once.
        self.used_window = int(time.time()) // TOTP_PERIOD
        cdp = self.page.context.new_cdp_session(self.page)
        cdp.send("WebAuthn.enable")
        options = {
            "protocol": "ctap2",
            "transport": "internal",
            "hasResidentKey": True,
            "hasUserVerification": True,
            "isUserVerified": True,
            "automaticPresenceSimulation": True,
        }
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": options})

    def code(self) -> str:
        """A TOTP value from a window this person has not used yet."""
        while int(time.time()) // TOTP_PERIOD <= self.used_window:
            time.sleep(0.5)
        self.used_window = int(time.time()) // TOTP_PERIOD
        digest = hmac.new(self.otp, struct.pack(">Q", self.used_window), hashlib.sha1).digest()
        offset = digest[-1] & 15
        number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
        return f"{number % 1_000_000:06}"

    def start(self) -> None:
        """Begin without any earlier session in this browser."""
        self.page.context.clear_cookies()
        self.page.goto(APP_URL + "/login")

    def through_directory(self, enroll: bool = False) -> None:
        self.start()
        if not self.page.url.startswith(DIRECTORY_URL):
            raise RuntimeError("Expected the sign-in page of the directory")
        self.enter_password()
        self.page.locator("#otp").fill(self.code())
        self.page.locator("#kc-login").click()
        if enroll:
            self.page.once("dialog", lambda dialog: dialog.accept("Lab passkey"))
            self.page.locator("#registerWebAuthn").click()
        self.page.wait_for_url(APP_URL + "/me")

    def enter_password(self) -> None:
        self.page.locator("#username").fill(self.name)
        self.page.locator("#password").fill(self.password)
        self.page.locator("#kc-login").click()

    def through_passkey(self) -> bool:
        """Return whether the broker completed the sign-in."""
        return self.reach_passkey() and self.confirm_passkey()

    def reach_passkey(self) -> bool:
        """Enter the user name. A disabled account does not get a passkey prompt."""
        self.start()
        if not self.page.url.startswith(BROKER_URL):
            raise RuntimeError("Expected the sign-in page of the broker")
        self.page.locator("#username").fill(self.name)
        self.page.locator("#kc-login").click()
        button = self.page.locator("#authenticateWebAuthnButton")
        refused = self.page.locator("#kc-error-message, #input-error-username, .pf-m-danger")
        button.or_(refused).first.wait_for()
        return button.is_visible()

    def confirm_passkey(self) -> bool:
        self.page.locator("#authenticateWebAuthnButton").click()
        self.page.wait_for_function(
            "app => location.href === app || document.querySelector('#kc-error-message')",
            arg=APP_URL + "/me",
        )
        return self.page.url == APP_URL + "/me"

    def ask(self, action: str) -> dict:
        """Call the application with whatever session this browser holds."""
        if action == "read":
            reply = self.page.request.get(APP_URL + "/cases/C-17")
        else:
            reply = self.page.request.post(APP_URL + "/rights")
        body = reply.json()
        if reply.status not in (200, 403) or body["allowed"] is not (reply.status == 200):
            raise RuntimeError(f"Unexpected application response: HTTP {reply.status}")
        return body


class Lab:
    """Everything that runs next to the two Keycloak servers."""

    def __init__(self) -> None:
        keys = json.loads((OUTPUT / "keys.json").read_text())
        self.keys = keys
        self.relay = Relay(8090, 8091)
        self.personnel = Realm(INTERNAL_DIRECTORY, "personnel", keys["personnel"])
        self.broker = Realm(BROKER_URL, "continuity-controller", keys["controller"])
        directory = Realm(DIRECTORY_URL, "directory-sync", keys["sync"])
        self.controller = Controller(directory, self.broker)
        self.probe = Probe()
        self.switch = Switch()
        config = uvicorn.Config(
            create_app(keys["application"]), host="127.0.0.1", port=8081, log_level="warning"
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> Self:
        self.relay.restore()
        self.reset()
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline:
                raise TimeoutError("The case desk did not start on port 8081")
            time.sleep(0.05)
        return self

    def __exit__(self, *_: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
        self.relay.cut()

    def reset(self) -> None:
        """Make a second run start like the first: no passkeys, everyone employed."""
        for name in PEOPLE:
            self.set_employed(name, True)
        self.controller.close(datetime.now(UTC))
        for user in self.broker.people().values():
            path = f"/users/{user['id']}"
            for item in self.broker.call("GET", path + "/credentials").json():
                self.broker.call("DELETE", f"{path}/credentials/{item['id']}")
            self.broker.call("PUT", path, {"requiredActions": ["webauthn-register-passwordless"]})

    def set_employed(self, name: str, employed: bool) -> None:
        user = self.personnel.people()[name]
        self.personnel.call("PUT", f"/users/{user['id']}", {"enabled": employed})

    def wait_for(self, change: str) -> tuple[int, float]:
        """Probe until the switch asks for this change. Return the checks and the seconds."""
        started = time.monotonic()
        for count in range(1, 121):
            if self.switch.observe(self.probe.healthy()) == change:
                now = datetime.now(UTC)
                (self.controller.open if change == "open" else self.controller.close)(now)
                return count, time.monotonic() - started
            time.sleep(CHECK_INTERVAL)
        raise TimeoutError(f"The switch never asked to {change}")


def number(value: float, language: str) -> str:
    text = f"{value:.1f}"
    return text.replace(".", ",") if language == "nl" else text


def run() -> None:
    log = Evidence("identity-continuity")
    with Lab() as lab, sync_playwright() as runtime:
        browser = runtime.chromium.launch()
        people = {name: Person(browser, name, lab.keys["people"][name]) for name in PEOPLE}
        sanne, omar, noor = people.values()

        def show(person: Person, task: str, expected: bool, en: str, nl: str) -> dict:
            body = person.ask(task)
            resource = "C-17" if task == "read" else "rights"
            log.record(
                Decision(person.name, task, resource, body["allowed"], body["rule"]),
                expected,
                en,
                nl,
            )
            return body

        prepare(lab, people)
        account = show(
            sanne,
            "read",
            True,
            "Sanne signs in through the directory with a second factor.",
            "Sanne logt in via de directory met een tweede factor.",
        )["sub"]
        show(
            sanne,
            "change_rights",
            True,
            "She can change access rights.",
            "Zij kan toegangsrechten wijzigen.",
        )
        during_outage(lab, log, show, (sanne, omar, noor), account)
        after_recovery(lab, log, show, (sanne, noor), account)
        browser.close()


def prepare(lab: Lab, people: dict[str, Person]) -> None:
    """Everyone adds a passkey while the directory can still confirm who they are."""
    for person in people.values():
        person.through_directory(enroll=True)
    lab.set_employed("omar", False)
    if lab.controller.sync(datetime.now(UTC)) != ["omar"]:
        raise RuntimeError("Expected only Omar to be stopped by the synchronization")


def during_outage(
    lab: Lab, log: Evidence, show: Callable, people: tuple[Person, Person, Person], account: str
) -> None:
    sanne, omar, noor = people
    lab.relay.cut()
    show(
        sanne,
        "read",
        True,
        "The directory is cut off. Her open session still works.",
        "De directory valt weg. Haar open sessie werkt nog.",
    )
    log.record(
        Decision("noor", "sign_in", "case-desk", reaches_directory(noor), "directory_unreachable"),
        False,
        "Noor cannot start a new sign-in.",
        "Noor kan niet opnieuw inloggen.",
    )
    checks, seconds = lab.wait_for("open")
    if not sanne.through_passkey():
        raise RuntimeError("Keycloak refused the passkey of an eligible account")
    body = show(
        sanne,
        "read",
        True,
        f"Passkeys take over after {checks} failed checks, {number(seconds, 'en')} s.",
        f"Passkeys nemen het over na {checks} mislukte controles, {number(seconds, 'nl')} s.",
    )
    same_account(body, account)
    show(
        sanne,
        "change_rights",
        False,
        "Changing rights waits for the directory.",
        "Rechten wijzigen wacht op de directory.",
    )
    if omar.through_passkey():
        raise RuntimeError("Keycloak accepted a passkey of a former employee")
    show(
        omar,
        "read",
        False,
        "Omar left before the outage. His passkey is refused.",
        "Omar ging uit dienst vóór de storing. Zijn passkey wordt geweigerd.",
    )
    lab.set_employed("noor", False)
    if not noor.through_passkey():
        raise RuntimeError("Expected the broker to rely on the last snapshot")
    show(
        noor,
        "read",
        True,
        "Noor leaves during the outage. The broker cannot know that yet.",
        "Noor gaat tijdens de storing uit dienst. De broker weet dat nog niet.",
    )


def after_recovery(
    lab: Lab, log: Evidence, show: Callable, people: tuple[Person, Person], account: str
) -> None:
    sanne, noor = people
    lab.relay.restore()
    checks, seconds = lab.wait_for("close")
    show(
        noor,
        "read",
        False,
        f"The directory is back. Noor is out after {checks} checks, {number(seconds, 'en')} s.",
        f"De directory is terug. Noor is eruit na {checks} controles, {number(seconds, 'nl')} s.",
    )
    show(
        sanne,
        "read",
        False,
        "Sanne's passkey session has ended too.",
        "Ook de passkeysessie van Sanne is beëindigd.",
    )
    sanne.start()
    on_broker = sanne.page.url.startswith(BROKER_URL)
    log.record(
        Decision("sanne", "passkey_sign_in", "case-desk", on_broker, "directory_required"),
        False,
        "Signing in with only the passkey is no longer offered.",
        "Alleen met de passkey inloggen kan niet meer.",
    )
    sanne.through_directory()
    body = show(
        sanne,
        "read",
        True,
        "She signs in through the directory again. Same account.",
        "Zij logt weer in via de directory. Hetzelfde account.",
    )
    same_account(body, account)


def reaches_directory(person: Person) -> bool:
    """Only a refused connection counts as the outage. Any other failure stops the demo."""
    try:
        person.start()
    except BrowserError as exc:
        if "ERR_CONNECTION_REFUSED" in exc.message:
            return False
        raise
    return True


def same_account(body: dict, account: str) -> None:
    if body["sub"] != account:
        raise RuntimeError("The application received a different account")


if __name__ == "__main__":
    try:
        run()
    except BrowserError as exc:
        if os.getenv("LAB_DEBUG"):
            raise
        # Browser errors can contain authorization codes and form values.
        raise SystemExit(
            f"Sign-in failed ({type(exc).__name__}). Check the Keycloak logs of this lab."
        ) from None
