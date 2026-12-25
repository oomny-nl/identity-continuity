"""Attempts to get around the switch, against two running Keycloak servers."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from playwright.sync_api import sync_playwright

from continuity import MAX_SNAPSHOT_AGE
from demo import Lab, Person
from realms import APP_URL, DIRECTORY_URL


def now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture(scope="module")
def world() -> Iterator[tuple[Lab, Person, Person]]:
    """Two employees with a registered passkey."""
    with Lab() as lab, sync_playwright() as runtime:
        browser = runtime.chromium.launch()
        sanne, noor = (
            Person(browser, name, lab.keys["people"][name]) for name in ("sanne", "noor")
        )
        for person in (sanne, noor):
            person.through_directory(enroll=True)
        lab.controller.sync(now())
        yield lab, sanne, noor
        browser.close()


@pytest.fixture(autouse=True)
def normal_operation(request: pytest.FixtureRequest) -> Iterator[None]:
    """Leave the shared lab in normal operation, also after a failure."""
    yield
    if "world" in request.fixturenames:
        lab, _, _ = request.getfixturevalue("world")
        lab.relay.restore()
        lab.controller.close(now())


def test_outdated_snapshot_makes_nobody_eligible(world):
    lab, sanne, _ = world
    lab.relay.cut()
    later = now() + MAX_SNAPSHOT_AGE + timedelta(minutes=1)
    assert lab.controller.open(later) == set()
    assert sanne.through_passkey() is False
    assert sanne.ask("read") == {"allowed": False, "rule": "not_signed_in"}


def test_account_removed_from_the_directory_loses_access(world):
    lab, _, noor = world
    source = lab.controller.directory.people
    lab.controller.directory.people = lambda: {
        name: user for name, user in source().items() if name != "noor"
    }
    try:
        assert lab.controller.sync(now()) == ["noor"]
    finally:
        lab.controller.directory.people = source
    lab.relay.cut()
    assert lab.controller.open(now()) == {"sanne", "omar"}
    assert noor.through_passkey() is False


def test_prompt_left_open_is_useless_after_recovery(world):
    lab, sanne, _ = world
    lab.relay.cut()
    lab.controller.open(now())
    assert sanne.reach_passkey()
    lab.relay.restore()
    lab.controller.close(now())
    sanne.page.locator("#authenticateWebAuthnButton").click()
    sanne.page.wait_for_load_state("networkidle")
    assert sanne.page.url != APP_URL + "/me"
    assert sanne.ask("read")["allowed"] is False


def test_password_alone_does_not_count_as_a_second_factor(world):
    """The browser carries the request to the directory, so the user can edit it."""
    _, sanne, _ = world
    sanne.page.context.clear_cookies()
    url = APP_URL + "/login"
    while not url.startswith(DIRECTORY_URL):
        reply = sanne.page.request.get(url, max_redirects=0)
        assert reply.status in (302, 303, 307)
        url = reply.headers["location"]
    sanne.page.goto(url + "&acr_values=pwd")
    sanne.enter_password()
    sanne.page.wait_for_url(APP_URL + "/me")
    assert sanne.ask("read")["rule"] == "second_factor_missing"


def test_unlinked_directory_account_is_refused(world):
    lab, _, noor = world
    user = lab.broker.people()["noor"]
    path = f"/users/{user['id']}/federated-identity"
    link = lab.broker.call("GET", path).json()[0]
    lab.broker.call("DELETE", path + "/entra")
    try:
        noor.start()
        noor.enter_password()
        noor.page.locator("#otp").fill(noor.code())
        noor.page.locator("#kc-login").click()
        noor.page.locator("#kc-error-message").wait_for()
        assert noor.ask("read") == {"allowed": False, "rule": "not_signed_in"}
    finally:
        lab.broker.call("POST", path + "/entra", link)
