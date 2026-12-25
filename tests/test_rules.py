"""Rules without a server: the switch, the snapshot and the application policy."""

import json
import socket
from datetime import UTC, datetime, timedelta

import pytest

from application import decide
from continuity import MAX_SNAPSHOT_AGE, Probe, Snapshot, Switch
from evidence import Decision, Evidence
from network import Relay
from realms import broker, directory, fresh_keys

NOW = datetime(2027, 1, 1, tzinfo=UTC)
DIRECTORY = {
    "active": True,
    "signed_in_through": "entra",
    "directory_acr": "mfa",
    "amr": [],
    "realm_access": {"roles": ["case-worker", "case-admin"]},
}
PASSKEY = {
    "active": True,
    "amr": ["passkey"],
    "realm_access": {"roles": ["case-worker", "case-admin"]},
}


def test_switch_waits_for_three_equal_checks():
    switch = Switch()
    assert [switch.observe(False) for _ in range(3)] == [None, None, "open"]
    assert [switch.observe(True) for _ in range(3)] == [None, None, "close"]
    assert switch.active is False


def test_one_good_check_restarts_the_count():
    switch = Switch()
    seen = [switch.observe(healthy) for healthy in (False, False, True, False, False)]
    assert seen == [None] * 5
    assert switch.observe(False) == "open"


def test_a_healthy_directory_never_opens_the_switch():
    switch = Switch()
    assert {switch.observe(True) for _ in range(20)} == {None}


@pytest.mark.parametrize(
    ("taken_at", "expected"),
    [
        (NOW, {"sanne"}),
        (NOW - MAX_SNAPSHOT_AGE, {"sanne"}),
        (NOW - MAX_SNAPSHOT_AGE - timedelta(seconds=1), set()),
        (NOW + timedelta(seconds=1), set()),
        (None, set()),
    ],
)
def test_only_a_recent_snapshot_makes_people_eligible(taken_at, expected):
    snapshot = Snapshot(taken_at, {"sanne": True, "omar": False})
    assert snapshot.eligible(NOW) == expected


@pytest.mark.parametrize("claims", [DIRECTORY, PASSKEY])
def test_both_routes_allow_case_work(claims):
    assert decide(claims, "read").allowed


def test_rights_only_change_through_the_directory():
    assert decide(DIRECTORY, "change_rights").allowed
    assert decide(PASSKEY, "change_rights").rule == "directory_required"


@pytest.mark.parametrize(
    "change",
    [
        {"directory_acr": "pwd"},
        {"directory_acr": None},
        {"signed_in_through": None},
        {"signed_in_through": "other"},
        # A passkey value next to the directory route is not one of the two known routes.
        {"directory_acr": None, "amr": ["passkey"]},
    ],
)
def test_incomplete_assurance_is_refused(change):
    assert decide({**DIRECTORY, **change}, "read").rule == "second_factor_missing"


@pytest.mark.parametrize("amr", [None, [], ["passkey", "pwd"], "passkey"])
def test_only_the_exact_passkey_value_counts(amr):
    assert decide({**PASSKEY, "amr": amr}, "read").rule == "second_factor_missing"


@pytest.mark.parametrize("active", [False, None, "true"])
def test_an_ended_session_is_refused(active):
    assert decide({**DIRECTORY, "active": active}, "read").rule == "session_ended"


def test_missing_role_and_unknown_action_are_refused():
    assert decide({**DIRECTORY, "realm_access": {}}, "read").rule == "role_missing"
    assert decide(DIRECTORY, "delete").rule == "role_missing"


def test_probe_fails_on_a_closed_port_and_a_wrong_issuer():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    assert Probe(f"http://127.0.0.1:{port}/realms/directory").healthy() is False
    assert Probe("http://127.0.0.1:8080/realms/lindevoort").healthy() is False


def test_relay_drops_open_connections():
    with socket.create_server(("127.0.0.1", 0)) as target:
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        relay = Relay(port, target.getsockname()[1])
        relay.restore()
        client = socket.create_connection(("127.0.0.1", port), timeout=5)
        accepted, _ = target.accept()
        accepted.sendall(b"up")
        assert client.recv(2) == b"up"
        relay.cut()
        assert client.recv(1) == b""
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", port), timeout=5)
        client.close()
        accepted.close()


def test_every_lab_gets_its_own_secrets():
    first, second = fresh_keys(), fresh_keys()
    assert not set(map(str, first.values())) & set(map(str, second.values()))
    assert first["application"] not in json.dumps(directory(first))
    assert first["people"]["sanne"]["password"] not in json.dumps(broker(first))


def test_no_false_success():
    with pytest.raises(RuntimeError):
        Evidence("demo").record(Decision("a", "t", "r", False, "denied"), True, "ok", "ja")


def test_languages_share_one_record(monkeypatch, capsys):
    monkeypatch.setenv("TRACE_ID", "ab" * 16)
    monkeypatch.setenv("FORMAT", "json")
    outputs = []
    for language in ("nl", "en"):
        monkeypatch.setenv("LANGUAGE", language)
        Evidence("demo").record(Decision("a", "t", "r", True, "rule"), True, "ok", "ja")
        outputs.append(json.loads(capsys.readouterr().out))
    assert outputs[0] == outputs[1]
    assert outputs[0]["allowed"] is True
