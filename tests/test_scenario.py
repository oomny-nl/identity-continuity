"""The full demo in its own module, because it binds the same local ports."""

import json

from demo import run


def test_scenario(monkeypatch, capsys):
    monkeypatch.setenv("FORMAT", "json")
    run()
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [record["step"] for record in records] == list(range(1, 13))
    refused = {record["step"]: record["rule"] for record in records if not record["allowed"]}
    assert refused == {
        4: "directory_unreachable",
        6: "directory_required",
        7: "not_signed_in",
        9: "session_ended",
        10: "session_ended",
        11: "directory_required",
    }
