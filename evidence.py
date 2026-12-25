"""One record per observed decision. Only synthetic identifiers enter the transcript."""

import json
import os
import re
import uuid
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Decision:
    actor: str
    task: str
    resource: str
    allowed: bool
    rule: str


class Evidence:
    def __init__(self, lab: str) -> None:
        self.lab = lab
        self.trace = os.getenv("TRACE_ID") or uuid.uuid4().hex
        if not re.fullmatch("[a-f0-9]{32}", self.trace):
            raise ValueError("TRACE_ID requires 32 lowercase hexadecimal characters")
        self.language = os.getenv("LANGUAGE") or "en"
        if self.language not in ("en", "nl"):
            raise ValueError("Choose LANGUAGE=en or LANGUAGE=nl")
        self.count = 0

    def record(self, result: Decision, expected: bool, en: str, nl: str) -> None:
        """Check the live result before describing it to the viewer."""
        if result.allowed is not expected:
            raise RuntimeError(f"Unexpected decision for {result.task}: {result.rule}")
        self.count += 1
        data = dict(asdict(result), lab=self.lab, trace=self.trace, step=self.count)
        if os.getenv("FORMAT") == "json":
            print(json.dumps(data, sort_keys=True), flush=True)
            return
        dutch = self.language == "nl"
        verdict = ("NEE", "JA") if dutch else ("DENY", "ALLOW")
        print(f"{self.count:02}  {verdict[result.allowed]:5}  {nl if dutch else en}", flush=True)
        if not dutch:
            print(f"           {result.actor} / {result.task} / {result.resource} / {result.rule}")
