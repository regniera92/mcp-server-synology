"""Audit subject attribution (MULTI_USER_PLAN D7, phase 5).

Single-user records must stay byte-identical: the `subject` key appears ONLY
when a subject is set. Multi-user records name the human the call executed
for — the attribution the security review found missing (S-08).
"""

import json

from audit import AuditLog

LEGACY_KEYS = {
    "ts",
    "event",
    "run",
    "pid",
    "tool",
    "risk",
    "target",
    "args",
    "outcome",
    "duration_ms",
}


def _last(tmp_path):
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    return json.loads(lines[-1])


def test_subject_recorded_when_set(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", run_id="r1")
    log.record(
        tool="delete",
        arguments={"path": "/media/x"},
        outcome="ok",
        duration_ms=1.0,
        risk="destructive",
        subject="alice",
    )
    assert _last(tmp_path)["subject"] == "alice"


def test_no_subject_key_when_unset(tmp_path):
    """Single-user byte-identity: the exact legacy key set, no subject."""
    log = AuditLog(tmp_path / "audit.jsonl", run_id="r1")
    log.record(
        tool="delete",
        arguments={"path": "/media/x"},
        outcome="ok",
        duration_ms=1.0,
        risk="destructive",
    )
    line = _last(tmp_path)
    assert "subject" not in line
    assert set(line) == LEGACY_KEYS


def test_subject_carried_on_intent_records(tmp_path):
    """The fail-closed tool_intent marker attributes like the result does."""
    log = AuditLog(tmp_path / "audit.jsonl", run_id="r1")
    log.record(
        tool="delete",
        arguments={"path": "/media/x"},
        outcome="started",
        duration_ms=None,
        risk="destructive",
        event="tool_intent",
        required=True,
        subject="bob",
    )
    line = _last(tmp_path)
    assert line["event"] == "tool_intent"
    assert line["subject"] == "bob"


def test_empty_subject_is_omitted(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", run_id="r1")
    log.record(
        tool="synology_status",
        arguments={},
        outcome="ok",
        duration_ms=0.5,
        risk="read",
        subject="",
    )
    assert "subject" not in _last(tmp_path)
