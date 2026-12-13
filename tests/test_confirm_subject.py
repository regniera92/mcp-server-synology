"""Confirmation v3: subject-bound requestState (MULTI_USER_PLAN D7, phase 5).

The signature message gains the subject, so one user cannot consume another's
`requestState` even against the same tool and arguments. Single-user passes
"" and behaves exactly as before the version bump.
"""

import time

import pytest

from confirm import VERSION, ConfirmationError, ConfirmationTokens

SECRET = b"0" * 32
ARGS = {"path": "/media/x"}


@pytest.fixture
def tokens():
    return ConfirmationTokens(SECRET, ttl_seconds=300)


def test_version_is_v3(tokens):
    assert VERSION == "v3"
    assert tokens.issue("delete", ARGS).startswith("v3.")


def test_round_trip_with_subject(tokens):
    token = tokens.issue("delete", ARGS, "alice")
    assert tokens.verify(token, "delete", ARGS, "alice") > time.time()


def test_single_user_empty_subject_round_trip(tokens):
    token = tokens.issue("delete", ARGS)
    assert tokens.verify(token, "delete", ARGS) > time.time()


def test_empty_subject_is_not_the_same_as_a_named_one(tokens):
    token = tokens.issue("delete", ARGS)  # single-user form
    with pytest.raises(ConfirmationError, match="does not match"):
        tokens.verify(token, "delete", ARGS, "alice")
    token_alice = tokens.issue("delete", ARGS, "alice")
    with pytest.raises(ConfirmationError, match="does not match"):
        tokens.verify(token_alice, "delete", ARGS)


def test_cross_subject_replay_is_refused(tokens):
    """The D7 invariant: alice's requestState cannot be redeemed by bob."""
    token = tokens.issue("delete", ARGS, "alice")
    with pytest.raises(ConfirmationError, match="does not match"):
        tokens.consume(token, "delete", ARGS, "bob")
    # …and the refusal did not burn it: alice can still use it.
    tokens.consume(token, "delete", ARGS, "alice")


def test_consume_burns_for_everyone(tokens):
    token = tokens.issue("delete", ARGS, "alice")
    tokens.consume(token, "delete", ARGS, "alice")
    with pytest.raises(ConfirmationError, match="already been used"):
        tokens.consume(token, "delete", ARGS, "alice")


def test_arguments_still_bound(tokens):
    token = tokens.issue("delete", ARGS, "alice")
    with pytest.raises(ConfirmationError, match="does not match"):
        tokens.verify(token, "delete", {"path": "/media/y"}, "alice")


def test_pre_v3_tokens_rejected(tokens):
    forged = f"v2.{int(time.time()) + 300}.{'ab' * 16}.{'cd' * 32}"
    with pytest.raises(ConfirmationError, match="version"):
        tokens.verify(forged, "delete", ARGS)
