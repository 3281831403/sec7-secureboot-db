"""Public contract tests for the UEFI signature databases."""

from __future__ import annotations

import copy

import pytest

from sbdb import (
    advance_update,
    apply_update,
    authorize,
    open_update,
    parse_esl,
    signature_id,
)

GUID = "abcdef01-2222-3333-4444-555555555555"
PK_ID = "sha256:" + "0" * 64
SIG_A = {"kind": "sha256", "value": "a" * 64}
SIG_B = {"kind": "x509", "value": "b" * 128}


def store(db=(), dbx=(), kek=(), pk=PK_ID, updated_at=100):
    return {
        "pk": pk,
        "kek": list(kek),
        "db": list(db),
        "dbx": list(dbx),
        "updated_at": updated_at,
    }


def update(variable="db", add=(), remove=(), timestamp=200, signer="kek"):
    return {
        "variable": variable,
        "add": list(add),
        "remove": list(remove),
        "timestamp": timestamp,
        "signer": signer,
    }


def test_signature_lists_are_validated() -> None:
    esl = parse_esl({"owner": GUID, "kind": "sha256", "entries": ["a" * 64]})
    assert esl == {"owner": GUID, "kind": "sha256", "entries": ["a" * 64]}
    with pytest.raises(ValueError):
        parse_esl({"owner": GUID.upper(), "kind": "sha256", "entries": ["a" * 64]})
    with pytest.raises(ValueError):
        parse_esl({"owner": GUID, "kind": "sha256", "entries": ["a" * 66]})


def test_signature_identity_includes_the_kind() -> None:
    assert signature_id(SIG_A) == "sha256:" + "a" * 64
    assert signature_id(SIG_A) != signature_id({"kind": "x509", "value": "a" * 64})
    with pytest.raises(ValueError):
        parse_esl({"owner": GUID, "kind": "x509", "entries": ["cc" * 32, "cc" * 32]})


def test_update_authority_matrix() -> None:
    assert authorize("db", "kek") is True
    assert authorize("dbx", "pk") is True
    with pytest.raises(ValueError):
        authorize("db", "db")
    with pytest.raises(ValueError):
        authorize("pk", "kek")
    with pytest.raises(ValueError):
        authorize("db", "none")


def test_updates_never_touch_the_caller_store() -> None:
    before = store()
    snapshot = copy.deepcopy(before)
    after = apply_update(before, update(add=[SIG_A]))
    assert before == snapshot
    assert after["db"] == ["sha256:" + "a" * 64]
    revoked = "sha256:" + "b" * 64
    with pytest.raises(ValueError):
        apply_update(store(dbx=[revoked]), update(variable="dbx", remove=[revoked]))


def test_update_stages_run_in_order() -> None:
    session = open_update(store(), update(add=[SIG_A]))
    with pytest.raises(ValueError):
        advance_update(session, "applied")
    assert session["stage"] == "presented"
    authorized = advance_update(session, "authorized")
    assert authorized["authorized"] is True
    with pytest.raises(ValueError):
        advance_update(authorized, "authorized")
    assert authorized["stage"] == "authorized"