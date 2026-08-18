"""A receipt's signature text must have exactly one spelling — the repro, preserved.

Found by a cross-vendor review board on 2026-08-18 and reproduced: `_b64url_decode`
accepted padded base64url and the standard `+/` alphabet as well as the canonical unpadded
urlsafe form, so the same signature could be written three ways and all three verified.

The signed BYTES never changed, so this was not a forgery path. What it defeated is the
sentence the format is sold on — "flip a single byte of the receipt and verification fails"
— and any check that treats a receipt as a document: two byte-different files that both
verify are two receipts where there should be one.
"""
from __future__ import annotations

import base64
import json

import pytest

from sagrada_preflight import receipt as R
from sagrada_preflight.gate import RepoGate


@pytest.fixture()
def signed(tmp_path):
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("write_file", {"content": "import boto3\n", "path": "b.py"})
    assert R.verify_signature(rec)
    return rec


def _reencode(rec, field, encoder):
    out = json.loads(json.dumps(rec))
    s = out["signature"][field]
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    out["signature"][field] = encoder(raw)
    return out


@pytest.mark.parametrize("field", ["signature", "public_key"])
def test_padded_reencoding_is_refused(signed, field):
    rec = _reencode(signed, field, lambda raw: base64.urlsafe_b64encode(raw).decode())
    if rec["signature"][field] == signed["signature"][field]:
        pytest.skip("no padding for this length")
    assert not R.verify_signature(rec)


@pytest.mark.parametrize("field", ["signature", "public_key"])
def test_standard_alphabet_reencoding_is_refused(signed, field):
    rec = _reencode(signed, field, lambda raw: base64.b64encode(raw).decode().rstrip("="))
    if rec["signature"][field] == signed["signature"][field]:
        pytest.skip("this key has no +/ characters — try another")
    assert not R.verify_signature(rec)


def test_wrong_length_is_refused(signed):
    rec = json.loads(json.dumps(signed))
    rec["signature"]["signature"] = base64.urlsafe_b64encode(b"\x00" * 63).decode().rstrip("=")
    assert not R.verify_signature(rec)


def test_the_untouched_receipt_still_verifies(signed):
    """The negative half: strictness must not reject what we actually mint."""
    assert R.verify_signature(signed)
