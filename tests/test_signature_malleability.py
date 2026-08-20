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


def _mint_until(tmp_path_factory, field, encoder, tries=64):
    """Mint receipts until the alternate encoding actually DIFFERS from the canonical one.

    Both of these tests used to `pytest.skip` when the freshly generated key happened not
    to exercise the case — no `+/` in its base64, or a length that needs no padding. That
    made coverage a coin flip: the suite reported green on runs where the malleability
    check never ran. Since the only thing standing between us and a re-run of that defect
    is this file, it retries instead of standing down. A skip here would be the same class
    of quiet self-disabling the gate work spent seven rounds removing.
    """
    for _ in range(tries):
        d = tmp_path_factory.mktemp("mal")
        (d / "decisions.sagrada").write_text("ban lib:boto3\n")
        rec = RepoGate(d, operator_version="test/0.0").check(
            "write_file", {"content": "import boto3\n", "path": "b.py"}
        )
        assert R.verify_signature(rec)
        alt = _reencode(rec, field, encoder)
        if alt["signature"][field] != rec["signature"][field]:
            return rec, alt
    raise AssertionError(
        f"no key in {tries} tries produced a differing re-encoding for {field!r} — "
        "the generator or the encoding changed; this test can no longer see its case"
    )


@pytest.mark.parametrize("field", ["signature", "public_key"])
def test_padded_reencoding_is_refused(tmp_path_factory, field):
    _, alt = _mint_until(
        tmp_path_factory, field, lambda raw: base64.urlsafe_b64encode(raw).decode()
    )
    assert not R.verify_signature(alt)


@pytest.mark.parametrize("field", ["signature", "public_key"])
def test_standard_alphabet_reencoding_is_refused(tmp_path_factory, field):
    _, alt = _mint_until(
        tmp_path_factory, field, lambda raw: base64.b64encode(raw).decode().rstrip("=")
    )
    assert not R.verify_signature(alt)


def test_wrong_length_is_refused(signed):
    rec = json.loads(json.dumps(signed))
    rec["signature"]["signature"] = base64.urlsafe_b64encode(b"\x00" * 63).decode().rstrip("=")
    assert not R.verify_signature(rec)


def test_the_untouched_receipt_still_verifies(signed):
    """The negative half: strictness must not reject what we actually mint."""
    assert R.verify_signature(signed)
