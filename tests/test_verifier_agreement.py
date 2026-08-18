"""The producer and every bundled verifier must agree on the signed bytes.

Two implementations of one canonicalizer is how this drifted before: the producer removed
NFC normalization at CANON_VERSION 2 (v1 bound the hash to the running process's Unicode
tables), and `standalone_verify` kept normalizing. For any receipt containing non-NFC text
the two hashed different bytes — a legitimate receipt failed to verify, and tampering that
was normalization-equivalent became invisible. Separately, the producer began requiring
canonical unpadded base64url while the bundled verifier still accepted three spellings of
one signature.

These tests are the weld. They compare the implementations against EACH OTHER rather than
against a frozen expectation, so neither can drift without failing.
"""
from __future__ import annotations

import base64
import json

import pytest

try:                     # real package in a checkout that has it
    from chain_receipt_core.canonical import canonical_json as producer_canon
except ImportError:      # standalone clone: the vendored copy IS the producer here
    from sagrada_mcp._vendor.chain_receipt_core.canonical import (
        canonical_json as producer_canon,
    )
from sagrada_preflight import receipt as R
from sagrada_preflight import standalone_verify as SV
from sagrada_preflight import verifier as V
from sagrada_preflight.gate import RepoGate

NFD_CAFE = "café"          # e + combining acute
NFC_CAFE = "café"           # precomposed — same text, different bytes

# NFD/NFC pairs, supplementary planes, and characters JSON escaping treats specially
TRICKY = [
    NFD_CAFE,
    NFC_CAFE,
    "\U0001f600 emoji",
    "line\nbreak\ttab",
    'quote"back\\slash',
    " control",
    "ß Straße ǅ",
]


@pytest.mark.parametrize("text", TRICKY)
def test_producer_and_standalone_canonicalize_identically(text):
    obj = {"k": text, "nested": [text, {"x": text}]}
    assert producer_canon(obj) == SV.canonical_json(obj)


def test_nfd_and_nfc_do_not_collide():
    """If either side normalized, these would hash alike and one could replace the other."""
    assert producer_canon({"k": NFD_CAFE}) != producer_canon({"k": NFC_CAFE})
    assert SV.canonical_json({"k": NFD_CAFE}) != SV.canonical_json({"k": NFC_CAFE})


@pytest.fixture()
def signed(tmp_path):
    (tmp_path / "decisions.sagrada").write_text("ban lib:boto3\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    return gate.check("write_file", {"content": "import boto3\n", "path": "b.py"})


def test_all_bundled_verifiers_accept_what_the_gate_mints(signed):
    assert R.verify_signature(signed)
    assert SV.verify(signed)["ok"]
    assert getattr(V.verify(signed), "ok", False)


@pytest.mark.parametrize("field", ["signature", "public_key"])
def test_all_bundled_verifiers_refuse_a_re_encoded_signature(field, signed):
    """One spelling per signature, enforced in every home — not just receipt.py."""
    rec = json.loads(json.dumps(signed))
    s = rec["signature"][field]
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    rec["signature"][field] = base64.urlsafe_b64encode(raw).decode()   # padded spelling
    if rec["signature"][field] == s:
        pytest.skip("no padding at this length")
    assert not R.verify_signature(rec)
    assert not SV.verify(rec)["ok"]
    assert not getattr(V.verify(rec), "ok", True)


def test_a_receipt_carrying_non_nfc_text_still_verifies(tmp_path):
    """The user-visible half: a repo whose rules contain NFD text must still work."""
    (tmp_path / "decisions.sagrada").write_text(f"ban lib:{NFD_CAFE}\n")
    gate = RepoGate(tmp_path, operator_version="test/0.0")
    rec = gate.check("write_file", {"content": "import json\n", "path": "b.py"})
    assert R.verify_signature(rec)
    assert SV.verify(rec)["ok"]
