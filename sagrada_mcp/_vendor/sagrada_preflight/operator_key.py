"""The repo operator key — `key_tier: "repo"`.

WHAT PROBLEM THIS SOLVES. The operator signed every receipt with a keypair minted fresh per
process. Each receipt therefore said "signed by key X" where X existed for one run and was never
seen again. That is a signature nobody can pin: it proves the bytes were not edited after signing,
and nothing whatsoever about who produced them. A four-model publish gate called the resulting
hook chain vacuous, and it was right.

WHAT THIS CLAIMS, EXACTLY. Not identity. *Continuity*: the same operator that has been writing
this repo's record since record #1 signed this one too. That is the claim the published KEYS.md
already frames keys around ("what a key adds is continuity"). Before this, every record carried a
different key and nothing looked odd, so a rewritten history was indistinguishable from a real one.

WHAT IT DOES NOT GIVE YOU, and each clause here is load-bearing:

  - Not authorship. A signature proves possession of a file, and files copy. A thief who reads
    .sagrada/operator_key once signs receipts indistinguishable from yours, forever, and rotation
    does not save you — rotating needs the old key, which they also have, so they can retire YOU
    with a perfectly valid handoff. Worse, the continuity claim then launders their records into
    your history retroactively. There is no revocation, no expiry, and no timestamp authority here.
  - Not tamper-evidence of the record. That comes from the receipt chain and works with no key
    at all.
  - Not detection of a wholesale swap of key AND history, unless the reader pinned a fingerprint
    out of band first. That is trust-on-first-use, the same leap ssh asks for.
  - Not anything at all until a verifier compares a receipt's `signature.public_key` against the
    committed `.pub`. This module supplies verify_history(); wiring it into the verify path is
    what makes the claim operative, and until that lands the key is pinnable in principle only.

The honest one-liner: *if you pinned this repo's fingerprint out of band, and the private key has
never left the machine, then a swap of the signing key shows up.* Everything after each comma is
doing work.

WHERE THE KEY LIVES, AND WHY THAT MATTERS. In the user's repo, not ours:

    .sagrada/operator_key       private, 0600, gitignored — we never see it
    .sagrada/operator_key.pub   public + fingerprint, COMMITTED next to the record it signs

This is the reason `repo` is a distinct tier rather than a use of `org`. An `org` key is
"announced here", in a registry we publish. A repo key is announced in the repo it signs for, so
it needs no registry, no CA, and no custody by us — the same "we never see it" shape as the record
itself. The trust model is SSH's: trust-on-first-use, then pin. The first pin is a leap; every
verification after it is not.

On the tier being safe to introduce: SCOPE_OF_CERTIFICATION reserves `key_tier` (with `witnesses[]`
and `verification_tier`) as a seam a trust layer can use "without a format change", and er1.schema
declares key_tier with `examples`, not `enum`. A `key_tier: "repo"` receipt was run through the
live immutable er1-verify 1.0.0 and verified identically to an `ephemeral` one.

Be precise about what that shows, because it is weaker than it first reads: er1-verify treats
key_tier as OPAQUE signed metadata and never inspects it, so the check proves the new tier costs
nothing at the published verifier — not that any verifier validates or understands it. That is
exactly the property wanted here (no re-publish of a frozen 1.0.0), but it is not endorsement.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

KEY_DIR = ".sagrada"
PRIVATE_NAME = "operator_key"
PUBLIC_NAME = "operator_key.pub"
HISTORY_NAME = "key_history.jsonl"

# Mirrors KEYS.md: sha256(raw public bytes), first 16 hex chars. Same function on both sides so a
# fingerprint printed by the operator can be pasted straight into a pin.
FINGERPRINT_LEN = 16


class KeyPermissionError(RuntimeError):
    """The private key is readable by someone other than its owner."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


_B64URL_KEY = re.compile(r"^[A-Za-z0-9_-]{43}$")


def fingerprint(public_b64: str) -> str:
    """Stable short name for a key. Identical formula to KEYS.md so the two are comparable.

    Strict on input: base64 decoding silently DROPS characters outside its alphabet, so without
    this an attacker-supplied key string and a legitimate one could collapse to the same
    fingerprint, and a pin would match something it was never shown.
    """
    if not isinstance(public_b64, str) or not _B64URL_KEY.match(public_b64):
        raise ValueError("public key must be 43 chars of unpadded base64url (32 raw bytes)")
    raw = base64.urlsafe_b64decode(public_b64 + "=")
    if len(raw) != 32:
        raise ValueError("Ed25519 public keys are 32 bytes")
    return hashlib.sha256(raw).hexdigest()[:FINGERPRINT_LEN]


def public_b64(sk: Ed25519PrivateKey) -> str:
    return _b64url(
        sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    )


def key_paths(repo_root: os.PathLike | str) -> Tuple[Path, Path, Path]:
    d = Path(repo_root) / KEY_DIR
    return d / PRIVATE_NAME, d / PUBLIC_NAME, d / HISTORY_NAME


def _check_permissions(priv: Path) -> None:
    """Refuse a world- or group-readable private key, the way ssh refuses one.

    A key anyone on the box can read still signs, so nothing would visibly break — which is
    exactly why this has to be an error rather than a warning. Skipped on Windows, where the
    POSIX mode bits do not carry this meaning.
    """
    if os.name == "nt":
        return
    mode = priv.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeyPermissionError(
            f"{priv} is accessible by group or others (mode {stat.filemode(mode)}). "
            f"A key others can read cannot support a continuity claim. Fix with: chmod 600 {priv}"
        )


def load_or_create(repo_root: os.PathLike | str) -> Tuple[Ed25519PrivateKey, str, bool]:
    """Return (private_key, public_b64, created_now).

    Creation is atomic via O_CREAT|O_EXCL: two operators starting at once cannot each mint a key
    and have the loser silently overwrite the winner, which would fork the repo's continuity claim
    at record #1 with nothing in the record to show it happened.
    """
    priv, pub, _ = key_paths(repo_root)
    priv.parent.mkdir(parents=True, exist_ok=True)
    # The key is only as private as the directory holding it; without this the dir takes the
    # process umask and a 0600 file can sit in a world-listable folder.
    try:
        os.chmod(priv.parent, 0o700)
    except OSError:
        pass

    # A symlink here means the bytes we sign with live somewhere we did not choose -- possibly
    # outside the repo, possibly writable by someone else. Adopting it silently would make the
    # continuity claim depend on a file the repo does not control.
    if priv.is_symlink() or pub.is_symlink():
        raise KeyPermissionError(
            f"{priv if priv.is_symlink() else pub} is a symlink; refusing to use a key whose "
            f"real location this repo does not control"
        )

    # THE SILENT GENESIS FORK. If the private key is gone but the committed public half is still
    # there, the old code fell through to the create branch: minted a brand-new key, overwrote
    # .pub, and wrote no succession entry. The repo's continuity claim silently restarted, and a
    # reader holding the old pin saw an unexplained key with no rotation to account for it. That
    # is exactly the state an attacker wants and it must never be reached by accident.
    if not priv.exists() and pub.exists():
        raise FileNotFoundError(
            f"{priv} is missing but {pub.name} is present. This repo has a committed operator "
            f"identity whose private key is gone -- minting a new one here would silently fork "
            f"the continuity claim with no signed handoff. Restore the key from backup, or "
            f"deliberately start a new identity by removing {pub.name} and {HISTORY_NAME} first."
        )

    if priv.exists():
        _check_permissions(priv)
        sk = serialization.load_pem_private_key(priv.read_bytes(), password=None)
        if not isinstance(sk, Ed25519PrivateKey):
            raise RuntimeError(f"{priv} is not an Ed25519 private key")
        return sk, public_b64(sk), False

    sk = Ed25519PrivateKey.generate()
    pem = sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    try:
        fd = os.open(priv, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        # Lost the race. The winner's key is the repo's key; adopt it rather than clobber it.
        _check_permissions(priv)
        sk2 = serialization.load_pem_private_key(priv.read_bytes(), password=None)
        if not isinstance(sk2, Ed25519PrivateKey):   # the main path guards this; so must the race
            raise RuntimeError(f"{priv} is not an Ed25519 private key")
        return sk2, public_b64(sk2), False
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    os.chmod(priv, 0o600)

    pb = public_b64(sk)
    _atomic_write_text(pub, json.dumps(
            {
                "algorithm": "ed25519",
                "public_key": pb,
                "fingerprint": fingerprint(pb),
                # Recorded at birth and carried forward through every rotation, so a reader can
                # tell a chain that starts where this repo started from one that has had its
                # earliest rotations deleted. Without it, truncation from the front is invisible
                # to anyone who has not independently pinned the genesis.
                "genesis_fingerprint": fingerprint(pb),
                "key_tier": "repo",
                "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "note": (
                    "Public half of this repo's operator key. Commit this file. It is what a "
                    "reader pins to check that one operator wrote this repo's whole record. "
                    "The private half is .sagrada/operator_key and must never be committed."
                ),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    # The docstring said this file was gitignored; nothing made that true unless the caller
    # happened to also call ensure_gitignored. The moment a private key exists is the moment to
    # protect it, not whenever someone remembers.
    try:
        ensure_gitignored(repo_root)
    except Exception:
        pass   # never let ignore bookkeeping cost the caller their key
    return sk, pb, True


def _atomic_write_text(path: Path, text: str) -> None:
    """Write via temp + fsync + os.replace. A half-written .pub is worse than a missing one:
    read_public and verify_history both raise on it, so the failure surfaces as a broken tool
    rather than an unverifiable repo."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_public(repo_root: os.PathLike | str) -> Optional[dict]:
    """The committed public half, or None. This is what a verifier pins against."""
    _, pub, _ = key_paths(repo_root)
    if not pub.exists():
        return None
    return json.loads(pub.read_text())


def _git(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, timeout=15
    )


def is_ignored(repo_root: os.PathLike | str, rel: str) -> Optional[bool]:
    """Ask GIT whether `rel` is ignored. None when there is no git or no work tree.

    The authority on what git ignores is git. An earlier version of this module decided the
    question by string-matching .gitignore lines, which is not the same question and got a
    different answer in five of fourteen real-repo scenarios — a nearer .gitignore with a
    negation, a pattern that matches the directory instead of the file, an already-tracked path.
    """
    root = Path(repo_root)
    if _git(root, "rev-parse", "--is-inside-work-tree").returncode != 0:
        return None
    return _git(root, "check-ignore", "-q", rel).returncode == 0


def is_tracked(repo_root: os.PathLike | str, rel: str) -> bool:
    """True when git already has this path in the index — gitignore does NOT untrack."""
    root = Path(repo_root)
    return _git(root, "ls-files", "--error-unmatch", rel).returncode == 0


def is_in_history(repo_root: os.PathLike | str, rel: str) -> bool:
    """True when this path was EVER committed on any ref — even if later removed from the index.

    `is_tracked` sees only the current index, so `git add .sagrada/operator_key` then
    `git rm --cached .sagrada/operator_key` reports untracked while the private key is still a
    reachable blob in the pack, readable by anyone who clones. Removing a secret from the index
    does not remove it from history; only a history rewrite (or key rotation) does. `git log
    --all` over the path finds any commit on any branch or tag that touched it. Returns False on
    a non-git tree (nothing was committed) and treats a git error conservatively as False — this
    is one input to exposure, and `is_tracked` covers the present-index case regardless.
    """
    root = Path(repo_root)
    if _git(root, "rev-parse", "--is-inside-work-tree").returncode != 0:
        return False
    r = _git(root, "log", "--all", "--oneline", "-1", "--", rel)
    return r.returncode == 0 and bool(r.stdout.strip())


def ensure_gitignored(repo_root: os.PathLike | str) -> dict:
    """Make sure the PRIVATE key cannot be committed, and VERIFY it with git.

    Returns a dict, not a bool, because the honest answer has more than one bit in it and the
    caller needs to be able to tell "I wrote a line" from "the key is actually safe". The old
    boolean conflated them: it reported success whenever it had appended text, which is a claim
    about this function's own behaviour rather than about git's. A guard whose return value
    cannot distinguish "guarded" from "went through the motions" is the exact failure this
    codebase keeps finding in other people's code.

    Keys in the result:
      wrote        — a pattern was appended to .gitignore
      ignored      — git confirms the private key is ignored (None if not a git work tree)
      tracked      — git already has it in the index, where ignoring is powerless
      public_ok    — the PUBLIC half is still committable (it is the anchor; ignoring it
                     silently would remove the thing a reader pins)
      safe         — the only field worth branching on
      warnings     — human-readable reasons safe is False
    """
    root = Path(repo_root)
    gi = root / ".gitignore"
    line = f"{KEY_DIR}/{PRIVATE_NAME}"
    priv_rel, pub_rel = f"{KEY_DIR}/{PRIVATE_NAME}", f"{KEY_DIR}/{PUBLIC_NAME}"

    wrote = False
    if is_ignored(root, priv_rel) is not True:
        existing = gi.read_text().splitlines() if gi.exists() else []
        with gi.open("a") as f:
            if existing and existing[-1].strip():
                f.write("\n")
            f.write("# private half of the repo operator key — signing continuity depends on\n")
            f.write(f"# this staying local. The public half ({pub_rel}) SHOULD be committed.\n")
            f.write("/" + line + "\n")     # rooted, so a nested .gitignore is less likely to win
            f.write(f"!/{pub_rel}\n")      # and the anchor stays committable
        wrote = True

    ignored = is_ignored(root, priv_rel)
    tracked = is_tracked(root, priv_rel)
    in_history = is_in_history(root, priv_rel)
    public_ignored = is_ignored(root, pub_rel)
    public_ok = public_ignored is not True

    warnings = []
    if ignored is None:
        warnings.append(
            "not a git work tree — nothing enforces that the private key stays out of a commit"
        )
    elif not ignored:
        warnings.append(
            f"git still does not ignore {priv_rel} (a nearer .gitignore or a negation may "
            f"override the rule) — check with: git check-ignore -v {priv_rel}"
        )
    if tracked:
        warnings.append(
            f"{priv_rel} is ALREADY TRACKED by git; ignoring does not untrack. The private key "
            f"is in history. Rotate it, and remove it with: git rm --cached {priv_rel}"
        )
    if in_history and not tracked:
        warnings.append(
            f"{priv_rel} is not in the current index but WAS committed and remains in git "
            f"history — the private key is still recoverable from the pack by anyone who clones. "
            f"Removing it from the index did not remove it from history. Rotate the key; purging "
            f"history (git filter-repo / BFG) removes the old blob but the exposed key must be "
            f"retired regardless"
        )
    if not public_ok:
        warnings.append(
            f"{pub_rel} is ignored, so the public half a reader pins would never be committed — "
            f"the continuity claim has no anchor"
        )

    return {
        "wrote": wrote,
        "ignored": ignored,
        "tracked": tracked,
        "in_history": in_history,
        "public_ok": public_ok,
        "safe": bool(ignored) and not tracked and not in_history and public_ok,
        "warnings": warnings,
    }


def rotate(repo_root: os.PathLike | str, *, sequence_number: int) -> dict:
    """Replace the repo key, leaving a SIGNED succession entry behind.

    Rotation is the moment a continuity claim is most attackable: if a new key can simply start
    signing, then "the key changed" is indistinguishable from "someone else took over", and the
    pin a reader made becomes noise they learn to click through. So the OUTGOING key signs a
    statement naming its successor, and that statement lands in the record. A key swap without a
    valid succession entry is exactly what a pinned reader should reject.
    """
    priv, pub, hist = key_paths(repo_root)
    if not priv.exists():
        raise FileNotFoundError(f"no key to rotate at {priv}")
    _check_permissions(priv)
    old_sk = serialization.load_pem_private_key(priv.read_bytes(), password=None)
    old_pub = public_b64(old_sk)

    new_sk = Ed25519PrivateKey.generate()
    new_pub = public_b64(new_sk)

    if not isinstance(sequence_number, int) or isinstance(sequence_number, bool):
        raise ValueError("sequence_number must be an int")
    prior = succession_chain(repo_root)
    last_seq = prior[-1]["statement"]["effective_at_sequence_number"] if prior else -1
    if sequence_number <= last_seq:
        # Signed-but-unchecked ordering is how a rollback gets in: republish an OLD statement and
        # a reader who only checks signatures sees a valid handoff to a key the operator retired.
        raise ValueError(
            f"sequence_number must increase (last rotation was at {last_seq}, got {sequence_number})"
        )

    genesis = read_public(repo_root)
    genesis_fp = (genesis or {}).get("genesis_fingerprint") or fingerprint(old_pub)

    statement = {
        "type": "key_succession",
        # Binds this statement to ONE repo. Without it a genuine handoff is a portable artifact:
        # copy it into any other repo and it verifies there too, because nothing inside it says
        # which record it belongs to.
        "repo_genesis": genesis_fp,
        "predecessor": {"public_key": old_pub, "fingerprint": fingerprint(old_pub)},
        "successor": {"public_key": new_pub, "fingerprint": fingerprint(new_pub)},
        "effective_at_sequence_number": sequence_number,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    # Signed over the canonical bytes of the statement, by the key being retired.
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    statement["signature"] = {
        "algorithm": "ed25519",
        "public_key": old_pub,
        "signature": _b64url(old_sk.sign(payload)),
    }

    # ORDER MATTERS AND THE OLD ORDER LOST KEYS. Previously this appended the handoff, unlinked
    # the private key, then recreated it — so a crash in the middle left a repo with a signed
    # succession to a key that had never been written and no key at all on disk: unrecoverable,
    # and the record it was protecting becomes unsignable forever. Write the successor to a temp
    # file and fsync it FIRST, then record the handoff, then atomically replace. Every crash point
    # now leaves either the old key intact or the new key present.
    tmp = priv.with_suffix(".new")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(
            new_sk.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        f.flush()
        os.fsync(f.fileno())

    with hist.open("a") as f:
        f.write(json.dumps(statement, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())

    os.replace(tmp, priv)          # atomic; the old key is never absent
    os.chmod(priv, 0o600)
    _atomic_write_text(pub, json.dumps(
            {
                "algorithm": "ed25519",
                "public_key": new_pub,
                "fingerprint": fingerprint(new_pub),
                "key_tier": "repo",
                "genesis_fingerprint": genesis_fp,
                "created_at": statement["created_at"],
                "succeeds": fingerprint(old_pub),
                "note": (
                    "Public half of this repo's operator key. Commit this file. This key succeeds "
                    f"{fingerprint(old_pub)}; the signed handoff is in {HISTORY_NAME}."
                ),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    return statement


def _no_duplicate_keys(pairs):
    """object_pairs_hook that refuses a duplicated key instead of silently keeping the last.

    Mirrors the rule er1_verify already enforces on receipts: a document whose text does not have
    one unambiguous reading is refused rather than guessed at.
    """
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"duplicate object key in succession statement: {k!r}")
        seen[k] = v
    return seen


def verify_succession(statement: dict) -> bool:
    """Check one succession entry: did the RETIRING key actually authorize this successor?

    Without this the history file is a list of assertions anyone could append to.
    """
    if not isinstance(statement, dict) or statement.get("type") != "key_succession":
        # Nothing read the type before, so any signed object carrying predecessor/successor keys
        # was accepted as a handoff — a signature over one kind of claim reused as another.
        return False
    # EVERYTHING from here down runs inside the try. This function's whole contract is that it
    # returns a verdict; the payload used to be built above the guard, so a statement with a
    # non-serialisable value raised out of a function whose signature says `-> bool` and took the
    # caller down instead of failing the entry.
    try:
        sig = statement.get("signature")
        if not isinstance(sig, dict):
            return False
        # The signature block is NOT covered by the signature (the whole key is stripped before
        # signing), so any extra field an attacker puts inside it rides along unsigned and
        # unnoticed. Only the three fields that mean something are permitted to exist.
        if set(sig) != {"algorithm", "public_key", "signature"}:
            return False
        if sig.get("algorithm") != "ed25519":
            return False

        # The fingerprints travel inside the statement but were never checked against the keys
        # they sit beside, so a chain could name one key and display another to anyone reading
        # fingerprints rather than raw keys.
        for role in ("predecessor", "successor"):
            block = statement.get(role)
            if not isinstance(block, dict) or set(block) != {"public_key", "fingerprint"}:
                return False
            if block["fingerprint"] != fingerprint(block["public_key"]):
                return False

        # The signer must be the PREDECESSOR. A statement signed by the incoming key would let a
        # new key appoint itself, which is the whole attack.
        if sig["public_key"] != statement["predecessor"]["public_key"]:
            return False

        body = {k: v for k, v in statement.items() if k != "signature"}
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        raw_pub = base64.urlsafe_b64decode(sig["public_key"] + "=")
        raw_sig = base64.urlsafe_b64decode(sig["signature"] + "=" * (-len(sig["signature"]) % 4))
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(raw_sig, payload)
        return True
    except Exception:
        return False


def succession_chain(repo_root: os.PathLike | str) -> list:
    """Every succession entry, oldest first, each annotated with whether it verifies IN ISOLATION.

    Per-entry validity is necessary and NOT sufficient — see verify_history. Callers deciding
    whether to trust a key should use verify_history, not this.
    """
    _, _, hist = key_paths(repo_root)
    if not hist.exists():
        return []
    out = []
    for line in hist.read_text().splitlines():
        if not line.strip():
            continue
        try:
            # Reject duplicate object keys. The line on disk is re-parsed and re-serialised before
            # verification, so the bytes that get checked are not the bytes that were stored: with
            # last-wins parsing, a line can carry a decoy field a reader sees and the signature
            # check never does. json.loads keeps the last silently unless asked not to.
            s = json.loads(line, object_pairs_hook=_no_duplicate_keys)
        except (json.JSONDecodeError, ValueError):
            # Attacker-controlled input must produce a VERDICT, not a traceback. A crash here
            # reads as "the tool is broken" rather than "this history is not trustworthy", and
            # the two get handled very differently by whoever is on call.
            out.append({"statement": None, "valid": False, "malformed": True})
            continue
        out.append({"statement": s, "valid": verify_succession(s)})
    return out


def verify_history(repo_root: os.PathLike | str, *, pinned_fingerprint: Optional[str] = None) -> dict:
    """Verify the succession entries form ONE UNBROKEN CHAIN ending at the committed public key.

    Per-entry signature checking is not enough, and believing otherwise is the bug this function
    exists to close. `verify_succession` only asks "is this statement signed by the predecessor it
    NAMES?" — so anyone can mint two fresh keys A and B, sign "A hands off to B" with A, append it,
    and it validates on its own terms. Nothing in that statement ties A to this repo.

    A chain is only worth something if it is anchored at both ends: each entry's predecessor must
    be the previous entry's successor, and the last successor must be the key actually committed
    in operator_key.pub. Then an inserted or reordered entry breaks a link and is visible.

    Pass `pinned_fingerprint` (what the reader recorded on first use) to also anchor the OLD end:
    without it a chain is internally consistent but says nothing about whether it is *your* repo's
    chain — a wholesale replacement of key + history verifies perfectly.
    """
    pub_doc = read_public(repo_root)
    if pub_doc is None:
        return {"ok": False, "reason": "no committed public key to anchor the chain"}
    current = pub_doc["public_key"]

    entries = succession_chain(repo_root)
    bad = [i for i, e in enumerate(entries) if not e["valid"]]
    if bad:
        return {"ok": False, "reason": f"entries with invalid signatures at index {bad}"}

    declared_genesis_early = pub_doc.get("genesis_fingerprint")
    if not entries:
        # No history is only innocent if the current key IS the genesis. Otherwise the key has
        # demonstrably changed and the rotations that would explain it are gone — which is exactly
        # what an attacker holding the current key achieves by deleting one file. Before the .pub
        # recorded its genesis there was nothing to compare against, so this read as a clean
        # "never rotated" to any reader who had not independently pinned something.
        if declared_genesis_early and declared_genesis_early != fingerprint(current):
            return {
                "ok": False,
                "reason": f"this repo's genesis is {declared_genesis_early} but the committed key "
                          f"is {fingerprint(current)} and there are no rotations to explain it — "
                          f"the succession history is missing",
                "genesis": declared_genesis_early,
                "current": fingerprint(current),
                "rotations": 0,
            }
        ok = pinned_fingerprint in (None, fingerprint(current))
        return {
            "ok": ok,
            "reason": "genesis key, never rotated" if ok
                      else f"pinned {pinned_fingerprint} but repo presents {fingerprint(current)}",
            "genesis": fingerprint(current),
            "current": fingerprint(current),
            "rotations": 0,
        }

    # Every entry must belong to THIS repo's chain, and they must be strictly ordered. Both were
    # signed and neither was read, which made a genuine statement portable between repos and an
    # old statement replayable to roll the key backwards.
    declared_genesis = pub_doc.get("genesis_fingerprint")
    last_seq = -1
    for i, e in enumerate(entries):
        s = e["statement"]
        seq = s.get("effective_at_sequence_number")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= last_seq:
            return {"ok": False, "reason": f"entry {i} does not advance the sequence number"}
        last_seq = seq
        if declared_genesis and s.get("repo_genesis") != declared_genesis:
            return {"ok": False, "reason": f"entry {i} belongs to a different repo's key chain"}
        if s["predecessor"]["public_key"] == s["successor"]["public_key"]:
            return {"ok": False, "reason": f"entry {i} succeeds itself"}

    for i in range(1, len(entries)):
        prev_succ = entries[i - 1]["statement"]["successor"]["public_key"]
        this_pred = entries[i]["statement"]["predecessor"]["public_key"]
        if prev_succ != this_pred:
            return {"ok": False, "reason": f"broken link between entry {i-1} and {i}"}

    last_succ = entries[-1]["statement"]["successor"]["public_key"]
    if last_succ != current:
        return {
            "ok": False,
            "reason": "the committed public key is not the end of the succession chain — "
                      "a key changed without a signed handoff",
        }

    genesis = entries[0]["statement"]["predecessor"]["public_key"]
    # The chain must start where the repo started. Without this a genesis-pinned reader accepts
    # any PREFIX of the true chain, so a key-holder who was retired can delete the rotation that
    # retired them and still verify — the pin catches the start and the link check catches the
    # middle, but nothing caught a chain that simply stopped early.
    if declared_genesis and fingerprint(genesis) != declared_genesis:
        return {
            "ok": False,
            "reason": f"chain starts at {fingerprint(genesis)} but this repo's genesis is "
                      f"{declared_genesis} — rotations are missing from the front",
        }
    # A pin anywhere in the chain is a real pin: a reader who first saw an intermediate key is not
    # wrong, they just joined late. Rejecting them pushed people toward ignoring the warning.
    chain_fps = {fingerprint(genesis)} | {
        fingerprint(e["statement"]["successor"]["public_key"]) for e in entries
    }
    if pinned_fingerprint is not None and pinned_fingerprint not in chain_fps:
        return {
            "ok": False,
            "reason": f"pinned {pinned_fingerprint} appears nowhere in this chain "
                      f"(genesis {fingerprint(genesis)}, current {fingerprint(current)})",
        }

    return {
        "ok": True,
        "reason": f"unbroken chain of {len(entries)} rotation(s)",
        "genesis": fingerprint(genesis),
        "current": fingerprint(current),
        "rotations": len(entries),
    }


__all__ = [
    "verify_history", "is_ignored", "is_tracked",
    "load_or_create", "read_public", "ensure_gitignored", "rotate",
    "verify_succession", "succession_chain", "fingerprint", "public_b64",
    "key_paths", "KeyPermissionError",
]
