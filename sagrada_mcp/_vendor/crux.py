"""The `.crux` artifact — schema ``crux/v0`` — the distill kit's on-disk unit.

One `transform` run of one repo HEAD emits one artifact directory:

    <name>.crux/
      manifest.json    schema tag, kit version, source repo HEAD+date, counts,
                       state_root over the belief records, per-file sha256 of
                       everything under the determinism contract
      events/          the claim-stream corpus (*.jsonl + CORPUS_MANIFEST.json)
                       — byte-identical to the flat corpus `grade`/`distill`
                       already consume, just moved under the artifact
      timelines.json   per file: {field: [segments]}, dead keys, restorations —
                       the KIT loader's fold (`distill._load_pages`), honoring
                       each file's recorded norm_key mode
      catches.json     zombies + restorations + dead values, each with its
                       commit/date evidence
      receipts/        ONE signed ER1 transform receipt over the state_root
                       (chain pattern from deposition/receipts.py; key is the
                       deterministic DEMO key — REPRODUCIBILITY, not identity and
                       not tamper-resistance: the phrase is public, so anyone can
                       re-derive the key and re-sign a modified artifact)
      mind/            hook: `distill` writes weights+manifest here when given
                       the artifact (OUTSIDE the determinism contract)
      report/          hook: `grade` writes battery output here (OUTSIDE the
                       determinism contract)

DETERMINISM CONTRACT: everything except mind/ and report/ is a pure function
of the source repo HEAD — two transforms of the same HEAD are byte-identical
(the receipt's created_at is pinned to the HEAD commit date, so even the
receipt bytes repeat). The manifest's sha256 map covers exactly the files
inside the contract. Receipts attest inputs + configuration, never weights.

Everything here is stdlib + the existing receipt substrate
(`sagrada_preflight.receipt` / `sagrada_preflight.conflict` /
`chain_receipt_core.canonical`) — no new dependencies.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CRUX_SCHEMA = "crux/v0"
CATCHES_SCHEMA = "crux-catches/v0"
TIMELINES_SCHEMA = "crux-timelines/v0"
CHAIN_SEED = b"crux/v0"
KEY_PHRASE = "sagrada-distill/crux-v0/ephemeral"

# Directories OUTSIDE the determinism contract (never hashed into manifest.json).
MUTABLE_DIRS = ("mind", "report")


# --- source repo identity -----------------------------------------------------

def head_info(repo_path) -> Tuple[str, str]:
    """(HEAD sha, HEAD commit date as UTC ISO-8601) — ('','') if no commits.

    The commit date (not wall clock) becomes the receipt's created_at, which is
    what makes the whole artifact a pure function of the repo HEAD."""
    out = subprocess.run(
        ["git", "-C", str(repo_path), "log", "-1", "--format=%H %ct"],
        capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        return "", ""
    sha, ts = out.stdout.split()
    iso = datetime.datetime.fromtimestamp(
        int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return sha, iso


# --- catches: the zombie/restoration/dead grain with evidence ------------------

def _ev(seg: Optional[dict]) -> Optional[dict]:
    """Commit/date evidence carried by one segment (its opening moment)."""
    if seg is None:
        return None
    return {"idx": seg.get("start_idx"), "ts": seg.get("start_ts"),
            "ref": seg.get("ref")}


def collect_catches(pages: Dict[str, dict]) -> dict:
    """The catch ledger from the kit loader's fold (`distill._load_pages`).

    zombies       distinct (entity, field, key) that died and CAME BACK — a
                  key holding >=2 segments of one timeline. Covers BOTH kinds
                  of death: superseded by another value (the A->B->A
                  downgrade) and retracted outright (value -> GAP -> value,
                  the deposition rule pattern). First retract + last re-add
                  evidence, plus whether the key is dead again now.
    restorations  the N4-flagged re-add events only (a substantive DIFFERENT
                  value in between — the frozen r2ap restoration definition;
                  gap-mediated re-adds are zombies but not N4 restorations)
    dead          keys whose last segment is not the current one, with the
                  evidence of the segment that superseded/retracted them

    `catches` counts distinct (entity, field, key) issues across zombies ∪
    dead (a zombie that died again is one catch, not two). Deterministic:
    sorted by entity, field, then key order.
    """
    zombies: List[dict] = []
    restorations: List[dict] = []
    dead: List[dict] = []
    caught = set()

    for entity in sorted(pages):
        page = pages[entity]
        for field in sorted(page["fields"]):
            segs = page["fields"][field]
            dead_keys = page["dead"].get(field, set())

            occ: Dict[str, List[int]] = {}
            for i, s in enumerate(segs):
                k = s["key"]
                if k is not None:
                    occ.setdefault(k, []).append(i)
                if s.get("restoration"):
                    j = occ[k][-2]                       # previous occurrence
                    died = segs[j + 1]
                    restorations.append({
                        "entity": entity, "field": field, "key": k,
                        "value": s["value"],
                        "retracted": _ev(died),
                        "superseded_by": died["value"],
                        "restored": _ev(s),
                    })

            # dead-then-readded keys (equal keys never fold adjacent, so a
            # 2nd occurrence always has a death segment between them)
            for k in sorted(occ):
                idxs = occ[k]
                if len(idxs) < 2:
                    continue
                died = segs[idxs[0] + 1]
                zombies.append({
                    "entity": entity, "field": field, "key": k,
                    "value": segs[idxs[-1]]["value"],
                    "n_revivals": len(idxs) - 1,
                    "retracted": _ev(died),
                    "superseded_by": died["value"],      # None == retracted
                    "restored": _ev(segs[idxs[-1]]),
                    "dead_again": k in dead_keys,
                })
                caught.add((entity, field, k))

            # currently-dead keys, with the segment that superseded them
            # (and the field's value TODAY — a retraction may have been
            # followed much later by a different value)
            for k in sorted(dead_keys):
                j = occ[k][-1]
                died = segs[j + 1]
                dead.append({
                    "entity": entity, "field": field, "key": k,
                    "value": segs[j]["value"],
                    "retracted": _ev(died),
                    "superseded_by": died["value"],
                    "current": segs[-1]["value"],
                    "came_back": len(occ[k]) > 1,
                })
                caught.add((entity, field, k))

    return {
        "schema": CATCHES_SCHEMA,
        "counts": {"zombies": len(zombies), "restorations": len(restorations),
                   "dead": len(dead), "catches": len(caught)},
        "zombies": zombies,
        "restorations": restorations,
        "dead": dead,
    }


def timelines_doc(pages: Dict[str, dict]) -> dict:
    """The per-file timelines as JSON: {field: [segments]}, dead keys (sorted
    lists), restoration indices — exactly the kit loader's fold, so a reader
    never has to re-run the fold to see what the artifact saw."""
    out: Dict[str, dict] = {}
    for entity in sorted(pages):
        page = pages[entity]
        out[entity] = {
            "category": page["meta"].get("category"),
            "norm_key": page["meta"].get("norm_key", "frozen"),
            "fields": {f: page["fields"][f] for f in sorted(page["fields"])},
            "dead": {f: sorted(page["dead"][f]) for f in sorted(page["dead"])},
            "restorations": {
                f: [i for i, s in enumerate(page["fields"][f])
                    if s.get("restoration")]
                for f in sorted(page["fields"])
                if any(s.get("restoration") for s in page["fields"][f])},
        }
    return {"schema": TIMELINES_SCHEMA, "pages": out}


# --- the belief state + its receipt -------------------------------------------

def belief_records(pages: Dict[str, dict]) -> List[dict]:
    """The artifact's belief state as canonical receipt records: one ACTIVE
    record per (entity, field) holding the current value, one SUPERSEDED
    record per dead key. `state_root` over this list is what the transform
    receipt attests. Sorted by belief_id — order-stable by construction."""
    from sagrada_preflight import conflict as C

    recs: List[dict] = []
    for entity in sorted(pages):
        page = pages[entity]
        for field in sorted(page["fields"]):
            segs = page["fields"][field]
            cur = segs[-1]["value"] if segs else None
            recs.append(C.belief_to_record(C.TypedBelief(
                belief_id=f"claim:{entity}/{field}",
                entity=f"{entity}/{field}", rule=C.RULE_EQUALS,
                value=cur if cur is not None else "",
                status=C.STATUS_ACTIVE,
                source_kind=C.SOURCE_DETERMINISTIC)))
            for k in sorted(page["dead"].get(field, set())):
                recs.append(C.belief_to_record(C.TypedBelief(
                    belief_id=f"dead:{entity}/{field}/{k}",
                    entity=f"{entity}/{field}", rule=C.RULE_EQUALS,
                    value=k, status=C.STATUS_SUPERSEDED,
                    source_kind=C.SOURCE_DETERMINISTIC)))
    recs.sort(key=lambda r: r["belief_id"])
    return recs


def transform_receipt(*, records: List[dict], name: str, head: str,
                      head_date: str, kit_version: str) -> dict:
    """ONE signed ER1 receipt attesting the transform's belief state.

    Chain pattern from deposition/receipts.py: deterministic DEMO key from a
    public phrase (key_tier "ephemeral" — proves REPRODUCIBILITY, never identity
    and never tamper-resistance). The phrase is in this source, so the signature
    adds no security a motivated party could not reproduce: anyone can re-derive
    the key and re-sign a modified artifact. What makes the artifact tamper-EVIDENT
    is the content-addressed state_root and the chain, not this signature — the
    signature only witnesses that the bytes are a deterministic function of the
    repo HEAD (chain root from a fixed seed, sequence 0, created_at = the HEAD
    commit date). The frozen er1-spec verifiers recompute the verdict (no asserts
    -> ALLOW/COHERENT), the state_root, the action binding, and the signature
    offline; an authenticity claim would require a private, independently pinned
    operator key, which a public demo artifact deliberately does not carry.
    """
    from sagrada_preflight import receipt as R
    from deposition.receipts import deterministic_key

    root = R.state_root(records)
    chain_root = R.chain_root_from_seed(CHAIN_SEED)
    action = {"tool": "sagrada-distill", "asserts": {},
              "resource": f"crux:{name}@{head[:8]}#state:{root[7:15]}"}
    decision = {"verdict": "ALLOW", "reason_code": "COHERENT",
                "conflicting_belief_id": None, "entity": None,
                "current": None, "proposed": None}
    unsigned = R.build_receipt(
        decision=decision, beliefs=records, action=action,
        pre_state_root=root, post_state_root=root,
        prev_receipt_hash=chain_root, chain_root_hash=chain_root,
        sequence_number=0, operator_version=kit_version,
        receipt_id=f"crux-transform-{head[:8] or 'worktree'}",
        created_at=head_date or "1970-01-01T00:00:00Z")
    return R.sign(unsigned, deterministic_key(KEY_PHRASE))


# --- assembly -------------------------------------------------------------------

def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n")
    tmp.replace(path)


def fresh_artifact(art_dir: Path) -> Path:
    """Prepare (and clean) an artifact dir so a re-transform never inherits
    stale files: removes prior events/*.jsonl + CORPUS_MANIFEST, timelines,
    catches, receipts and manifest. mind/ and report/ are left alone (they
    are outside the determinism contract). Returns the events/ dir."""
    art_dir = Path(art_dir)
    ev = art_dir / "events"
    if ev.exists():
        for p in sorted(ev.glob("*.jsonl")):
            p.unlink()
        cm = ev / "CORPUS_MANIFEST.json"
        if cm.exists():
            cm.unlink()
    for name in ("timelines.json", "catches.json", "manifest.json"):
        p = art_dir / name
        if p.exists():
            p.unlink()
    rd = art_dir / "receipts"
    if rd.exists():
        for p in sorted(rd.glob("*.er1.json")):
            p.unlink()
    ev.mkdir(parents=True, exist_ok=True)
    return ev


def write_artifact(art_dir: Path, *, name: str, repo: Path,
                   pages: Dict[str, dict], catches: dict, n_streams: int,
                   n_events: int, kit_version: str) -> dict:
    """Write timelines/catches/receipts/manifest around an already-written
    events/ corpus; create the mind/ and report/ hooks. Returns the manifest.

    Call order matters for the hash closure: events are on disk before this,
    then timelines + catches + the signed receipt, and manifest.json (the
    per-file sha256 map + state_root) is written LAST, over all of them.
    """
    from chain_receipt_core.canonical import canonical_json
    from sagrada_preflight import receipt as R

    art_dir = Path(art_dir)
    head, head_date = head_info(repo)

    _write_json(art_dir / "timelines.json", timelines_doc(pages))
    _write_json(art_dir / "catches.json", catches)

    records = belief_records(pages)
    root = R.state_root(records)
    receipt = transform_receipt(records=records, name=name, head=head,
                                head_date=head_date, kit_version=kit_version)
    rec_rel = f"receipts/{receipt['receipt_id']}.er1.json"
    rec_path = art_dir / rec_rel
    rec_path.parent.mkdir(parents=True, exist_ok=True)
    rec_path.write_bytes(canonical_json(receipt))

    (art_dir / "mind").mkdir(exist_ok=True)     # hook: distill writes here
    (art_dir / "report").mkdir(exist_ok=True)   # hook: grade writes here

    files = {}
    for sub in ("events", "receipts"):
        for p in sorted((art_dir / sub).iterdir()):
            if p.is_file() and not p.name.startswith("."):
                files[f"{sub}/{p.name}"] = hashlib.sha256(
                    p.read_bytes()).hexdigest()
    for fname in ("timelines.json", "catches.json"):
        files[fname] = hashlib.sha256((art_dir / fname).read_bytes()).hexdigest()

    n_fields = sum(len(p["fields"]) for p in pages.values())
    n_segments = sum(len(segs) for p in pages.values()
                     for segs in p["fields"].values())
    manifest = {
        "schema": CRUX_SCHEMA,
        "kit_version": kit_version,
        "name": name,
        "source": {"repo": str(Path(repo).resolve()), "head": head,
                   "head_date": head_date},
        "counts": {"streams": n_streams, "events": n_events,
                   "fields": n_fields, "segments": n_segments,
                   **catches["counts"]},
        "state_root": root,
        "receipt": rec_rel,
        "files": files,
        "determinism": {"excludes": [d + "/" for d in MUTABLE_DIRS],
                        "note": "byte-identical per repo HEAD; "
                                "created_at pinned to the HEAD commit date"},
    }
    _write_json(art_dir / "manifest.json", manifest)
    return manifest


def verify_artifact(art_dir: Path) -> dict:
    """Recompute the manifest's sha256 map + state_root; raise on any drift.
    (The receipt itself is verified by the frozen er1-spec verifiers —
    `python er1-spec/er1_verify.py <artifact>/receipts/*.er1.json`.)"""
    from sagrada_preflight import receipt as R

    art_dir = Path(art_dir)
    man = json.loads((art_dir / "manifest.json").read_text())
    if man.get("schema") != CRUX_SCHEMA:
        raise RuntimeError(f"not a {CRUX_SCHEMA} artifact: {art_dir}")
    for rel, want in sorted(man["files"].items()):
        p = art_dir / rel
        if not p.exists():
            raise RuntimeError(f"crux drift: {rel} missing")
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        if got != want:
            raise RuntimeError(f"crux drift: {rel} sha256 mismatch")
    receipt = json.loads((art_dir / man["receipt"]).read_text())
    if R.state_root(receipt["beliefs"]) != man["state_root"]:
        raise RuntimeError("crux drift: state_root mismatch vs receipt beliefs")
    return man


def is_artifact(path) -> bool:
    """True iff `path` is a crux/v0 artifact directory."""
    p = Path(path)
    man = p / "manifest.json"
    if not (p / "events").is_dir() or not man.exists():
        return False
    try:
        return json.loads(man.read_text()).get("schema") == CRUX_SCHEMA
    except (json.JSONDecodeError, OSError):
        return False


def resolve_corpus(path) -> Path:
    """A verb pointed at a `.crux` artifact reads its events/ corpus; a flat
    corpus dir passes through unchanged."""
    p = Path(path)
    return p / "events" if is_artifact(p) else p
