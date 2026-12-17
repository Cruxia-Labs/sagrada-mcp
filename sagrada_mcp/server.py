"""Sagrada MCP Server — Model Context Protocol integration for Claude Code.

Exposes reasoning tracking tools and state resources via MCP.

Run with:
    python -m sagrada_mcp.server

Configure in Claude Desktop:
    {
      "mcpServers": {
        "sagrada": {
          "command": "python",
          "args": ["-m", "sagrada_mcp.server"],
          "env": { "SAGRADA_PROJECT": "/path/to/project" }
        }
      }
    }

CRITICAL: Never print to stdout — corrupts JSON-RPC. All logging via stderr.
"""

import json
import logging
import os
import sys
from pathlib import Path
from typing import Optional

from mcp.server.fastmcp import FastMCP

# VENDORED FIRST, and no fallback to the bare names. This is deliberate, and it is
# the opposite of the usual convention.
#
# `sagrada_preflight` decides HALT/ALLOW and signs the receipt; `sagrada_tracker`
# holds the reasoning state. Neither name is claimed on PyPI. An installed package
# answering to either name would therefore be a package we did not write, silently
# replacing the gate — dependency confusion aimed squarely at the security-critical
# component. Importing bare names first is what makes that substitution possible, so
# we do not do it.
#
# The positive form of the same rule: a receipt stamped `sagrada-mcp/0.3` must have
# been produced by the code that shipped inside sagrada-mcp 0.3 — the copy this
# repo's tests run against and reviewers read. Resolving to whatever happens to be
# importable breaks that correspondence, which is the product claim, not just a
# hardening nicety.
#
# Consequence: a monorepo checkout no longer shadows these with its live sources.
# That is intended — this repo IS the published artifact. See _vendor/README.md for
# the swap-for-real-dependency plan, which deletes these lines rather than reordering
# them.
from sagrada_mcp._vendor.sagrada_tracker.config import TrackerConfig
from sagrada_mcp._vendor.sagrada_tracker.tracker import ReasoningTracker

# The preflight gate (folded in from the former sagrada-gate server).
from sagrada_mcp._vendor.sagrada_preflight.gate import RepoGate, suggest_fix
from sagrada_mcp._vendor.sagrada_preflight.verifier import verify as _preflight_verify
from sagrada_mcp._vendor.sagrada_preflight import receipt as _preflight_receipt
from sagrada_mcp._vendor.sagrada_preflight import operator_key as _operator_key
from sagrada_mcp._vendor.sagrada_preflight import conflict as _preflight_conflict

# FROZEN CONTRACT (glass-box plan, master-sequence contract 2): the producer id
# this server writes into every receipt, and the reason-code vocabulary
# (SUPERSEDED_VALUE / BANNED_ENTITY / CONSTRAINT_VIOLATION) the demo page
# renders. Renaming either silently breaks receipt consumers.
PRODUCER_ID = "sagrada-mcp/0.3"

# Configure logging to stderr only
logging.basicConfig(stream=sys.stderr, level=logging.INFO)
logger = logging.getLogger(__name__)

# Create the MCP server
mcp = FastMCP(
    "sagrada",
    instructions=(
        "Governed memory and a verifiable record for this repo. In order of "
        "leverage:\n"
        "1. preflight_action(tool, args) — call BEFORE executing any "
        "consequential tool call (deploy, install, write, run). It checks the "
        "call against the repo's typed beliefs in a few milliseconds and returns ALLOW or "
        "HALT with a signed receipt. On HALT: do not execute; apply the "
        "returned fix, or tell the user what rule blocked it and why. Every "
        "verdict is appended to .sagrada/receipts.jsonl, and any receipt can "
        "be independently checked offline with `uvx er1-verify <file>` or the "
        "verify_receipt tool — the verdict recomputes and the receipt is "
        "tamper-evident (pin the operator key to also prove authorship).\n"
        "2. Deterministic reads of the repo's revision record — questions a "
        "file snapshot can never answer: what a value was on any date "
        "(repo_asof, takes natural-language dates like '6 months ago'), what "
        "replaced it and when (what_replaced), and whether a rule you just "
        "read died and came back (stale_rule_check). Every answer carries a "
        "state_root + signed receipt, verifiable offline (crux_status shows "
        "the record and the verify command).\n"
        "3. The reasoning-state tracker family (track_/query_/check_/verify_ "
        "tools) for recording design decisions as you work and catching "
        "contradictions before they land.\n"
        "list_beliefs shows what the gate currently enforces."
    ),
)

# Global tracker instance (singleton per server process)
_tracker: Optional[ReasoningTracker] = None


def _get_tracker() -> ReasoningTracker:
    """Get or create the global tracker instance."""
    global _tracker
    if _tracker is None:
        project_path = os.environ.get("SAGRADA_PROJECT")
        no_ml = os.environ.get("SAGRADA_NO_ML", "false").lower() == "true"
        config = TrackerConfig(enable_ml_pipeline=not no_ml)
        _tracker = ReasoningTracker(project_path=project_path, config=config)
        # Auto-init if not already initialized
        if not _tracker.backend.project_exists():
            _tracker.init()
            logger.info(f"Auto-initialized sagrada project at {_tracker.project_path}")
    return _tracker


# The reasoning-tracker tools all read/write state through PyKnowledgeState —
# the compiled sagrada engine (Rust, PyO3). There is no pure-Python fallback
# for the state substrate (operations, chain hashing, verification), so when
# the engine is missing every tracker tool returns this error instead of a
# misleading empty result or a traceback.
_ENGINE_ERROR = (
    "the sagrada engine package isn't installed in this environment, so the "
    "reasoning-tracker tools can't run — they need the compiled engine for "
    "state operations and chain verification. The repo-record tools "
    "(repo_asof, what_replaced, stale_rule_check, crux_status) still work "
    "without it. (Contributors: build it from the cruxia-engine checkout — "
    "`maturin develop` in engine/python.)"
)


def _engine_missing() -> Optional[str]:
    """JSON error string when the compiled engine is unavailable, else None."""
    if _get_tracker().PyKnowledgeState is None:
        return json.dumps({"error": _ENGINE_ERROR})
    return None


# ── Tools ──


@mcp.tool()
def track_decision(term: str, definition: str) -> str:
    """Track a design decision. Auto-classifies as new (assert), refinement, or revision.

    Use when a design choice gets settled in conversation — capture it the
    moment it's decided, before it scrolls away.

    Args:
        term: Short label for the decision (e.g., "auth_method")
        definition: Full definition or description of the decision
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    try:
        result = tracker.track(term, definition)
        response = {
            "status": "tracked",
            "term": result.term,
            "classification": result.classification,
            "confidence": result.confidence,
            "method": result.method,
            "state_hash": result.state_hash,
        }
        if result.coherence_impact:
            response["coherence_impact"] = result.coherence_impact
        return json.dumps(response, indent=2)
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool()
def track_from_text(text: str) -> str:
    """Extract and track design decisions from text automatically.

    Scans text for decision-like statements and tracks each one. Use when a
    discussion or document settles several decisions at once.

    Args:
        text: Free text from coding discussion or AI output
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    try:
        results = tracker.track_from_text(text)
        return json.dumps(
            {
                "tracked": len(results),
                "decisions": [
                    {
                        "term": r.term,
                        "classification": r.classification,
                        "confidence": r.confidence,
                    }
                    for r in results
                ],
            },
            indent=2,
        )
    except Exception as e:
        return json.dumps({"error": str(e)})


@mcp.tool()
def query_decision(term: str) -> str:
    """Look up a tracked decision by term.

    Returns the term, its definition, its concept id, and its stability when the
    record has one. (This docstring used to promise "version, and argumentation
    status" — neither is in the response, and a tool description that names fields
    the tool does not return sends the model looking for them.)
    Use before acting on or re-litigating a past decision.

    Args:
        term: The decision term to look up
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    decision = tracker.get_decision(term)
    if decision is None:
        return json.dumps({"error": f"Decision '{term}' not found"})

    response = {
        "term": decision.term,
        "definition": decision.definition,
        "concept_id": decision.concept_id,
    }
    if decision.stability:
        response["stability"] = decision.stability
    return json.dumps(response, indent=2, default=str)


@mcp.tool()
def check_coherence() -> str:
    """Check for contradictions and coherence issues in the reasoning state.

    Returns coherence score, equilibrium status, and any contradictions.
    Use after a batch of decisions or before committing a design doc.
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    state = tracker._load_state()
    if state is None:
        # No state means NOT MEASURED — never 0.0, which would read as
        # "maximally incoherent" when the truth is "nothing to check yet".
        return json.dumps({"coherence_score": None, "status": "no data",
                           "message": "No state available — nothing has been tracked yet"})

    summary = tracker.summarizer.coherence_summary(state)
    report = tracker.coherence()
    return json.dumps(
        {"report": report, "summary": summary},
        indent=2,
        default=str,
    )


@mcp.tool()
def get_reasoning_status() -> str:
    """Get full reasoning state summary including decisions, coherence, and direction.

    Use at session start, or before a review, to see where the state stands.
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    import dataclasses
    report = tracker.status()
    return json.dumps(dataclasses.asdict(report), indent=2, default=str)


@mcp.tool()
def search_decisions(query: str) -> str:
    """Search tracked decisions — matches term names AND definitions.

    Use when you know roughly what a decision was about but not its exact term.

    Args:
        query: Substring matched (case-insensitive) against decision terms and
            their definitions
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    all_decisions = tracker.decisions()
    query_lower = query.lower()

    matches = []
    for d in all_decisions:
        if query_lower in d.term.lower() or query_lower in d.definition.lower():
            matches.append({"term": d.term, "definition": d.definition})

    return json.dumps({"matches": matches, "count": len(matches)}, indent=2)


@mcp.tool()
def get_decision_history(term: str = "") -> str:
    """Get evolution history of a decision or all decisions.

    Use when you need to see how a decision changed over time before revising it.

    Args:
        term: Decision term (leave empty for all history)
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    records = tracker.history(term or None)
    return json.dumps(
        {"records": records, "count": len(records)},
        indent=2,
        default=str,
    )


@mcp.tool()
def verify_chain() -> str:
    """Verify cryptographic integrity of the REASONING chain (the tracked knowledge state).

    Checks that no records have been tampered with. Use before citing the
    state as evidence, or after anything else touched the state files.

    Scope: this is the reasoning/knowledge chain kept by the tracker — NOT the preflight
    receipt ledger (`.sagrada/receipts.jsonl`). Those are different chains with different
    guarantees; to check a receipt, use `verify_receipt` (and read its `chain_scope`, which
    explains why one ledger legitimately holds several receipt chains).
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    result = tracker.verify()
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def retract_decision(term: str) -> str:
    """Retract a previously tracked decision.

    Use the moment a decision is reversed, so the record dies with it —
    an unretracted dead rule is how zombie beliefs start.

    Args:
        term: The decision term to retract
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    try:
        result = tracker.retract(term)
        return json.dumps(
            {"status": "retracted", "term": term, "state_hash": result.state_hash}
        )
    except Exception as e:
        return json.dumps({"error": str(e)})


# ── Resources ──


# ---------------------------------------------------------------------------
# Developer workflow tools (SDK-powered)
# ---------------------------------------------------------------------------


@mcp.tool()
def ingest_text(text: str, source: str = "unknown") -> str:
    """Ingest free text — auto-extracts claims, detects contradictions.

    Feed in document content, meeting notes, design decisions, etc.
    Sagrada auto-classifies each claim and flags any contradictions.
    Use when a document or discussion worth remembering lands in context.

    Args:
        text: Free text containing claims or decisions
        source: Where this came from (filename, session, etc.)
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    results = tracker.track_from_text(text, source=source)

    if not results:
        return json.dumps({"status": "no_claims_extracted", "text_preview": text[:100]})

    output = []
    for r in results:
        entry = {
            "term": r.term,
            "operation": r.classification,
            "confidence": round(r.confidence, 3),
        }
        # `coherence_impact` is an Optional[str] — "contradiction_created" /
        # "contradiction_resolved" (sagrada_tracker/config.py). Calling `.get()` on it
        # raised AttributeError on EVERY claim that changed the contradiction count, so
        # the only branch that could populate the advertised `contradictions` field was
        # the branch that crashed: the tool could never report the one thing it exists to
        # report. And because `track_from_text` returns a LIST, one contradicting claim
        # anywhere took down the whole response and lost every clean claim with it.
        impact = r.coherence_impact
        if impact:
            if isinstance(impact, str):
                entry["coherence_impact"] = impact
            elif isinstance(impact, dict):
                pairs = impact.get("new_contradictions") or []
                if pairs:
                    entry["contradictions"] = [
                        f"{c[0]} vs {c[1]}" for c in pairs
                        if isinstance(c, (list, tuple)) and len(c) >= 2
                    ]
        output.append(entry)

    return json.dumps({
        "status": "ingested",
        "claims": output,
        "total": len(output),
    })


@mcp.tool()
def check_consistency(text: str) -> str:
    """Check if text is consistent with existing knowledge WITHOUT ingesting.

    Use BEFORE writing or editing docs to catch contradictions early.
    Does not modify the knowledge state — read-only check.

    When nothing could actually be compared (no state, no claims in the text,
    or the ML pipeline is absent), returns ``"consistent": "unknown"`` with
    ``"checked": false`` — never a confident pass for an unperformed check.

    Args:
        text: Text to check against current knowledge
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    state = tracker._load_state()

    def _unchecked(reason: str) -> str:
        # FALSE-PASS GUARD: "we compared nothing" must never read as "consistent".
        return json.dumps({"consistent": "unknown", "checked": False, "reason": reason})

    if state is None or state.is_empty():
        return _unchecked("No existing knowledge to compare against")

    decisions = tracker.extractor.extract_decisions(text)
    if not decisions:
        return _unchecked("No claims found in text")

    # NLI lives on the battery's pipeline (sagrada_classify, optional ML dep).
    pipeline = None
    battery = tracker.battery
    if battery is not None:
        try:
            pipeline = battery.pipeline
        except Exception:
            pipeline = None
    if pipeline is None or getattr(pipeline, "nli", None) is None:
        return _unchecked("ML pipeline not available — nothing was compared")

    conflicts = []
    compared = 0          # NLI predictions that actually COMPLETED
    for d in decisions:
        existing_def = None
        try:
            existing_def = state.get_concept_definition(d.term)
        except Exception:
            continue

        if existing_def is None:
            continue

        try:
            nli = pipeline.nli.predict(existing_def, d.definition)
        except Exception:
            continue
        compared += 1
        if nli.contradiction >= 0.5:
            conflicts.append({
                "term": d.term,
                "existing": existing_def[:100],
                "new_claim": d.definition[:100],
                "contradiction_score": round(nli.contradiction, 3),
            })

    # FALSE-PASS GUARD, second gate. `_unchecked` above catches no-state / no-claims /
    # no-pipeline, but the loop had its OWN silent hole: if every term is unknown to the
    # state, or every `nli.predict` raises, `conflicts` is empty and this used to return
    # `consistent: True, checked: True` — a confident pass on ZERO completed comparisons.
    # "found no contradiction" and "compared nothing" are the same collapse this tool exists
    # to refuse. So `checked` is now true only when at least one comparison actually ran.
    if compared == 0:
        return _unchecked(
            "no claim in the text matched an existing concept, or every comparison failed — "
            "nothing was actually compared")

    return json.dumps({
        "consistent": len(conflicts) == 0,
        "checked": True,
        "conflicts": conflicts,
        "claims_checked": compared,
    })


@mcp.tool()
def what_changed(since: int = 0) -> str:
    """Show what changed in the knowledge state since a given point.

    Use at session start to catch up on recent changes. Returns JSON like
    every other tool here.

    Args:
        since: Record index to diff from (0 = show everything)
    """
    err = _engine_missing()
    if err:
        return err
    tracker = _get_tracker()
    diff_text = tracker.diff(since_record=since)
    return json.dumps({
        "since_record": since,
        "diff": diff_text or "No changes recorded.",
    }, indent=2)


# ---------------------------------------------------------------------------
# Repo-record tools (distill kit `.crux` artifacts)
# ---------------------------------------------------------------------------
#
# Thin wrappers over the kit's question machinery (scripts/ert/ask_grammar):
# deterministic reads of a transformed repo history — no model, no network,
# no clock. The artifact is located via SAGRADA_CRUX, falling back to
# ./results/<repo>.crux under SAGRADA_PROJECT (or the cwd), then to the
# single results/*.crux if exactly one exists. Every answer carries the
# record reference (artifact, state_root, receipt) for offline verification.


_ENGINE_ROOT = Path(__file__).resolve().parents[1]


def _ask_grammar():
    """Lazy import of the kit's grammar/record reader (stdlib-only path).

    Repo checkout wins (scripts/ert/ask_grammar.py next to this package);
    otherwise the vendored copy serves the same `.crux` read path, so the
    repo-record tools work in a clean-venv install too.
    """
    if (_ENGINE_ROOT / "scripts" / "ert" / "ask_grammar.py").exists():
        if str(_ENGINE_ROOT) not in sys.path:
            sys.path.insert(0, str(_ENGINE_ROOT))
        try:
            from scripts.ert import ask_grammar
            return ask_grammar
        except ImportError:
            pass
    from sagrada_mcp._vendor import ask_grammar

    return ask_grammar


def _crux_dir() -> Path:
    """Resolve the `.crux` artifact this server reads. Fails with a hint."""
    env = os.environ.get("SAGRADA_CRUX")
    if env:
        p = Path(env).expanduser()
        if p.exists():
            return p
        raise RuntimeError(f"SAGRADA_CRUX points at {p}, which does not exist")
    base = Path(os.environ.get("SAGRADA_PROJECT") or Path.cwd())
    cand = base / "results" / f"{base.resolve().name}.crux"
    if cand.exists():
        return cand
    results = base / "results"
    hits = sorted(results.glob("*.crux")) if results.is_dir() else []
    if len(hits) == 1:
        return hits[0]
    raise RuntimeError(
        "no .crux artifact found — set SAGRADA_CRUX to the artifact path "
        "(no public builder for .crux artifacts has shipped yet — this server reads "
        "them, it does not build them)"
    )


def _load_crux():
    """(ask_grammar module, loaded record) for the resolved artifact."""
    AG = _ask_grammar()
    return AG, AG.load_record(_crux_dir())


def _resolve_entity(file: str, pages: dict) -> str:
    """Match FILE against the record's tracked entities (exact, then
    basename), case-insensitive. Ambiguity and unknowns raise."""
    want = file.strip().lstrip("./").casefold()
    entities = sorted(pages)
    exact = [e for e in entities if e.casefold() == want]
    if len(exact) == 1:
        return exact[0]
    base = [e for e in entities
            if e.split("/")[-1].casefold() == want.split("/")[-1]]
    if len(base) == 1:
        return base[0]
    if len(exact) > 1 or len(base) > 1:
        raise RuntimeError(
            f"'{file}' is ambiguous — matches: {exact or base}")
    raise RuntimeError(
        f"'{file}' is not a tracked file in this record. "
        f"tracked files: {entities[:12]}"
        + (" …" if len(entities) > 12 else ""))


def _ev_compact(ev: Optional[dict]) -> Optional[dict]:
    """One segment's evidence, compact: date + commit ref."""
    if not ev:
        return None
    ts = ev.get("ts")
    ref = ev.get("ref")
    return {"date": ts[:10] if ts else None,
            "ref": ref[:12] if ref else None}


@mcp.tool()
def repo_asof(key: str, date: str) -> str:
    """[repo record] What value did a tracked repo key hold on a given date?
    Takes natural-language dates — e.g. repo_asof("dep:express", "6 months ago")
    or ("rule:deploy_target", "March 2024") — anchored to the record's HEAD
    commit, never the wall clock.

    A deterministic read of the repo's transformed history record (.crux
    artifact) — no model, no network. Cites the commit/date span the value
    held, and discloses whether that value is dead or restored today.

    Args:
        key: A field from the record, e.g. "dep:express",
            "rule:deploy_target", or "package.json/express"
            (exact name, prefixed, or unique substring)
        date: ISO date (2024-03-01), "March 2024", "2024", epoch seconds,
            a commit sha or HEAD~N, or "6 months ago" (relative forms anchor
            to the record's HEAD commit date, never the wall clock)
    """
    try:
        AG, rec = _load_crux()
        entity, field = AG.resolve_key(key, rec["pages"])
        t, _kind = AG.parse_when(date, rec["head_ts"], repo=rec["repo"])
        ir = {"op": "asof", "key": (entity, field), "t": t,
              "question": f"what was {key} on {date}"}
        ans = AG.answer_record(ir, rec["pages"], rec["catches"],
                               rec["manifest"])
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps({
        "key": f"{entity}/{field}",
        "asof": ans.get("t_iso"),
        "answer": ans.get("answer"),
        "held_from": _ev_compact(ans.get("since")),
        "held_until": _ev_compact(ans.get("until")),
        "dead_today": ans.get("dead_today", False),
        "restored": ans.get("restoration", False),
        "current": ans.get("current", False),
        "text": ans.get("text"),
        "record": ans.get("record"),
    }, indent=2)


@mcp.tool()
def what_replaced(key: str) -> str:
    """[repo record] What value replaced a tracked repo key's previous value, and when?

    A deterministic read of the repo's transformed history record (.crux
    artifact). Discloses when the current value was a retraction (nothing
    replaced the old value) or itself a comeback of an earlier dead value.

    Args:
        key: A field from the record, e.g. "dep:express",
            "rule:deploy_target", or "package.json/express"
            (exact name, prefixed, or unique substring)
    """
    try:
        AG, rec = _load_crux()
        entity, field = AG.resolve_key(key, rec["pages"])
        ir = {"op": "succ_next", "key": (entity, field), "t": None,
              "question": f"what replaced {key}"}
        ans = AG.answer_record(ir, rec["pages"], rec["catches"],
                               rec["manifest"])
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps({
        "key": f"{entity}/{field}",
        "answer": ans.get("answer"),
        "replaced": ans.get("replaced"),
        "on": _ev_compact(ans.get("on")),
        "retracted": ans.get("retracted", False),
        "came_back": ans.get("revived", False),
        "text": ans.get("text"),
        "record": ans.get("record"),
    }, indent=2)


@mcp.tool()
def key_history(key: str) -> str:
    """[repo record] The full change history of one tracked repo key —
    every value it ever held, with dates, commits, retractions, and
    restorations marked. Use when you need the whole biography, not one
    point-in-time read (that's repo_asof).

    A deterministic read of the repo's transformed history record (.crux
    artifact) — no model, no network. The op existed in the record grammar
    from the start; exposed as a tool in foundry W4 (2026-07-26).

    Args:
        key: A field from the record, e.g. "dep:express",
            "rule:deploy_target", or "package.json/express"
            (exact name, prefixed, or unique substring)
    """
    try:
        AG, rec = _load_crux()
        entity, field = AG.resolve_key(key, rec["pages"])
        ir = {"op": "history", "key": (entity, field), "t": None,
              "question": f"history of {key}"}
        ans = AG.answer_record(ir, rec["pages"], rec["catches"],
                               rec["manifest"])
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps({
        "key": f"{entity}/{field}",
        "n_changes": ans.get("n_changes", 0),
        "events": ans.get("events", []),
        "text": ans.get("text"),
        "record": ans.get("record"),
    }, indent=2)


@mcp.tool()
def key_status(key: str) -> str:
    """[repo record] Is a tracked repo key's value current — and is it a
    zombie? One verdict for one key: current value with its since-date, or
    NOT-current with the retraction evidence; flags a value that died and
    came back (with the death it walked away from). Use before trusting a
    single value you just read; for a whole file, use stale_rule_check.

    A deterministic read of the repo's transformed history record (.crux
    artifact) — no model, no network. Exposed in foundry W4 (2026-07-26).

    Args:
        key: A field from the record, e.g. "dep:express",
            "rule:deploy_target", or "package.json/express"
            (exact name, prefixed, or unique substring)
    """
    try:
        AG, rec = _load_crux()
        entity, field = AG.resolve_key(key, rec["pages"])
        ir = {"op": "status", "key": (entity, field), "t": None,
              "question": f"check {key}"}
        ans = AG.answer_record(ir, rec["pages"], rec["catches"],
                               rec["manifest"])
    except Exception as e:
        return json.dumps({"error": str(e)})
    return json.dumps({
        "key": f"{entity}/{field}",
        "current": ans.get("current", False),
        "answer": ans.get("answer"),
        "since": _ev_compact(ans.get("since")),
        "zombie": ans.get("zombie", False),
        "n_dead_values": ans.get("n_dead", 0),
        "text": ans.get("text"),
        "record": ans.get("record"),
    }, indent=2)


@mcp.tool()
def stale_rule_check(file: str) -> str:
    """[repo record] Check one tracked file for retired values and comebacks.

    Lists every value of FILE's fields that the repo's history record shows
    was retired (dead today) and every value that died and came back — each
    with commit/date evidence. Use before trusting a rule or version pin
    you just read from the file.

    Args:
        file: The tracked file as recorded, e.g. "CLAUDE.md" or
            "package.json" (basename match, case-insensitive)
    """
    _CAP = 100
    try:
        AG, rec = _load_crux()
        entity = _resolve_entity(file, rec["pages"])
    except Exception as e:
        return json.dumps({"error": str(e)})
    catches = rec.get("catches") or {}
    zombies = [{
        "field": z["field"],
        "value": z["value"],
        "died": _ev_compact(z.get("retracted")),
        "came_back": _ev_compact(z.get("restored")),
        "times_back": z.get("n_revivals", 1),
        "dead_again": z.get("dead_again", False),
    } for z in catches.get("zombies", []) if z["entity"] == entity]
    dead = [{
        "field": d["field"],
        "value": d["value"],
        "died": _ev_compact(d.get("retracted")),
        "superseded_by": d.get("superseded_by"),
        "current": d.get("current"),
        "came_back_before": d.get("came_back", False),
    } for d in catches.get("dead", []) if d["entity"] == entity]
    n_z, n_d = len(zombies), len(dead)
    clean = n_z == 0 and n_d == 0
    man = rec.get("manifest") or {}
    text = (f"{entity}: clean — nothing in this file's history died"
            if clean else
            f"{entity}: {n_d} retired value(s) are dead today, "
            f"{n_z} value(s) died and came back")
    return json.dumps({
        "file": entity,
        "clean": clean,
        "n_dead": n_d,
        "n_zombies": n_z,
        "zombies": zombies[:_CAP],
        "dead": dead[:_CAP],
        "truncated": max(n_z - _CAP, 0) + max(n_d - _CAP, 0),
        "text": text,
        "record": {"artifact": man.get("name"),
                   "state_root": man.get("state_root"),
                   "receipt": man.get("receipt")} if man else None,
    }, indent=2)


@mcp.tool()
def crux_status() -> str:
    """[repo record] Status of the repo history record this server reads.

    Returns the artifact path, the source repo HEAD it was transformed
    from, event/catch counts, the state_root, and the signed receipt to
    verify offline (uvx er1-verify <artifact>/<receipt>).
    """
    try:
        AG, rec = _load_crux()
        art = _crux_dir()
    except Exception as e:
        return json.dumps({"error": str(e)})
    man = rec.get("manifest")
    counts = dict((man or {}).get("counts") or {})
    if not counts:
        c = (rec.get("catches") or {}).get("counts", {})
        counts = {"fields": sum(len(p["fields"])
                                for p in rec["pages"].values()), **c}
    out = {
        "artifact": str(art),
        "name": (man or {}).get("name") or art.name,
        "schema": (man or {}).get("schema"),
        "kit_version": (man or {}).get("kit_version"),
        "source": (man or {}).get("source"),
        "counts": counts,
        "state_root": (man or {}).get("state_root"),
        "receipt": (man or {}).get("receipt"),
    }
    if man and man.get("receipt"):
        # `er1-verify` is the console script of the published er1-verify
        # package (er1-spec repo), so this command works from any machine —
        # no repo checkout required.
        out["verify_offline"] = f"uvx er1-verify {art}/{man['receipt']}"
    return json.dumps(out, indent=2)


# ---------------------------------------------------------------------------
# Preflight gate (folded in from the former sagrada-gate server)
# ---------------------------------------------------------------------------
#
# The gate is deterministic and engine-free: typed beliefs are scanned from the
# repo's structured config, the conflict predicate is pure Python, and the
# receipt is Ed25519-signed. It works even when the compiled engine is absent —
# refusal must not depend on an optional binary wheel.

_gate: Optional["RepoGate"] = None


def _repo_root() -> Path:
    """The project this gate governs. Single definition, because the gate's repo and the
    cwd a tool-entry-point check resolves relative paths against must never be two
    different directories."""
    return Path(os.environ.get("SAGRADA_PROJECT") or os.getcwd())


def _get_gate() -> "RepoGate":
    global _gate
    if _gate is None:
        repo = _repo_root()
        _gate = RepoGate(repo, operator_version=PRODUCER_ID)
        logger.info("gate loaded %d typed beliefs from %s", len(_gate.beliefs), repo)
    return _gate


def _ledger_path(repo: Path) -> Path:
    """`.sagrada/receipts.jsonl` — an append-only LOG of receipts, deliberately not a single chain.

    RULING (2026-08-19, founder): receipt chains are PER-GATE-PROCESS, not per-repo. Each process
    (this server; each PreToolUse hook invocation) constructs its own gate, which starts a fresh
    chain at genesis — so this file interleaves several chains and sequence numbers repeat across
    them. That matches what the product actually certifies: SCOPE_OF_CERTIFICATION scopes
    reorder/drop detection to "within a chain", and key pinning buys continuity for "this run of
    receipts". A repo-wide unbroken sequence is NOT claimed anywhere and is not provided here.

    The alternative — one persisted chain per repo (reload the head from this file under an
    inter-process lock, mint, append, advance atomically) — would support a strictly larger claim
    ("the complete auditable history of this repo, nothing silently removed"). It was considered
    and deferred: it is a signing-path change for a guarantee no published claim depends on, and
    this path is where a rushed fix once turned a privacy leak into an auth bypass. Revisit it as
    a FEATURE if the compliance/audit-trail story ever needs that claim — not as a bug fix.

    Consumers must therefore group by `chain.chain_root_hash` before reading order or hunting
    gaps; `verify_receipt` returns a `chain_scope` block saying exactly this.
    """
    d = repo / ".sagrada"
    d.mkdir(parents=True, exist_ok=True)
    return d / "receipts.jsonl"


def _handle_preflight(tool: str, args: dict, cwd: str | None = None) -> dict:
    """Gate a proposed tool call; append the verdict to the local ledger.

    The block/allow decision is made from the VERDICT and never depends on the ledger
    write succeeding. Appending to `.sagrada/receipts.jsonl` is best-effort: if it fails
    (a file squatting the `.sagrada` path, a read-only repo), the error is surfaced in the
    result as `ledger_error` but a computed HALT is still returned as a HALT. The earlier
    version let a ledger exception propagate, which the hook's fail-open caught — so
    `touch .sagrada` silently disabled all enforcement. A gate that stops gating when its
    log is unwritable is not a gate."""
    gate = _get_gate()
    # Re-scan the repo's config before every check. The long-lived singleton would otherwise
    # never see a rule the agent just superseded — exactly what suggest_fix tells it to do —
    # so `retry after superseding` looped forever until someone restarted the server. The scan
    # is over a handful of config files (decisions.sagrada, .env, requirements.txt,
    # package.json); negligible next to signing.
    gate.reload()
    try:
        rec = gate.check(tool, dict(args or {}), cwd=cwd)
    except _preflight_conflict.UnverifiableReceipt as exc:
        # The gate refused to MINT — the receipt it would have signed could not be verified
        # (a repo rule that cannot be evaluated, an unrecognized enum, an identifier outside
        # the spec's charset). This must be caught here and reported as not-allowed. Letting
        # it propagate reaches preflight_hook's `except Exception: ... allowing` and turns a
        # broken rule into a permission — a gate that stops gating when its input is
        # malformed is the same failure as one that stops gating when its log is unwritable.
        return {
            "verdict": None,
            "allowed": False,
            "receipt_id": None,
            "receipt_hash": None,
            "summary": f"the gate could not produce a verifiable receipt: {exc}",
            "gate_degraded": {
                "reason": "the gate would have had to sign a receipt no verifier could "
                          "confirm, so it signed nothing and the action is not permitted",
                "detail": str(exc),
                # Name the files, when that is what went wrong. An operator who chmod'd a
                # rules file by accident needs to be told WHICH one, not just that the gate
                # is unhappy — and this used to be reported beside a signed ALLOW receipt.
                "unreadable": list(getattr(gate, "policy_scan_errors", []) or []),
            },
        }
    verdict = rec["decision"]["verdict"]
    out = {
        "verdict": verdict,
        "allowed": verdict == "ALLOW",
        "receipt_id": rec["receipt_id"],
        "receipt_hash": _preflight_receipt.receipt_hash(rec),
        "summary": RepoGate.explain(rec),
        "receipt": rec,
    }
    # A gate with no beliefs loaded ALLOWs everything while emitting confident signed receipts.
    # An operator who forgot `decisions.sagrada`, or pointed SAGRADA_PROJECT at the wrong dir,
    # would read the green ALLOW as "enforced and clean" rather than "nothing is enforced". Say
    # it in the result, on every call, so the difference is never silent.
    # A DEGRADED GATE MUST NOT REPORT A CLEAN PASS. If a rules file exists but could not be
    # read, the belief set is empty for the wrong reason and every action looks permitted. The
    # enforcing hook keys on `allowed`, so leaving that True while printing a warning means the
    # banned action runs and the warning scrolls past. "No rules" is fine; "could not read the
    # rules" is not, and only the scan can tell them apart.
    # NOT `scan_errors`. An unreadable RULES file never reaches here at all — the gate
    # refuses to mint (see RepoGate.check), so there is no receipt to disagree with. What
    # used to arrive here was a STATE-file error (a malformed package.json), and blanking
    # `allowed` beside a freshly minted, freshly appended ALLOW receipt recreated the very
    # split this was supposed to close: blocked in the result, permitted in the record.
    #
    # A state-file error is already carried honestly: the manifest asserts
    # `manifest:unresolved`, which fails closed WITH evidence in the receipt. So report it
    # and leave the verdict as the receipt states.
    state_errors = [e for e in (getattr(gate, "scan_errors", None) or [])
                    if e not in (getattr(gate, "policy_scan_errors", None) or [])]
    if state_errors:
        out["scan_warning"] = {
            "reason": "a config file exists but could not be read; the gate recorded the gap "
                      "in the receipt rather than guessing at its contents",
            "unreadable": state_errors,
        }
    # Keyed on REPO-root beliefs, not the total: the builtin self-protection set means
    # the list is never empty, but "your repo contributed no rules" is still true and
    # still the thing a first-time operator must not mistake for enforced-and-clean.
    _repo_beliefs = [b for b in gate.beliefs
                     if not getattr(b, "belief_id", "").startswith("builtin-")]
    if not _repo_beliefs and not getattr(gate, "scan_errors", None):
        out["coverage_warning"] = (
            "no typed beliefs loaded from this repo — the gate is not enforcing any of "
            "YOUR rules (only its built-in self-protection). Add rules (e.g. a "
            "decisions.sagrada file) or check SAGRADA_PROJECT points at the intended repo."
        )
    if verdict == "HALT":
        out["fix"] = suggest_fix(rec)
    elif out["allowed"] and tool in ("Write", "Edit", "MultiEdit"):
        _cand = (args or {}).get("content") or (args or {}).get("new_string") or ""
        _fpath = str((args or {}).get("file_path") or (args or {}).get("path") or "")
        if _cand and (_fpath.endswith(".py") or not _fpath):
            _tombs = _load_repo_cloak_tombstones(gate.repo_path)
            if _tombs:
                _cres = _cloak.cloak_pretool_tombstone_gate(str(_cand), _tombs)
                if not _cres["allow"] and _cres["blocked_by_tombstone_id"] is not None:
                    out["allowed"] = False
                    out["verdict"] = "HALT"
                    out["cloak_tombstone_hit"] = _cres["blocked_by_tombstone_id"]
                    out["summary"] = (
                        f"HALT: candidate Python AST matches retracted tombstone "
                        f"{_cres['blocked_by_tombstone_id']}"
                    )
    try:
        with open(_ledger_path(gate.repo_path), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError as exc:
        logger.warning("ledger append failed (%s); verdict stands", exc)
        out["ledger_error"] = str(exc)
    return out


@mcp.tool()
def preflight_action(tool: str, args: dict) -> str:
    """Gate a proposed tool call against the repo's typed beliefs BEFORE executing it.

    Returns ALLOW or HALT plus a signed action receipt (also appended to
    .sagrada/receipts.jsonl). On HALT, do not execute — the result includes the
    conflicting belief and a suggested fix. The receipt verifies offline with
    `uvx er1-verify` or the verify_receipt tool: the verdict is recomputable and
    the receipt tamper-evident, so a real refusal cannot be silently rewritten
    (pin the operator key to also prove which gate produced it)."""
    # cwd defaults to the project root this gate is scanning. Passing None — the old
    # default — made every relative Bash write path unresolvable, so this entry point
    # and the PreToolUse hook returned DIFFERENT verdicts for the same call:
    # `echo hi > CLAUDE.md` was ALLOW through the tool a stranger installs and HALT
    # through the hook. One gate, two doors, two answers is worse than either answer.
    return json.dumps(_handle_preflight(tool, args, cwd=str(_repo_root())), indent=2)


@mcp.tool()
def list_beliefs() -> str:
    """List the typed (halt-eligible) beliefs the preflight gate currently enforces."""
    gate = _get_gate()
    gate.reload()          # reflect edits made this session, same as preflight_action
    # Redact before serializing. Values extracted from `.env` arrive already digested, but a
    # rule a human wrote in the policy file (`equals env:API_TOKEN <literal>`) did not — and
    # this tool hands its output straight to the model. The invariant is that an `env:` value
    # never leaves this process in plaintext, and this was the hole in it.
    out = [
        {"entity": b.entity, "rule": b.rule,
         "value": (_preflight_conflict.redact_value(b.value)
                   if (_preflight_conflict.wants_redaction(b.entity)
                       and b.rule == _preflight_conflict.RULE_EQUALS
                       and not getattr(b, "value_redacted", False))
                   else b.value),
         "belief_class": b.belief_class, "halt_eligible": b.halt_eligible,
         "authority": "builtin" if b.belief_id.startswith("builtin-") else "repo"}
        for b in gate.beliefs
    ]
    result = {"beliefs": out, "count": len(out), "repo": str(gate.repo_path)}
    if not any(b["authority"] == "repo" for b in out):
        result["coverage_warning"] = (
            "no typed beliefs loaded from this repo — only the built-in self-protection "
            "set is in force. Add rules or check SAGRADA_PROJECT."
        )
    return json.dumps(result, indent=2)


@mcp.tool()
def verify_receipt(receipt: dict, trusted_key: str = "", pinned_fingerprint: str = "") -> str:
    """Independently re-verify an action receipt (signature, hashes, recomputed verdict, and
    whether its signer is this repo's operator).

    Without `trusted_key` the signature check proves the receipt is internally consistent and
    tamper-evident — signed by the key it NAMES and recomputing to the recorded verdict — but NOT
    that it came from a trusted gate: a forged ALLOW signed by a fresh key also passes. Pass
    `trusted_key` (a b64url Ed25519 public key you pinned out of band) to require exactly that key.

    `continuity` answers the separate question the signature cannot: is the naming key THIS REPO'S
    operator? It checks the signer against the committed .sagrada/operator_key.pub and the signed
    succession chain behind it, so a receipt signed by a key that never belonged to this repo comes
    back `foreign` rather than passing quietly. `pinned_fingerprint` (16 hex chars, as printed in
    the .pub) additionally anchors the chain to the key you first saw — without it, a wholesale
    replacement of key AND history is internally perfect and indistinguishable.

    `verdict` combines both: FAILED (not internally valid) | CONTINUITY_BROKEN (this repo's own
    key history does not verify) | VERIFIED_FOREIGN (valid, but a different operator signed it) |
    VERIFIED. Accepts a receipt object as returned by preflight_action (the `receipt` field) or a
    line from .sagrada/receipts.jsonl.

    `chain_scope` states what the chain position means and does NOT mean. A receipt's
    `sequence_number` is its position within the chain named by `chain_root_hash` — the run of the
    gate that minted it — not a repo-wide counter. Each gate process starts its own chain, so one
    `.sagrada/receipts.jsonl` may hold several interleaved chains with repeating sequence numbers;
    that is expected, not tampering. Group by `chain_root_hash` before reading order or hunting
    gaps. Per SCOPE_OF_CERTIFICATION: reorder/drop detection holds WITHIN a chain, and pinning a
    key buys continuity for THAT run of receipts — this tool does not claim the ledger is one
    unbroken repo-wide sequence."""
    res = _preflight_verify(receipt, trusted_key=trusted_key or None)
    out = {"ok": res.ok, "recomputed_verdict": res.recomputed_verdict,
           "checks": res.checks, "errors": res.errors}

    # CONTINUITY. Everything above answers "is this receipt internally consistent, and signed by
    # the key it names?" — which a forged ALLOW signed by a freshly minted key also satisfies.
    # The repo operator key exists to answer the next question: is the key it names THIS REPO'S
    # operator, and is the chain of keys back to the repo's first one unbroken? Until this call
    # existed the answer was computable and never computed, so the key was pinnable in principle
    # and checked nowhere.
    out["continuity"] = _repo_continuity(receipt, pinned_fingerprint or None)

    # CHAIN SCOPE — stated, not assumed. A receipt's `sequence_number`/`prev_receipt_hash` are
    # positions within ONE chain: the run of the gate that minted it. Each process constructs its
    # own gate and starts a new chain at genesis, so `.sagrada/receipts.jsonl` legitimately holds
    # SEVERAL interleaved chains (the MCP server's, and one per PreToolUse hook invocation) and
    # therefore repeats sequence numbers across them. That is the scope SCOPE_OF_CERTIFICATION
    # states — reorder/drop detection holds "within a chain", and continuity is "this run of
    # receipts came from one operator" — but a reader who opens the ledger and sees two
    # `sequence_number: 0` lines has no way to tell that from tampering unless we say so. Naming
    # the chain each receipt belongs to (its chain_root_hash) is what makes the several chains
    # legible as several chains rather than one broken one.
    _chain = (receipt or {}).get("chain") or {}
    out["chain_scope"] = {
        "chain_root_hash": _chain.get("chain_root_hash"),
        "sequence_number": _chain.get("sequence_number"),
        "note": ("sequence_number is a position WITHIN the chain named by chain_root_hash, not a "
                 "repo-wide counter. One ledger may hold several chains (one per gate process), "
                 "so sequence numbers repeat across them; group by chain_root_hash before "
                 "reading order or looking for gaps."),
    }

    # A separate verdict rather than folding this into `ok`, because "not from this repo" and
    # "invalid" are genuinely different findings and collapsing them would make a legitimately
    # foreign receipt look forged.
    if not res.ok:
        out["verdict"] = "FAILED"
    elif out["continuity"]["status"] in ("no_repo_key", "not_repo_tier"):
        out["verdict"] = "VERIFIED"
    elif out["continuity"]["status"] == "in_chain":
        out["verdict"] = "VERIFIED"
    elif out["continuity"]["status"] == "chain_broken":
        out["verdict"] = "CONTINUITY_BROKEN"
    elif out["continuity"]["status"] == "error":
        # An errored check is not a finding about the receipt. Falling through to
        # VERIFIED_FOREIGN told the reader "a different operator signed this" when the truth was
        # "the continuity check did not run" — inventing evidence out of a failure to gather any.
        out["verdict"] = "CONTINUITY_UNCHECKED"
    else:
        out["verdict"] = "VERIFIED_FOREIGN"
    return json.dumps(out, indent=2)


def _repo_continuity(receipt: dict, pinned_fingerprint: str | None) -> dict:
    """Does this receipt's signer belong to this repo's operator key chain?

    Returns a status rather than a bare bool because the interesting cases are not two:
      not_repo_tier — the receipt does not claim to come from a repo operator; nothing to check
      no_repo_key   — this working tree has no committed .pub, so there is nothing to check it
                      against. NOT a pass and NOT a failure: an absent anchor is an absent answer.
      chain_broken  — the repo's OWN succession history does not verify. Says nothing about this
                      receipt yet; the ruler itself is bent, so no measurement taken with it counts.
      in_chain      — the signer is this repo's operator, now or under a signed handoff
      foreign       — internally valid, but signed by a key that is not in this repo's chain
    """
    try:
        sig = (receipt or {}).get("signature") or {}
        signer = sig.get("public_key")
        tier = (receipt or {}).get("key_tier")
        # `repo-exposed` is a repo-tier receipt whose signing key git reported as already
        # tracked/committed. It IS this repo's operator — that is exactly what makes the
        # exposure matter — so the continuity check must still run against the repo's key
        # rather than short-circuit as "nothing to check". The `key_tier` on the receipt face
        # already carries the warning; here we proceed and let the status flag it too.
        if tier not in ("repo", "repo-exposed"):
            return {"status": "not_repo_tier", "detail": "receipt does not claim a repo operator key"}
        key_exposed = tier == "repo-exposed"

        repo = Path(os.environ.get("SAGRADA_PROJECT") or os.getcwd())
        pub_doc = _operator_key.read_public(repo)
        if pub_doc is None:
            return {"status": "no_repo_key",
                    "detail": f"no {_operator_key.PUBLIC_NAME} in {repo} to check the signer against"}

        # COMPUTE the current fingerprint from the key; never echo the label stored beside it.
        # The .pub is an ordinary file in the working tree. Editing only its "fingerprint" field
        # left the key untouched and made this response display an attacker-chosen value — so a
        # reader who pins "what the verifier showed me" records something that matches no key.
        # A fingerprint is a function of a key, and reporting a stored copy of it as if it were
        # derived is the same mistake as trusting a self-reported hash.
        computed_fp = _operator_key.fingerprint(pub_doc["public_key"])
        stored_fp = pub_doc.get("fingerprint")

        hist = _operator_key.verify_history(repo, pinned_fingerprint=pinned_fingerprint)
        if not hist.get("ok"):
            return {"status": "chain_broken", "detail": hist.get("reason"),
                    "genesis": hist.get("genesis"), "current": hist.get("current")}
        if stored_fp != computed_fp:
            return {
                "status": "chain_broken",
                "detail": (f"{_operator_key.PUBLIC_NAME} claims fingerprint {stored_fp!r} but its "
                           f"own public_key hashes to {computed_fp!r} — the file has been edited"),
                "current_fingerprint": computed_fp,
            }

        # The set of keys this repo has ever legitimately signed with: the genesis it declares,
        # plus every successor a signed handoff named.
        chain = {pub_doc["public_key"]}
        for e in _operator_key.succession_chain(repo):
            st = e.get("statement") or {}
            for role in ("predecessor", "successor"):
                pk = (st.get(role) or {}).get("public_key")
                if pk:
                    chain.add(pk)

        if signer in chain:
            result = {
                "status": "in_chain",
                "detail": ("signed by this repo's current operator key"
                           if signer == pub_doc["public_key"]
                           else "signed by an earlier key of this repo, retired by a signed handoff"),
                "signer_fingerprint": _operator_key.fingerprint(signer),
                "current_fingerprint": computed_fp,
                "rotations": hist.get("rotations", 0),
            }
            if key_exposed:
                # The signer is genuinely this repo's operator, but the receipt stamped its own
                # key as tracked-in-git. Authorship is technically in-chain and practically
                # worthless until the key is rotated — say so instead of a bare clean pass.
                result["key_exposed"] = True
                result["detail"] += (" — but the receipt marks this key as tracked in git "
                                     "(key_tier: repo-exposed); rotate and purge from history "
                                     "before trusting authorship")
            return result
        return {
            "status": "foreign",
            "detail": ("the receipt is internally valid but its signer is not in this repo's key "
                       "chain — it was produced by a different operator"),
            "signer_fingerprint": _operator_key.fingerprint(signer) if signer else None,
            "current_fingerprint": computed_fp,
        }
    except Exception as exc:            # a verifier that raises is a verifier that answered nothing
        return {"status": "error", "detail": f"{type(exc).__name__}: {exc}"}



# ---------------------------------------------------------------------------
# Cloak AST Tombstone, Zero-Zombie Handoff & Lean 4 Proof-Drift Tools (0.3.3)
# ---------------------------------------------------------------------------
from sagrada_mcp import cloak as _cloak


def _load_repo_cloak_tombstones(repo: Path) -> list[dict]:
    p = repo / ".sagrada" / "cloak_tombstones.json"
    if not p.is_file():
        return []
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [x for x in raw if isinstance(x, dict)]
        if isinstance(raw, dict) and isinstance(raw.get("tombstones"), list):
            return [x for x in raw["tombstones"] if isinstance(x, dict)]
    except Exception:
        return []
    return []


@mcp.tool()
def cloak_check_patch(candidate_code: str, tombstones_json: str = "[]", kind: str = "python") -> str:
    """Check candidate Python or Lean 4 source against retracted structural AST tombstones.

    Computes an alpha-rename-invariant, docstring-stripped structural fingerprint so a
    retracted bug cannot re-enter under renamed variables or reformatted comments. If
    `tombstones_json` is empty (`"[]"`), automatically checks `.sagrada/cloak_tombstones.json`
    in the active repository when present.
    """
    try:
        fp = _cloak.compute_structural_patch_and_lean_fingerprint(candidate_code, kind=kind)
        if kind != "python":
            return json.dumps({
                "allow": True,
                "kind": kind,
                "candidate_fingerprint": fp,
                "blocked_by_tombstone_id": None,
            }, indent=2)
        parsed = json.loads(tombstones_json) if tombstones_json.strip() else []
        if not isinstance(parsed, list):
            return json.dumps({"error": "tombstones_json must be a JSON array of tombstone objects"})
        tombstones = parsed if parsed else _load_repo_cloak_tombstones(_repo_root())
        verdict = _cloak.cloak_pretool_tombstone_gate(candidate_code, tombstones)
        verdict["kind"] = kind
        verdict["tombstones_checked"] = len(tombstones)
        return json.dumps(verdict, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@mcp.tool()
def cloak_compress_handoff(turns_json: str, crux_nodes_json: str = "[]", max_chars: int = 2400) -> str:
    """Compile a zero-zombie session handoff prompt that prunes retracted dead-end branches.

    Propagates `RETRACTED` status transitively across `derives_from` edges and scrubs
    retired forbidden phrases so downstream agents inherit active invariants and tombstoned
    IDs without reviving dead patches.
    """
    try:
        turns = json.loads(turns_json) if turns_json.strip() else []
        nodes = json.loads(crux_nodes_json) if crux_nodes_json.strip() else []
        if not isinstance(turns, list) or not isinstance(nodes, list):
            return json.dumps({"error": "turns_json and crux_nodes_json must decode to JSON lists"})
        raw_chars = len(turns_json) + len(crux_nodes_json)
        res = _cloak.compile_zero_zombie_handoff_context(turns, nodes, max_chars=int(max_chars))
        comp_chars = len(res["compiled_prompt"])
        res["raw_chars"] = raw_chars
        res["compiled_chars"] = comp_chars
        res["compression_pct"] = round(100.0 * (1.0 - (comp_chars / max(raw_chars, 1))), 2)
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})


@mcp.tool()
def cloak_audit_lean_drift(old_lean_src: str, new_lean_src: str, prior_reviews_json: str) -> str:
    """Audit evolving Lean 4 proofs for transitive helper drift, signature edits, or sorry/admit holes.

    Preserves prior review verdicts when only comments, layout, or local proof tactics changed,
    and marks `NEEDS_REASSESSMENT` whenever a theorem signature, transitive `def` dependency,
    or `sorry`/`admit` token changes.
    """
    try:
        prior = json.loads(prior_reviews_json) if prior_reviews_json.strip() else {}
        if not isinstance(prior, dict):
            return json.dumps({"error": "prior_reviews_json must decode to a JSON object"})
        res = _cloak.audit_evolving_lean4_proof_reviews(old_lean_src, new_lean_src, prior)
        return json.dumps(res, indent=2)
    except Exception as exc:
        return json.dumps({"error": f"{type(exc).__name__}: {exc}"})

# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------


@mcp.resource("sagrada://state/summary")
def state_summary() -> str:
    """Current reasoning state summary — concise text for LLM context."""
    tracker = _get_tracker()
    return tracker.context_summary()


@mcp.resource("sagrada://state/decisions")
def all_decisions() -> str:
    """All tracked decisions with definitions."""
    tracker = _get_tracker()
    all_d = tracker.decisions()
    if not all_d:
        return "No decisions tracked yet."
    lines = []
    for d in all_d:
        lines.append(f"- {d.term}: {d.definition}")
    return "\n".join(lines)


@mcp.resource("sagrada://state/contradictions")
def contradictions() -> str:
    """Currently detected contradictions between decisions."""
    tracker = _get_tracker()
    state = tracker._load_state()
    if state is None:
        return "No state available."
    return tracker.summarizer.coherence_summary(state)


def main():
    """Run the MCP server."""
    mcp.run()


if __name__ == "__main__":
    main()
