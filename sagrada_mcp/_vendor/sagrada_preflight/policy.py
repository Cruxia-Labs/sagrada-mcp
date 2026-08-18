"""Policy roots — where a rule's authority comes from (docs/CONSTITUTIONS.md §4.2).

Three disjoint namespaces, borrowed verbatim from OPA bundle `roots`:

    builtin:  compiled into the package; removable by nobody         (ships step 2)
    repo:     the repo's committed config and, later, AGENTS.lock @ HEAD
    session:  rules the agent/channel authors; bind their own lane only

The single law this module enforces: **a rule in one root can never be displaced,
weakened, or shadowed by a rule from another root.** Cross-root entity collision is a
LOAD ERROR, and load errors fail closed — the gate refuses to assemble a policy set it
cannot order, rather than resolving the collision by any precedence rule. Precedence
rules are how `ban dep:x` gets silently replaced by `equals dep:x ok` from a
lower-authority source, which is the exact weakening this design exists to prevent.

WITHIN a root, merge order is the source's own documented business —
`scan_repo_checked` keeps its state-then-policy scan (a committed decisions entry
overrides drifted config; that supersession is deliberate and human-authored, see the
`_FILE_EXTRACTORS` comment). Canonical CROSS-root order is builtin, repo, session;
within-root order is the source's deterministic scan order, preserved as given. That
choice — and not a belief_id sort — is deliberate: today every belief is `repo`, so
preserving within-root order means the assembled list, every receipt byte, and every
`conflicting_belief_id` a HALT names are IDENTICAL to the pre-roots gate. A canonical
within-root sort becomes worth its migration cost only when a root gains multiple
independently-ordered sources (the lock, step 5), and must be re-pinned deliberately
then — never discovered in CI (§4.6 migration note).
"""
from __future__ import annotations

from typing import Dict, List

ROOT_ORDER = ("builtin", "repo", "session")

# Within the `repo` root, three tiers ranked by WHO CAN WRITE THE SOURCE. Cross-ROOT
# collision is an error (no precedence exists to apply); cross-TIER collision inside one
# root is ordinary precedence, because the tiers are not independent authorities — they
# are one authority speaking through sources of differing trust.
#
#   policy  decisions.sagrada — hand-written, covered by a builtin path ban
#   lock    AGENTS.lock @ HEAD plus its floor tombstones — committed, review-gated
#   state   package.json / requirements.txt / .env — ordinary config any agent edits
#
# The state tier is DENY-ONLY, and that phrase means exactly one thing here: a state
# belief may still produce a HALT on an entity nothing above it claims, but it may never
# be the reason an entity STOPS being refused. Measured before the fix: with `ban
# dep:evil` committed in AGENTS.lock, one `Write package.json` declaring that dependency
# turned `pip install evil==1.0.0` from HALT into a clean signed ALLOW — no shell, no
# ambiguity, entirely through the channel this project calls mediated. An agent-writable
# source that can delete a committed rule is not a lower tier, it is the top one.
REPO_TIER_ORDER = ("policy", "lock", "state")


class PolicyLoadError(ValueError):
    """The policy set cannot be safely assembled. Callers MUST fail closed.

    Same contract as `UnverifiableReceipt`: refusing to load is refusing to gate on a
    set whose authority is ambiguous — no beliefs, no ALLOW, the caller is told which
    entity collided. A gate that resolved the collision instead would be choosing which
    root's rule to silently drop."""


def merge_roots(by_root: Dict[str, list]) -> List:
    """Assemble one belief list from per-root lists. Raises PolicyLoadError on any
    unknown root name or cross-root entity collision. Never mutates its inputs."""
    unknown = [r for r in by_root if r not in ROOT_ORDER]
    if unknown:
        raise PolicyLoadError(
            f"unknown policy root(s) {sorted(unknown)!r}: a root that is not one of "
            f"{list(ROOT_ORDER)} has no defined authority, and guessing one would "
            f"assign authority by accident")

    # An IDENTICAL rule (same entity, rule, value, status) appearing in two roots is
    # tolerated by keeping the higher-authority copy: no precedence choice exists to
    # make, because no weakening is possible between two identical rules — and refusing
    # would brick every repo that reasonably writes `ban path:.sagrada/` in its own
    # decisions file alongside the builtin. Any DIFFERING collision is still refused.
    owner: Dict[str, tuple] = {}   # entity -> (root, semantics)
    dropped: set = set()           # id(belief) of lower-root identical duplicates
    for root in ROOT_ORDER:
        for b in by_root.get(root, []):
            sem = (b.rule, b.value, b.status)
            prior = owner.get(b.entity)
            if prior is not None and prior[0] != root:
                if prior[1] == sem:
                    dropped.add(id(b))
                    continue
                raise PolicyLoadError(
                    f"entity {b.entity!r} is claimed by both {prior[0]!r} and {root!r} "
                    f"with different semantics: cross-root collision is never resolved, "
                    f"it is refused — a lower-authority source must not be able to "
                    f"displace or shadow a rule (fix: rename the entity or remove one "
                    f"rule; an IDENTICAL duplicate would have been tolerated)")
            else:
                owner[b.entity] = (root, sem)

    out: List = []
    for root in ROOT_ORDER:
        out.extend(b for b in by_root.get(root, []) if id(b) not in dropped)
    return out


def merge_repo_tiers(by_tier: Dict[str, list]) -> List:
    """Assemble the `repo` root's belief list from its tiers. Higher tier wins an entity
    collision outright; the loser is DROPPED, not merged.

    Unlike `merge_roots` this never raises. A state manifest naming an entity the lock
    also rules on is not a misconfiguration to refuse — it is the normal condition of
    every repo that has both a lockfile and a policy, and refusing to load would brick
    them. What must not happen is the lower tier winning, which is what this function
    exists to prevent.

    Output ORDER is the historical concatenation (state, policy, lock) with losers
    removed, not tier order. Order decides receipt bytes and which belief a HALT names in
    `conflicting_belief_id`, so it is held fixed on purpose: this change is about which
    rules survive, and mixing a reordering into it would make every changed receipt
    ambiguous between the two causes (§4.6 migration note).
    """
    unknown = [t for t in by_tier if t not in REPO_TIER_ORDER]
    if unknown:
        raise PolicyLoadError(
            f"unknown repo tier(s) {sorted(unknown)!r}: expected {list(REPO_TIER_ORDER)}")
    winner: Dict[str, str] = {}          # entity -> the tier that keeps it
    for tier in REPO_TIER_ORDER:
        for b in by_tier.get(tier, []):
            winner.setdefault(b.entity, tier)
    out: List = []
    for tier in ("state", "policy", "lock"):
        out.extend(b for b in by_tier.get(tier, []) if winner.get(b.entity) == tier)
    return out


__all__ = ["ROOT_ORDER", "REPO_TIER_ORDER", "PolicyLoadError", "merge_roots",
           "merge_repo_tiers"]
