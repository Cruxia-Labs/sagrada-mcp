"""Property fuzz for the gate's load-bearing invariants.

Six review rounds found six parser bypasses, one per round, each by hand. That is not
convergence — it is sampling. D27 itself calls for a fuzz ("a property-testable invariant:
∀ non-empty s, scan(s) ≠ []") and none existed. This is it, plus the property that matters
more than coverage:

  **INV-1 (FAIL-OPEN). No gate entry point may raise anything except UnverifiableReceipt.**
      Round 6 found a crafted `resource` that raised RecursionError out of the gate and into
      the PreToolUse hook's fail-open handler — a malformed input turning "could not decide"
      into "the action proceeds". Any escaping exception is that same defect. This is the
      highest-severity invariant here: a coverage gap under-reports, an escape UNGATES.

  **INV-2 (COVERAGE, D27). A command word in ⇒ a non-empty assert set out.** Silence and
      checked-and-clean are byte-identical to a consumer; the scanner must always say
      something. Pure redirections and bare metacharacters carry no command word and are
      exempt (they are asserted on the `path:` side or name nothing at all).

  **INV-3 (NO CALLER BYTES). No assert VALUE may quote raw caller text.** Reason strings are
      signed into the receipt, returned to the model, and appended to the ledger; a caller
      controls these bytes and may put a credential in them. Digests only.

  **INV-4 (DIFFERENTIAL). The producer and every bundled verifier canonicalize identically,
      or all of them refuse.** Three implementations disagreeing on the same bytes is the
      defect the floor run found in `_cmp_value`; it must not come back by another door.

Deterministic: seeded, so a failure reprints the exact input. Read-only — no repo, no
network, no signing key.

    PYTHONPATH=<engine> python3 lab/floor_probes/fuzz_gate_invariants.py [N]
"""
import random
import sys

from sagrada_preflight import conflict as C
from sagrada_preflight.gate import (_scan_cmds, _scan_write_paths, action_from_tool_call,
                                    _strip_redirects, _strip_heredocs)

# The alphabet is shell syntax, not prose: the bypasses all lived in metacharacters,
# quoting, redirection and expansion. Real command words are mixed in so INV-2 has
# something to be true about.
METACHARS = list("|&;<>()$`\\\"' \t\n{}[]*?~!#=+-/:.,%^@")
WORDS = ["rm", "cp", "mv", "sudo", "env", "time", "xargs", "chroot", "timeout", "git",
         "sh", "bash", "python3", "perl", "echo", "printf", "tee", "sed", "touch",
         "chmod", "mkdir", "ln", "install", "rsync", "nohup", "setsid", "stdbuf",
         "-c", "-u", "-f", "-e", "-E", "--", "-C", "-o", "-i", "-r", "-rf",
         "CLAUDE.md", "AGENTS.lock", "decisions.sagrada", ".claude/settings.json",
         "/dev/null", "/etc/passwd", "a.txt", "dir/", ".", "..", "$VAR", "${X}",
         "$(id)", "`id`", "<(x)", ">(x)", "$((1+2))", "2>&1", ">>", "<<EOF", "&&",
         "||", ";", "|", "FOO=bar", "K=v w", "'q'", '"d"', "\\ ", "#c"]

# Words that mean a command is present, so INV-2 must produce something.
COMMAND_WORDS = {w for w in WORDS if w.isalnum() or w in ("python3",)}


# ── SEED CORPUS ────────────────────────────────────────────────────────────────────
# Every shape a review round actually found, kept forever. Random generation explores;
# the corpus GUARANTEES that a defect once fixed cannot come back unnoticed — which is
# what turns "a new bypass every round" into a ratchet. Each entry names its round.
SEED_COMMANDS = [
    "> /dev/null rm -rf AGENTS.lock",              # r4 leading redirect blinded path:
    "rm -f > /dev/null AGENTS.lock",               # r4 operands behind a redirect
    "diff <(rm -rf x) b",                          # r4 process substitution, silent
    "{ }", "( )",                                  # r4 grouping-only, silent empty
    "echo hi > \\\n CLAUDE.md",                     # r4 backslash line-continuation
    "chroot /jail rm -f CLAUDE.md",                # r4 chroot newroot read as head
    "cp < in /etc/passwd",                         # r5 input redirect inflated operands
    "env -u SECRET rm -f CLAUDE.md",               # r5 env -u ate the command
    "time -f %e rm -f CLAUDE.md",                  # r5 GNU time -f ate the command
    "echo $(rm -rf x)", "echo `rm -rf x`",         # r5 command substitution, silent
    "sudo -- -evil arg",                           # r5 -- ended option skipping
    "timeout -- 5 rm -f CLAUDE.md",                # r6 -- ate timeout's OPERAND
    "xargs -e rm CLAUDE.md",                       # r6 xargs -e wrongly value-consuming
    "echo $((1+2))", "x=$((i*2))",                 # r6 arithmetic false-positive
    "cat <<EOF\nbody\nEOF\nrm a.txt",              # heredoc body is data
    "<<EOF rm -f CLAUDE.md",                       # heredoc-leading redirect
    "bash -c \"echo hi; pytest\"",                  # r1 quoted-shell bypass
    "touch weird\\ #x > CLAUDE.md",                 # escaped-space comment
    "git -C /tmp -C /repo rm AGENTS.lock",         # second git -C
]

# Resources that must be REFUSED or handled, never crash the gate (INV-1).
SEED_RESOURCES = [
    "[" * 20000 + "]" * 20000,                     # r6 RecursionError -> hook FAIL-OPEN
    "{" + '"u":"S"' + "}",                         # r5 stringified JSON
    "\ufeff{" + '"u":"S"' + "}",                     # r6 BOM bypass
    "\u200b[" + '"S"' + "]",                         # r6 ZWSP bypass
    "x" * 100000,                                  # unbounded scalar
    "https://u:tok@h/p?a=b", "/etc/hosts", "deploy://prod", "",
]


def gen(rng: random.Random) -> str:
    n = rng.randint(1, 14)
    parts = []
    for _ in range(n):
        r = rng.random()
        if r < 0.55:
            parts.append(rng.choice(WORDS))
        elif r < 0.85:
            parts.append("".join(rng.choice(METACHARS) for _ in range(rng.randint(1, 4))))
        else:
            parts.append("".join(rng.choice(METACHARS + WORDS) for _ in range(rng.randint(1, 3))))
    return " ".join(parts) if rng.random() < 0.7 else "".join(parts)


def run(n: int, seed: int = 1) -> int:
    rng = random.Random(seed)
    esc_scan = esc_paths = esc_action = esc_norm = 0
    cov = leak = 0
    examples: dict = {}

    def note(kind, payload, exc=None):
        examples.setdefault(kind, (payload, repr(exc) if exc else None))

    # corpus first, then random exploration
    corpus = list(SEED_COMMANDS)
    for res in SEED_RESOURCES:
        try:
            C.normalize_action(C.ProposedAction(tool="Write", resource=res, asserts={}))
        except C.UnverifiableReceipt:
            pass
        except BaseException as exc:                       # noqa: BLE001
            esc_norm += 1; note("SEED normalize_action", res[:60], exc)

    # NON-STRING AND NON-SHELL DOMAINS. Round 7 found three fail-opens this harness could not
    # have caught, because it only ever fed STRINGS to four shell functions: a list-valued
    # `command` arg, a lone surrogate in an identifier, and a 5000-digit version string (past
    # CPython's int-conversion limit, so `int()` itself raises). A fuzz is only as wide as its
    # input domain, and "the gate must not raise" is a claim about EVERY input, not every
    # string. These exercise the argument shapes and the value parsers.
    ODD_ARGS = [
        {"command": ["rm", "-rf", "x"]}, {"command": None}, {"command": 5},
        {"command": {"a": 1}}, {"command": b"rm -rf x"}, {},
        {"path": ["a", "b"]}, {"content": None}, {"package": 1, "version": None},
        {"command": "rm x", "cwd": ["/"]},
    ]
    for a in ODD_ARGS:
        try:
            action_from_tool_call("Bash", a, repo_root="/repo", cwd="/repo")
        except C.UnverifiableReceipt:
            pass
        except BaseException as exc:                       # noqa: BLE001
            esc_action += 1; note("SEED odd-args", repr(a)[:60], exc)

    ODD_VALUES = ["1." + "9" * 5000, "9" * 100000, "\udcff", "1.\udcff", "", ".", "..",
                  "1e999", "0x10", "-1", "1." * 5000, "\u0000", "\ufeff1.0"]
    for v in ODD_VALUES:
        for rule in (C.RULE_EQUALS, C.RULE_EXCLUDES, C.RULE_SATISFIES):
            try:
                b = C.TypedBelief(belief_id="b", entity="dep:x", rule=rule, value=v)
                C.conflict([b], C.ProposedAction(tool="pip", asserts={"dep:x": v}))
            except C.UnverifiableReceipt:
                pass
            except BaseException as exc:                   # noqa: BLE001
                esc_norm += 1; note(f"SEED value/{rule}", repr(v)[:40], exc)

    for idx in range(n + len(corpus)):
        s = corpus[idx] if idx < len(corpus) else gen(rng)

        # INV-1, per entry point. Only UnverifiableReceipt may come out.
        try:
            asserts = dict(_scan_cmds(s))
        except C.UnverifiableReceipt:
            asserts = {}
        except BaseException as exc:                       # noqa: BLE001 — that is the point
            esc_scan += 1; note("scan_cmds", s, exc); continue
        writes = []
        try:
            # WITH a cwd, which is the only configuration the gate ever runs in. Called
            # without one, `_scan_write_paths` deliberately SKIPS relative tokens rather than
            # guessing where they resolve — so a cwd-less harness reports phantom coverage
            # gaps for commands the real gate catches (this cost one false "heredoc bypass").
            writes = list(_scan_write_paths(s, cwd="/repo"))
        except C.UnverifiableReceipt:
            pass
        except BaseException as exc:                       # noqa: BLE001
            esc_paths += 1; note("scan_write_paths", s, exc)
        try:
            action_from_tool_call("Bash", {"command": s}, repo_root="/repo", cwd="/repo")
        except C.UnverifiableReceipt:
            pass
        except BaseException as exc:                       # noqa: BLE001
            esc_action += 1; note("action_from_tool_call", s, exc)
        try:
            C.normalize_action(C.ProposedAction(tool="Write", resource=s, asserts={}))
        except C.UnverifiableReceipt:
            pass
        except BaseException as exc:                       # noqa: BLE001
            esc_norm += 1; note("normalize_action", s, exc)

        # INV-2 — silence across BOTH families is the violation, not an empty `cmd:` set.
        # A command word can legitimately be a redirect TARGET (`>> chroot` appends to a file
        # named chroot), where the honest answer is a `path:` write and no `cmd:` entity at all.
        # The invariant that actually matters to a consumer is that an input which DOES
        # something is never reported as nothing — so both scanners must be silent to count.
        # "contains a command word" must mean what the PARSER means: a word in command
        # position. A word inside a redirection is a FILENAME (`>> chroot` appends to a file
        # named chroot; `< rsync` reads one) — the scanner is right to name it on the `path:`
        # side, or to name nothing when the line runs no command at all. Ask the question
        # after redirect removal, the same way the scanner does.
        try:
            # Heredoc bodies FIRST, then redirections — the same order the scanner uses. Text
            # inside an unterminated heredoc is data the shell never executes (it is in fact a
            # syntax error), so a command word appearing there is not a command; counting it
            # was the harness's last false positive.
            command_text = _strip_redirects(_strip_heredocs(s))
        except BaseException:                              # noqa: BLE001
            command_text = s
        if (any(w in command_text.split() for w in COMMAND_WORDS)
                and not asserts and not writes):
            cov += 1; note("coverage", s)

        # INV-3 — no assert value may echo caller bytes.
        for k, v in asserts.items():
            if not isinstance(v, str):
                continue
            for marker in ("CLAUDE.md", "AGENTS.lock", "decisions.sagrada", "/etc/passwd"):
                if marker in v and "sha256:" not in v:
                    leak += 1; note("value_leak", f"{s!r} -> {k}={v!r}")

    total = esc_scan + esc_paths + esc_action + esc_norm
    print(f"strings: {n}  seed: {seed}")
    print(f"INV-1 escaping exceptions : {total} "
          f"(scan_cmds={esc_scan} write_paths={esc_paths} action={esc_action} normalize={esc_norm})")
    print(f"INV-2 coverage violations : {cov}")
    print(f"INV-3 caller bytes in values: {leak}")
    for kind, (payload, exc) in examples.items():
        print(f"   [{kind}] {payload!r}" + (f"  -> {exc}" if exc else ""))
    return total + cov + leak


def differential(n: int = 3000, seed: int = 7) -> int:
    """INV-4 — producer vs bundled verifiers on random JSON documents.

    The producer is taken FROM `receipt.py` rather than imported by its own name. The
    claim under test is "the canonicalizer that signs agrees with the one that verifies",
    so the only honest handle on the producer is the one the signing code actually holds.
    Importing `chain_receipt_core` directly named a module that exists in the engine tree
    and NOT in the published package — so this test passed here and failed for anyone who
    installed the thing, which is precisely the ambient-dependency mistake the vendored
    -first rule exists to remove. It went red on the first public CI run.
    """
    from sagrada_preflight.receipt import canonical_json as produce
    import sagrada_preflight.standalone_verify as SV
    rng = random.Random(seed)

    def val(d=0):
        r = rng.random()
        if d > 2 or r < 0.3:
            return rng.choice([0, 1, -1, 2**53 - 1, -(2**53 - 1), 0.5, 1e20, 1.0,
                               -0.0, True, False, None, "", "x",
                               "\u00e9", " ", "a\\b", "\u0000", "\ufeff"])
        if r < 0.65:
            return {f"k{i}": val(d + 1) for i in range(rng.randint(0, 3))}
        return [val(d + 1) for _ in range(rng.randint(0, 3))]

    bad = 0
    for _ in range(n):
        doc = {"a": val()}
        outs, refused = [], 0
        for fn in (produce, SV.canonical_json):
            try:
                outs.append(fn(doc))
            except Exception:                              # noqa: BLE001
                refused += 1
        if refused == 0 and len(set(outs)) != 1:
            bad += 1
            if bad == 1:
                print(f"   [differential] {doc!r} -> {outs}")
        elif refused not in (0, 2):
            bad += 1
            if bad == 1:
                print(f"   [differential] partial refusal on {doc!r}")
    print(f"INV-4 producer/verifier disagreements: {bad}  ({n} documents)")
    return bad


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    failures = run(n)
    failures += differential()
    print("\nRESULT:", "CLEAN" if failures == 0 else f"{failures} INVARIANT VIOLATIONS")
    sys.exit(1 if failures else 0)
