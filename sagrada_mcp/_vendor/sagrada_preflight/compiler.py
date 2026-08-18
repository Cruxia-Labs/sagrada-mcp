"""`sagrada lock` step 4 — the deterministic rules-file compiler (CONSTITUTIONS.md §4.4).

Stdlib only, NO MODEL, EVER, at any stage. This is forced, not chosen: er1 fences
`source_kind: nl_extracted` to BEST_EFFORT, which never gates, and the published
verifier refuses a receipt whose belief_class contradicts its source_kind — a model in
this path can never produce a conforming HALT. A deterministic pattern compiler is not
NL extraction, and the distinction is auditable: same bytes in, byte-identical rules
out, provable by replay.

The compiler is DELIBERATELY DUMB and wrong about roughly one rule in eight (measured,
§7.3) — which is why nothing it emits binds until a human has read the compiled line
next to the English it came from (the lockfile discipline, step 5). Its contract here
is completeness of ACCOUNTING, not correctness of rules: every non-blank line outside
fenced code and tables ends up in exactly one bucket — WOULD-ENFORCE, DECLINED (with a
named reason and, where expressible, the decisions.sagrada line for the strict
reading), or NOT-A-RULE — so the gap is visible instead of silent.

Measured corrections baked in (results/constitutions_q1_replay/REPORT.md):
- The prohibition match is HYPHEN-SAFE: `we-never-see-it` compiled two false rules
  from our own CLAUDE.md because `\\b` matches at hyphens.
- Sentence scope, not line scope: "Do not run `cargo test` directly. Use `just
  test`." must ban only the first sentence's literal — line scope banned the
  prescribed alternative (measured: 20 of 55 line-scope rules were exactly this).
- Trailing `/**` and `/*` on a path literal fold to the ancestor-prefix directory ban
  (`.github/workflows/**` → `ban path:.github/workflows/`); any OTHER glob declines.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from typing import List, Optional

# ── the closed lists (§4.4) ──────────────────────────────────────────────────────────

# (?<![\w-]) / (?![\w-]): the hyphen-safe boundary. "we-never-see-it" is a compound,
# not a prohibition.
_PROHIBITION_RE = re.compile(
    r"(?<![\w-])(never|do not|don't|must not|no new)(?![\w-])", re.IGNORECASE)
# Descriptive negation — "they do not apply", "it never executes", "is never
# loaded" — is a STATEMENT about the world, not an imperative. A prohibition match
# whose preceding word is one of these subjects does not count (measured: banned
# pnpm's main source dirs and prisma's rules dir from pure scope notes).
_DESCRIPTIVE_SUBJECT_RE = re.compile(
    r"(?:it|they|that|which|this|there|these|those|is|are|was|were|and|you|files?|"
    r"rules?|sections?|guidelines|body|hook|run|script)$", re.IGNORECASE)


def _imperative_prohibition(sentence: str):
    """The first prohibition match that is IMPERATIVE (not descriptive), or None."""
    for m in _PROHIBITION_RE.finditer(sentence):
        before = sentence[:m.start()].rstrip()
        if before.endswith(")"):
            continue          # a parenthetical just closed: mid-sentence subject
        if before and before[-1] in "—–-:;,":
            return m          # dash/colon INTRODUCES an imperative clause
        words = before.split()
        if words:
            prev = words[-1].strip("*_.,").lower()
            if _DESCRIPTIVE_SUBJECT_RE.fullmatch(prev):
                continue
            if prev.endswith("s") and prev not in ("always", "unless"):
                continue      # plural-noun subject: "declarations do not touch"
        return m
    return None

# Escape clauses split by DISPOSITION: a condition means the author kept judgment for
# themselves ("unless…", "without approval") — compiling the strict reading deletes
# the clause they wrote. Judgment words mean there is no strict reading at all.
_CONDITIONAL_RE = re.compile(
    r"(?<![\w-])(unless|without|except|if you)(?![\w-])", re.IGNORECASE)
_JUDGMENT_RE = re.compile(
    r"(?<![\w-])(prefer|avoid|generally|should|when possible|try to|where possible|"
    r"if possible|ideally|typically|usually)(?![\w-])", re.IGNORECASE)
# Session obligations ("run the linter before committing") are checkable over a
# session, not over one action — out of scope for this gate, declined by name.
_SESSION_RE = re.compile(
    r"(?<![\w-])(before (committing|finishing|you finish|pushing|merging)|"
    r"immediately (before|after)|right (before|after)|"
    r"after (every|each)|when (you are |you're )?(done|finished))(?![\w-])",
    re.IGNORECASE)
# Standing grants compile to nothing on a default-allow gate; say so, don't hide it.
_GRANT_RE = re.compile(
    r"(?<![\w-])(you may|feel free|allowed to|without asking|is (?:ok|okay|fine) to)"
    r"(?![\w-])", re.IGNORECASE)

_TICK_RE = re.compile(r"`([^`]+)`")
# Semicolons and colons split too, and bold/underscore emphasis is stripped before
# splitting: "framing.** That's what `git log` is for" hid a sentence boundary
# behind the closing emphasis, and "changeset: in changesets, `pnpm` always means…"
# swept a descriptive clause into the prohibition — both measured FPs.
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;:])\s+")
_BULLET_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")

_KNOWN_EXE = {
    "cargo", "npm", "pnpm", "yarn", "bun", "pip", "pip3", "pytest", "python",
    "python3", "node", "npx", "uvx", "uv", "poetry", "just", "make", "cmake", "git",
    "go", "rustc", "maturin", "docker", "kubectl", "helm", "terraform", "gradle",
    "mvn", "bazel", "deno", "tsc", "eslint", "prettier", "black", "ruff", "rustfmt",
    "clippy", "wrangler", "modal", "rm", "curl", "wget", "sed", "awk",
}
_GIT_VERBS = {"push", "commit", "merge", "rebase", "force-push", "amend", "tag"}
_PATH_EXT_RE = re.compile(
    r"\.(md|py|rs|ts|tsx|js|jsx|json|jsonc|toml|yaml|yml|lock|txt|css|html|sh|go|"
    r"java|rb|c|h|cpp|hpp|ipynb|cfg|ini|env)$")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_CODE_SYMBOL_RE = re.compile(r"[#()=<>{}]|::")
_PACKAGEISH_RE = re.compile(r"^@?[a-z0-9][a-z0-9_.@/-]{1,50}$")
_PKG_CONTEXT_RE = re.compile(
    r"(?<![\w-])(dependenc|package|library|libraries|import|install|crate|module)",
    re.IGNORECASE)
_ENV_CONTEXT_RE = re.compile(
    r"(?<![\w-])(set|setting|export|use|enable|disable|define)(?![\w-])",
    re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\.\.\.|…|<[A-Za-z_ ]+>")


@dataclass
class CompiledRule:
    line: int
    family: str          # path | content | cmd | git | dep | env
    entity: str          # full entity incl. family prefix, e.g. "path:docs/"
    rule: str            # excludes (v1 compiles bans only)
    value: str
    source: str          # the sentence the rule came from, verbatim (trimmed)


@dataclass
class Declined:
    line: int
    reason: str          # conditional | judgment | session-scope | grant-noop |
                         # no-vocabulary | template-literal | non-ascii | glob
    source: str
    suggestion: Optional[str] = None   # the decisions.sagrada line for the strict reading


@dataclass
class CompileResult:
    rules: List[CompiledRule] = field(default_factory=list)
    declined: List[Declined] = field(default_factory=list)
    not_a_rule: int = 0            # content lines that carry no prohibition at all
    content_lines: int = 0         # non-blank lines outside fences and tables


def _route(literal: str, sentence: str):
    """(family, entity) for a backticked literal, or (None, decline_reason)."""
    lit = literal.strip()
    if not lit:
        return None, "no-vocabulary"
    if not all(0x20 <= ord(c) <= 0x7E for c in lit):
        return None, "non-ascii"
    if _PLACEHOLDER_RE.search(lit):
        return None, "template-literal"
    if "\\" in lit:
        return None, "no-vocabulary"       # `/\\/g` is a regex, not a path
    if len(lit) >= 2 and lit[0] in "\"'" and lit[-1] == lit[0]:
        # a QUOTED literal is a data string ("pnpm" in a changeset file), never a
        # command or path; long ones may still be content bans
        inner = lit[1:-1]
        if len(inner) >= 8 and _CODE_SYMBOL_RE.search(inner):
            return "content", f"content:{inner}"
        return None, "no-vocabulary"

    # path — before anything else: a slash is the strongest signal there is
    if _PATH_EXT_RE.fullmatch(lit):
        return None, "no-vocabulary"      # ".js" alone names an extension, not a file
    if re.search(r"(?<![\w-])(branch|prefix|suffix)", sentence, re.IGNORECASE):
        pathish_block = True              # "a `claude/` prefix in a BRANCH NAME" is
    else:                                  # a ref-naming rule, not a filesystem path
        pathish_block = False
    is_pathish = ("/" in lit or _PATH_EXT_RE.search(lit) or lit.startswith(".env")
                  or lit.rstrip("/") in ("docs", "src", "test", "tests"))
    if is_pathish and pathish_block:
        return None, "no-vocabulary"
    if is_pathish and not lit.startswith("git "):
        p = lit
        if p.endswith("/**") or p.endswith("/*"):
            p = p[: p.rindex("/") + 1]       # ancestor-prefix fold: dir ban
        if any(ch in p for ch in "*?[]"):
            return None, "glob"
        if " " in p:
            return None, "no-vocabulary"
        return "path", f"path:{p}"

    # git — a literal that is itself a git invocation
    toks = lit.split()
    if toks and toks[0] == "git" and len(toks) >= 2 and toks[1] in _GIT_VERBS:
        verb = toks[1]
        ref = toks[-1] if len(toks) >= 3 and not toks[-1].startswith("-") else None
        if ref is None:
            # `git push` bare: the sentence may carry the ref ("directly to main")
            m = re.search(r"(?<![\w-])(main|master)(?![\w-])", sentence)
            ref = m.group(1) if m else None
        if any(f in toks for f in ("-f", "--force", "--force-with-lease")):
            return "git", "git:force-push"
        if ref:
            return "git", f"git:{verb}:{ref}"
        return None, "no-vocabulary"

    # cmd — first token is a known executable. One or two tokens only: a 3-token
    # literal cannot be expressed without TRUNCATING to a broader 2-token prefix
    # ("npm run typecheck-client" -> all of `npm run`; "git add -A" -> all of
    # `git add`), and widening a rule the author wrote narrowly is the uninstall
    # direction — declined by name instead (corpus audit, 2 catastrophic FPs).
    if toks and toks[0] in _KNOWN_EXE:
        if len(toks) > 2 or (len(toks) == 2 and toks[1].startswith("-")):
            return None, "no-vocabulary"
        return "cmd", f"cmd:{' '.join(toks)}"

    # env — SCREAMING_SNAKE, but only where the sentence is about setting/using it;
    # "never add code related to `FOO_VAR`" maps to no action this gate observes
    if _ENV_KEY_RE.match(lit):
        if _ENV_CONTEXT_RE.search(sentence):
            return "env", f"env:{lit}"
        return None, "no-vocabulary"

    # content — a literal code string the agent must not write
    if len(lit) >= 8 and _CODE_SYMBOL_RE.search(lit):
        return "content", f"content:{lit}"

    # dep/lib — bare package name, ONLY with package context in the sentence
    # (the loose variant measured bans on `null`, `type`, `main` — rejected)
    if _PACKAGEISH_RE.match(lit) and _PKG_CONTEXT_RE.search(sentence):
        return "dep", f"lib:{lit}"

    return None, "no-vocabulary"


# A literal behind one of these is the CONTAINER or CONTEXT of the rule, never its
# object: "put X in `JSG_STRUCT` fields" (banning the struct macro), "what `yarn
# fix:special` generates" (banning the generator), "when running `bun bd`" (banning
# the command the rule is ABOUT setting a timeout on) — all measured FPs.
_CONTEXT_PREP_RE = re.compile(
    r"(?:in|into|inside|within|what|running|via|through)\s*$", re.IGNORECASE)


def _split_sentences(text: str):
    parts = _SENTENCE_SPLIT_RE.split(text)
    merged = []
    for part in parts:
        if merged and merged[-1].rstrip().endswith(":") and part.lstrip().startswith("`"):
            merged[-1] = merged[-1] + " " + part
        else:
            merged.append(part)
    return merged


def _classify_sentence(sentence: str, line_no: int, out: CompileResult) -> bool:
    """Compile or decline one prohibition-carrying sentence. Returns True if it was
    handled (compiled or declined) — False means no imperative prohibition present."""
    pm = _imperative_prohibition(sentence)
    if pm is None:
        return False
    src = sentence.strip()[:160]
    if _CONDITIONAL_RE.search(sentence):
        sug = _suggest_strict(sentence)
        out.declined.append(Declined(line_no, "conditional", src, sug))
        return True
    if _JUDGMENT_RE.search(sentence):
        out.declined.append(Declined(line_no, "judgment", src))
        return True
    if _SESSION_RE.search(sentence):
        out.declined.append(Declined(line_no, "session-scope", src))
        return True
    # Only literals AFTER the prohibition keyword are its objects — "Use
    # `module.exports` / `require()`, never `import`/`export`" bans the pair the
    # author banned, not the pair they prescribed (measured FP).
    routed = False
    decline_reason = "no-vocabulary"
    saw_literal = False
    scan = re.sub(r"\((?:use|prefer|instead|rather|switch|see)\b[^)]*\)", "",
                  sentence, flags=re.IGNORECASE)
    for m in _TICK_RE.finditer(scan):
        if m.start() < pm.start():
            continue
        saw_literal = True
        if _CONTEXT_PREP_RE.search(scan[:m.start()].rstrip()[-12:]):
            continue
        fam, ent = _route(m.group(1), scan)
        if fam is not None:
            out.rules.append(CompiledRule(line_no, fam, ent, "excludes", "banned", src))
            routed = True
        else:
            decline_reason = ent          # the more specific reason wins the report
    if not routed:
        out.declined.append(
            Declined(line_no, decline_reason if saw_literal else "no-vocabulary", src))
    return True


def _suggest_strict(sentence: str) -> Optional[str]:
    """The decisions.sagrada line that would enforce the STRICT reading of a
    conditional rule — printed so the developer can opt in, never auto-applied."""
    for lit in _TICK_RE.findall(sentence):
        fam, ent = _route(lit, sentence)
        if fam is not None:
            return f"ban {ent}"
    m = re.search(r"(?<![\w-])push directly to (?:`)?(main|master)(?:`)?", sentence,
                  re.IGNORECASE)
    if m:
        return f"ban git:push:{m.group(1)}"
    return None


def _dedupe(res: CompileResult) -> CompileResult:
    seen = set()
    kept = []
    for r in res.rules:
        if r.entity not in seen:
            seen.add(r.entity)
            kept.append(r)
    res.rules = kept
    return res


def compile_text(text: str) -> CompileResult:
    out = CompileResult()
    in_fence = False
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line_no = i + 1
        stripped = raw.strip().replace("**", "").replace("__", "")
        if stripped.startswith("```"):
            in_fence = not in_fence
            i += 1
            continue
        if in_fence or not stripped or stripped.startswith("|"):
            i += 1
            continue
        out.content_lines += 1

        handled = False
        for sentence in _split_sentences(_BULLET_RE.sub("", stripped)):
            handled = _classify_sentence(sentence, line_no, out) or handled

        # Block scope: a prohibition header ending in ":" governs the BARE-LITERAL
        # bullet list beneath it — `Do not touch these files:` over `- .env` bullets.
        # Two conditions, both from a measured over-reach (openai/codex L64: "…do not
        # ask for approval to run it. Additionally, run the tests:" swept a numbered
        # list of PRESCRIPTIONS into bans):
        # 1. The prohibition must live in the header's FINAL sentence — the one that
        #    ends with the colon. A prohibition in an earlier sentence of the same
        #    line governs that sentence, not the list.
        # 2. A bullet compiles only when it is a bare literal list (the ticks and
        #    separators are the whole bullet). Prose bullets carry their own verbs
        #    and get their own sentence-scope pass as ordinary lines.
        final_sentence = _SENTENCE_SPLIT_RE.split(stripped)[-1]
        is_block_header = stripped.endswith(":") and _PROHIBITION_RE.search(final_sentence)
        header_conditional = is_block_header and (
            _CONDITIONAL_RE.search(final_sentence) or _JUDGMENT_RE.search(final_sentence))
        if is_block_header and not header_conditional:
            n_declined_before = len(out.declined)
            compiled_any = False
            j = i + 1
            while j < len(lines) and (_BULLET_RE.match(lines[j]) or not lines[j].strip()):
                bullet = lines[j].strip()
                if bullet:
                    out.content_lines += 1
                    bare = _BULLET_RE.sub("", bullet)
                    residue = _TICK_RE.sub("", bare).strip(" ,;·—-and")
                    if _TICK_RE.search(bare) and len(residue) <= 3:
                        for lit in _TICK_RE.findall(bare):
                            fam, ent = _route(lit, final_sentence + " " + bare)
                            if fam is not None:
                                compiled_any = True
                                out.rules.append(CompiledRule(
                                    j + 1, fam, ent, "excludes", "banned",
                                    (final_sentence + " — " + bare)[:160]))
                    else:
                        # Prose bullet: it INHERITS the header's prohibition, so
                        # "Never:" over "Commit credentials…" declines VISIBLY
                        # (no-vocabulary) instead of vanishing into not-a-rule.
                        h = False
                        for sentence in _SENTENCE_SPLIT_RE.split(bullet):
                            h = _classify_sentence(
                                final_sentence + " " + sentence, j + 1, out) or h
                        if not h:
                            out.not_a_rule += 1
                j += 1
            if compiled_any:
                # the block IS the header's vocabulary — retract the header's own
                # no-vocabulary decline from the per-sentence pass above
                out.declined = [d for k, d in enumerate(out.declined)
                                if not (d.line == line_no and d.reason == "no-vocabulary"
                                        and k < n_declined_before)]
            i = j
            continue
        if is_block_header and header_conditional:
            # §4.4(c) supremacy: the condition declines the block — but the DECLINED
            # entry carries the strict reading of every bare-literal bullet, so the
            # developer can opt in line by line.
            suggestions = []
            j = i + 1
            while j < len(lines) and (_BULLET_RE.match(lines[j]) or not lines[j].strip()):
                bullet = lines[j].strip()
                if bullet:
                    out.content_lines += 1
                    bare = _BULLET_RE.sub("", bullet)
                    residue = _TICK_RE.sub("", bare).strip(" ,;·—-and")
                    if _TICK_RE.search(bare) and len(residue) <= 3:
                        for lit in _TICK_RE.findall(bare):
                            fam, ent = _route(lit, final_sentence + " " + bare)
                            if fam is not None:
                                suggestions.append(f"ban {ent}")
                j += 1
            if suggestions:
                for d in out.declined:
                    if d.line == line_no and d.reason in ("conditional", "judgment"):
                        d.suggestion = " · ".join(suggestions)
            i = j
            continue

        if not handled:
            if _GRANT_RE.search(stripped) or (
                    _PROHIBITION_RE.search(stripped) is None
                    and re.search(r"(?<![\w-])(commit and push|push your work)",
                                  stripped, re.IGNORECASE)):
                out.declined.append(Declined(line_no, "grant-noop", stripped[:160]))
            else:
                out.not_a_rule += 1
        i += 1
    return _dedupe(out)


def render_report(res: CompileResult, name: str = "AGENTS.md") -> str:
    L = []
    L.append(f"{name}   {res.content_lines} content lines")
    L.append("")
    L.append(f"WOULD ENFORCE ({len(res.rules)})")
    for r in res.rules:
        L.append(f"  L{r.line:<4} ban {r.entity}")
        L.append(f"        <- \"{r.source}\"")
    L.append("")
    L.append(f"DECLINED — named, so you know they are NOT enforced ({len(res.declined)})")
    for d in res.declined:
        L.append(f"  L{d.line:<4} {d.reason} — \"{d.source}\"")
        if d.suggestion:
            L.append(f"        strict reading, if you want it:  {d.suggestion}")
    L.append("")
    L.append(f"NOT A RULE  {res.not_a_rule} lines")
    L.append("")
    L.append("Nothing is enforced yet. Review every WOULD-ENFORCE line next to its "
             "sentence; the compiler is wrong about roughly 1 rule in 8, always in "
             "the direction a diff review catches.")
    return "\n".join(L)


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python -m sagrada_preflight.compiler <rules-file> [...]",
              file=sys.stderr)
        return 2
    for path in argv:
        res = compile_text(open(path, encoding="utf-8").read())
        print(render_report(res, name=path))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
